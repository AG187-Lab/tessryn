//! One fixed single- or four-block Read after bounded namespace and queue admission.

use super::{BUS_MASTER, COMPLETION_POLLS, CONFIGURATION, CQ_IOVA,
            DeviceIo, Register, SQ_IOVA};

const ADMIN_AQA: u32 = 0x0003_0003;
const IO_SQ_IOVA: u64 = 0x0100_3000;
const IO_CQ_IOVA: u64 = 0x0100_4000;
const READ_IOVA: u64 = 0x0100_5000;
const READ_CID: u16 = 0x003a;
const BLOCKS: u64 = 16384;
const PAGE_BYTES: usize = 4096;
const LBA_BYTES: usize = 512;
const FOUR_BLOCKS: bool = cfg!(io02_read_four_blocks);
const COUNT: usize = if FOUR_BLOCKS { 4 } else { 1 };
const READ_LBA: u64 = if FOUR_BLOCKS { BLOCKS - COUNT as u64 } else { 7 };
const READ_BYTES: usize = COUNT * LBA_BYTES;
const _: () = assert!(COUNT > 0 && READ_BYTES < PAGE_BYTES && READ_LBA + COUNT as u64 <= BLOCKS);

fn start_lba(out_of_range: bool) -> u64 {
    // The four-block negative control starts inside the namespace but
    // would transfer one block beyond it. The controller must reject it all.
    if out_of_range { BLOCKS - COUNT as u64 + 1 } else { READ_LBA }
}

fn create_cq_command() -> [u32; 16] {
    let mut words = [0; 16];
    words[0] = 0x0038_0005;
    words[6] = IO_CQ_IOVA as u32;
    words[10] = 0x0001_0001; // Queue 1, two entries (QSIZE is zero-based).
    words[11] = 1; // Physically contiguous, interrupts disabled.
    words
}

fn create_sq_command() -> [u32; 16] {
    let mut words = [0; 16];
    words[0] = 0x0039_0001;
    words[6] = IO_SQ_IOVA as u32;
    words[10] = 0x0001_0001;
    words[11] = 0x0001_0001; // CQID 1, physically contiguous.
    words
}

fn read_command(out_of_range: bool) -> [u32; 16] {
    let mut words = [0; 16];
    words[0] = 2 | (u32::from(READ_CID) << 16);
    words[1] = 1;
    words[6] = READ_IOVA as u32;
    words[10] = start_lba(out_of_range) as u32;
    words[12] = (COUNT - 1) as u32; // NLB is zero-based. PRP2 and metadata stay zero.
    words
}

fn payload_matches(mut byte: impl FnMut(usize) -> u8, out_of_range: bool) -> bool {
    (0..PAGE_BYTES).all(|index| byte(index) == if !out_of_range && index < READ_BYTES {
        let lba = READ_LBA + (index / LBA_BYTES) as u64;
        let offset = (index % LBA_BYTES) as u64;
        ((lba * 17 + offset * 29 + 0x53) & 255) as u8
    } else { 0xa5 })
}

trait ReadIo {
    type Device: DeviceIo;
    fn device(&mut self) -> &mut Self::Device;
    fn publish_admin(&mut self, slot: usize, words: [u32; 16]);
    fn admin_completion(&mut self, slot: usize) -> [u32; 4];
    fn acknowledge_admin(&mut self, head: u32);
    fn publish_read(&mut self, words: [u32; 16]);
    fn ring_read(&mut self);
    fn read_completion(&mut self) -> [u32; 4];
    fn payload_matches(&mut self, out_of_range: bool) -> bool;
}

#[derive(Debug, PartialEq, Eq)]
struct Observation { cq_status: u16 }

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    operation: Result<Observation, &'static str>,
    cleanup: Result<(), &'static str>,
}

impl Outcome {
    fn into_result(self) -> Result<Observation, &'static str> {
        // Preserve the original operation error when cleanup fails as well.
        let observation = self.operation?;
        self.cleanup?;
        Ok(observation)
    }
}

fn bus_master_off(io: &mut impl DeviceIo, command: u16) -> Result<(), &'static str> {
    io.set_command(command);
    if io.command() != command { return Err("read-bus-master-disable"); }
    Ok(())
}

fn ready(io: &mut impl DeviceIo, command: u16) -> Result<(), &'static str> {
    if io.command() != command || io.read(Register::Cc) != CONFIGURATION
        || io.read(Register::Csts) != 1 || io.fault() != (0, 0, 0)
        || !super::queues_match(io, ADMIN_AQA, SQ_IOVA, CQ_IOVA)
    {
        return Err("read-ready-state");
    }
    Ok(())
}

fn enable(io: &mut impl DeviceIo, command: u16) -> Result<(), &'static str> {
    ready(io, command)?;
    io.set_command(command | BUS_MASTER);
    if io.command() != command | BUS_MASTER { return Err("read-bus-master-enable"); }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    Ok(())
}

fn admin_command(
    io: &mut impl ReadIo, command: u16, slot: usize,
) -> Result<(), &'static str> {
    enable(io.device(), command)?;
    io.device().write(Register::SqTail, slot as u32 + 1);
    let mut completed = None;
    for _ in 0..COMPLETION_POLLS {
        let entry = io.admin_completion(slot);
        if entry[3] & (1 << 16) != 0 {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            completed = Some(io.admin_completion(slot));
            break;
        }
        core::hint::spin_loop();
    }
    bus_master_off(io.device(), command)?;
    let entry = completed.ok_or("read-admin-completion-timeout")?;
    if entry != [0, 0, slot as u32 + 1, 0x0001_0037 + slot as u32] {
        return Err("read-admin-completion-record");
    }
    ready(io.device(), command)?;
    // This head update occurs only after the entire CQE was admitted with BME
    // clear. The three CQEs remain untouched for the final paused snapshot.
    io.acknowledge_admin(slot as u32 + 1);
    Ok(())
}

fn transfer(io: &mut impl ReadIo, command: u16, out_of_range: bool) -> Result<Observation, &'static str> {
    io.device().write(Register::Intms, u32::MAX);
    if io.device().read(Register::Intms) != u32::MAX { return Err("read-interrupt-mask"); }
    super::queue_registers(io.device(), ADMIN_AQA, SQ_IOVA, CQ_IOVA);
    if !super::queues_match(io.device(), ADMIN_AQA, SQ_IOVA, CQ_IOVA)
        || io.device().command() != command
    {
        return Err("read-admin-queue-setup");
    }
    io.device().write(Register::Cc, CONFIGURATION);
    super::wait_status(io.device(), 1)?;
    // Identify Namespace is already in slot 0; publish no I/O queue commands
    // until its completion and exact identity/geometry are admitted.
    admin_command(io, command, 0)?;
    if !io.device().payload_valid() { return Err("read-namespace-evidence"); }
    io.publish_admin(1, create_cq_command());
    admin_command(io, command, 1)?;
    io.publish_admin(2, create_sq_command());
    admin_command(io, command, 2)?;
    io.publish_read(read_command(out_of_range));
    enable(io.device(), command)?;
    io.ring_read();
    let mut completed = None;
    for _ in 0..COMPLETION_POLLS {
        let entry = io.read_completion();
        if entry[3] & (1 << 16) != 0 {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            completed = Some(io.read_completion());
            break;
        }
        core::hint::spin_loop();
    }
    bus_master_off(io.device(), command)?;
    let entry = completed.ok_or("read-io-completion-timeout")?;
    let status = if out_of_range { 0x8101 } else { 1 };
    if entry != [0, 0, 0x0001_0001, (u32::from(status) << 16) | u32::from(READ_CID)] {
        return Err("read-io-completion-record");
    }
    ready(io.device(), command)?;
    if !io.device().payload_valid() || !io.payload_matches(out_of_range) {
        return Err("read-payload-evidence");
    }
    Ok(Observation { cq_status: status })
}

fn cycle(io: &mut impl ReadIo, out_of_range: bool) -> Outcome {
    let command = io.device().command();
    if command == u16::MAX || command & 6 != 2 || io.device().read(Register::Cc) != 0
        || io.device().read(Register::Csts) != 0 || io.device().fault() != (0, 0, 0)
    {
        // Unknown firmware/controller state grants no mutation authority.
        return Outcome { operation: Err("read-initial-state"), cleanup: Err("read-initial-state") };
    }
    let operation = transfer(io, command, out_of_range);
    // The shared shutdown first clears BME, then disables/scrubs only a known
    // state. Failure never releases pages, tables, or translation authority.
    let cleanup = super::stop(io.device(), command);
    let operation = if cleanup.is_ok() {
        operation.and_then(|observed| {
            if io.device().fault() != (0, 0, 0) || !io.device().payload_valid()
                || !io.payload_matches(out_of_range)
            { Err("read-final-evidence") } else { Ok(observed) }
        })
    } else {
        // Preserve the operation's already admitted result. Unresolved cleanup
        // grants no authority to inspect buffers that may still receive DMA.
        operation
    };
    Outcome { operation, cleanup }
}

#[cfg(not(test))]
struct Hardware<'a> {
    device: &'a mut super::Hardware,
    asq: u64,
    iosq: u64,
    iocq: u64,
    data: *mut u8,
}

#[cfg(not(test))]
impl ReadIo for Hardware<'_> {
    type Device = super::Hardware;
    fn device(&mut self) -> &mut Self::Device { self.device }
    fn publish_admin(&mut self, slot: usize, words: [u32; 16]) {
        for (index, word) in words.into_iter().enumerate() {
            // SAFETY: only slots 1/2 of the dedicated four-entry ASQ are used.
            unsafe { core::ptr::without_provenance_mut::<u32>(self.asq as usize)
                .add(slot * 16 + index).write_volatile(word) };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
    fn admin_completion(&mut self, slot: usize) -> [u32; 4] { self.device.completion_at(slot) }
    fn acknowledge_admin(&mut self, head: u32) {
        // SAFETY: fixed CAP.DSTRD=0, CQ0 Head is in the admitted doorbell page.
        unsafe { core::ptr::without_provenance_mut::<u32>(self.device.bar as usize + 0x1004).write_volatile(head) };
    }
    fn publish_read(&mut self, words: [u32; 16]) {
        for (index, word) in words.into_iter().enumerate() {
            // SAFETY: the first IOSQ entry lies in its dedicated owned page.
            unsafe { core::ptr::without_provenance_mut::<u32>(self.iosq as usize).add(index).write_volatile(word) };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
    fn ring_read(&mut self) {
        // SAFETY: fixed CAP.DSTRD=0 places QID1 SQ Tail at BAR+0x1008.
        unsafe { core::ptr::without_provenance_mut::<u32>(self.device.bar as usize + 0x1008).write_volatile(1) };
    }
    fn read_completion(&mut self) -> [u32; 4] {
        let pointer = core::ptr::without_provenance::<u32>(self.iocq as usize);
        let mut entry = [0; 4];
        // SAFETY: phase-bearing dword is sampled first from the retained IOCQ.
        entry[3] = unsafe { pointer.add(3).read_volatile() };
        if entry[3] & (1 << 16) == 0 { return entry; }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        for (index, word) in entry[..3].iter_mut().enumerate() {
            // SAFETY: the phase has been acquired and this CQE is immutable.
            *word = unsafe { pointer.add(index).read_volatile() };
        }
        entry
    }
    fn payload_matches(&mut self, out_of_range: bool) -> bool {
        // SAFETY: inspect only the dedicated retained read page, with BME off.
        payload_matches(|index| unsafe { self.data.add(index).read_volatile() }, out_of_range)
    }
}

#[cfg(not(test))]
pub(super) fn run(
    handoff: &crate::uefi::Handoff, device: &mut super::Hardware, asq: u64, ns_data: u64,
) -> Result<(), &'static str> {
    #[repr(C, align(4096))]
    struct Page([u8; PAGE_BYTES]);
    static mut IOSQ: Page = Page([0; PAGE_BYTES]);
    static mut IOCQ: Page = Page([0; PAGE_BYTES]);
    static mut DATA: Page = Page([0; PAGE_BYTES]);
    let iosq = core::ptr::addr_of_mut!(IOSQ).cast::<u8>();
    let iocq = core::ptr::addr_of_mut!(IOCQ).cast::<u8>();
    let data = core::ptr::addr_of_mut!(DATA).cast::<u8>();
    let pages = [asq, device.acq, ns_data, iosq.addr() as u64, iocq.addr() as u64, data.addr() as u64];
    for page in &pages {
        let range = crate::paging::Range::checked(*page, PAGE_BYTES as u64).map_err(|error| error.label())?;
        crate::paging::validate_range(range, handoff.physical_bits).map_err(|error| error.label())?;
        if range.end > crate::paging::LOW_LIMIT { return Err("read-page-cpu-mapping"); }
    }
    // Mapping activation validates ownership, alignment and all aliases before
    // enabling DMA. All six static pages and the domain remain reserved.
    crate::io02_vtd::activate_block_read(handoff, pages)?;
    for index in 0..PAGE_BYTES {
        // SAFETY: distinct page statics are image-owned; BME is still clear.
        unsafe { iosq.add(index).write_volatile(0); iocq.add(index).write_volatile(0); data.add(index).write_volatile(0xa5); }
    }
    let out_of_range = cfg!(io02_read_out_of_range);
    let mut outcome = cycle(&mut Hardware { device, asq, iosq: pages[3], iocq: pages[4], data }, out_of_range);
    if outcome.operation.is_ok() && outcome.cleanup.is_ok() {
        // SAFETY: shutdown completed; the independent namespace page is retained.
        match super::namespace::identify(|index| unsafe { device.data.add(index).read_volatile() }) {
            Ok(geometry) => super::namespace::report(geometry),
            Err(reason) => outcome.operation = Err(reason),
        }
    }
    if let (Ok(observed), Ok(())) = (&outcome.operation, &outcome.cleanup) {
        let case = match (FOUR_BLOCKS, out_of_range) {
            (false, false) => "read",
            (false, true) => "out-of-range",
            (true, false) => "last-four",
            (true, true) => "cross-end",
        };
        let lba = start_lba(out_of_range);
        crate::diagnostics::print(format_args!(
            "TESSRYN_IO02_NVME_READ case={case} ns_data={ns_data:#018x} iosq={:#018x} iocq={:#018x} data={:#018x} lba={lba} cq_status={:#06x} fsts=0x00000000 fault_lo=0x0000000000000000 fault_hi=0x0000000000000000 bme=0\n",
            pages[3], pages[4], pages[5], observed.cq_status,
        ));
    }
    let (operation, operation_reason) = match &outcome.operation {
        Ok(_) if out_of_range => ("rejected", "read-lba-range"),
        Ok(_) => ("completed", "none"),
        Err(reason) => ("rejected", *reason),
    };
    let (cleanup, cleanup_reason) = match &outcome.cleanup {
        Ok(()) => ("controller_disabled_admin_registers_cleared", "none"),
        Err(reason) => ("retained_unresolved", *reason),
    };
    let bme = if outcome.cleanup.is_ok() { "0" } else { "unresolved" };
    crate::diagnostics::print(format_args!(
        "TESSRYN_IO02_CONTAINMENT operation={operation} operation_reason={operation_reason} cleanup={cleanup} cleanup_reason={cleanup_reason} dma_disposition=reserved_until_vm_exit bme={bme}\n"
    ));
    outcome.into_result().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_admit_only_two_fixed_io_queues_and_one_read_with_one_pointer() {
        let mut cq = [0; 16];
        cq[0] = 0x0038_0005; cq[6] = 0x0100_4000; cq[10] = 0x0001_0001; cq[11] = 1;
        assert_eq!(create_cq_command(), cq);
        let mut sq = [0; 16];
        sq[0] = 0x0039_0001; sq[6] = 0x0100_3000; sq[10] = 0x0001_0001; sq[11] = 0x0001_0001;
        assert_eq!(create_sq_command(), sq);
        for out_of_range in [false, true] {
            let mut read = [0; 16];
            read[0] = 0x003a_0002; read[1] = 1; read[6] = 0x0100_5000;
            if cfg!(io02_read_four_blocks) {
                read[10] = if out_of_range { 16381 } else { 16380 };
                read[12] = 3;
            } else {
                read[10] = if out_of_range { 16384 } else { 7 };
            }
            assert_eq!(read_command(out_of_range), read);
        }
    }

    #[test]
    fn positive_payload_and_full_tail_or_negative_full_canary_are_required() {
        let mut page = [0xa5; PAGE_BYTES];
        assert!(payload_matches(|index| page[index], true));
        assert!(!payload_matches(|index| page[index], false));
        let sectors: &[usize] = if cfg!(io02_read_four_blocks) { &[16380, 16381, 16382, 16383] } else { &[7] };
        for (sector, lba) in page.chunks_mut(512).zip(sectors) {
            for (index, byte) in sector.iter_mut().enumerate() {
                *byte = ((lba * 17 + index * 29 + 0x53) & 255) as u8;
            }
        }
        assert!(payload_matches(|index| page[index], false));
        assert!(!payload_matches(|index| page[index], true));
        for index in [0, 511, 512, 1023, 1024, 1535, 1536, 2047, 2048, PAGE_BYTES - 1] {
            page[index] ^= 1;
            assert!(!payload_matches(|index| page[index], false));
            page[index] ^= 1;
            assert!(!payload_matches(|i| if i == index { 0 } else { 0xa5 }, true));
        }
        if cfg!(io02_read_four_blocks) {
            page.copy_within(0..512, 512);
            assert!(!payload_matches(|index| page[index], false));
        }
    }

    struct Fake {
        command: u16,
        registers: [u32; 9],
        cq: [[u32; 4]; 3],
        iocq: [u32; 4],
        namespace: bool,
        payload: bool,
        out_of_range: bool,
        timeout_admin: Option<usize>,
        bad_admin: Option<usize>,
        timeout_read: bool,
        bad_io: bool,
        fault_read: bool,
        stall_enable: bool,
        stall_stop: bool,
        fail_stop_bme: bool,
        bme_off_writes: usize,
        commands: Vec<(usize, [u32; 16])>,
        heads: Vec<u32>,
        read: Option<[u32; 16]>,
        writes: Vec<(Register, u32, u16)>,
    }
    impl Fake {
        fn new(out_of_range: bool) -> Self {
            Self { command: 0x402, registers: [0; 9], cq: [[0; 4]; 3], iocq: [0; 4],
                namespace: true, payload: true, out_of_range, timeout_admin: None,
                bad_admin: None, timeout_read: false, bad_io: false, fault_read: false,
                stall_enable: false, stall_stop: false, fail_stop_bme: false,
                bme_off_writes: 0, commands: Vec::new(),
                heads: Vec::new(), read: None, writes: Vec::new() }
        }
        fn index(register: Register) -> usize {
            match register {
                Register::Intms => 0, Register::Cc => 1, Register::Csts => 2,
                Register::Aqa => 3, Register::AsqLow => 4, Register::AsqHigh => 5,
                Register::AcqLow => 6, Register::AcqHigh => 7, Register::SqTail => 8,
            }
        }
    }
    impl DeviceIo for Fake {
        fn command(&mut self) -> u16 { self.command }
        fn set_command(&mut self, value: u16) {
            if value & BUS_MASTER == 0 {
                self.bme_off_writes += 1;
                if self.fail_stop_bme && self.bme_off_writes == 5 {
                    self.command = value | BUS_MASTER; // Model unresolved final readback.
                    return;
                }
            }
            self.command = value;
        }
        fn read(&mut self, register: Register) -> u32 { self.registers[Self::index(register)] }
        fn write(&mut self, register: Register, value: u32) {
            self.writes.push((register, value, self.command));
            self.registers[Self::index(register)] = value;
            match (register, value) {
                (Register::Cc, CONFIGURATION) => self.registers[2] = u32::from(!self.stall_enable),
                (Register::Cc, _) => {
                    if self.stall_stop { self.registers[1] = CONFIGURATION; self.registers[2] = 1; }
                    else { self.registers[1] = 0; self.registers[2] = 0; }
                }
                (Register::SqTail, tail) => {
                    let slot = tail as usize - 1;
                    assert_eq!(self.command, 0x406);
                    assert_eq!(self.heads.len(), slot);
                    if self.timeout_admin != Some(slot) {
                        self.cq[slot] = [0, 0, tail, 0x0001_0037 + slot as u32];
                        if self.bad_admin == Some(slot) { self.cq[slot][2] ^= 1; }
                    }
                }
                _ => {}
            }
        }
        fn completion(&mut self) -> [u32; 4] { self.cq[0] }
        fn fault(&mut self) -> (u32, u64, u64) {
            if self.fault_read && self.read.is_some() { (2, READ_IOVA, 0x8000_0005_0000_0100) }
            else { (0, 0, 0) }
        }
        fn payload_valid(&mut self) -> bool {
            assert_eq!(self.command & BUS_MASTER, 0);
            self.namespace
        }
        fn canary_unchanged(&mut self) -> bool { true }
    }
    impl ReadIo for Fake {
        type Device = Self;
        fn device(&mut self) -> &mut Self::Device { self }
        fn publish_admin(&mut self, slot: usize, words: [u32; 16]) {
            assert_eq!(self.command, 0x402);
            assert!(self.namespace);
            assert_eq!(self.heads.len(), slot);
            assert_eq!(self.cq[slot - 1][3], 0x0001_0036 + slot as u32);
            self.commands.push((slot, words));
        }
        fn admin_completion(&mut self, slot: usize) -> [u32; 4] { self.cq[slot] }
        fn acknowledge_admin(&mut self, head: u32) {
            assert_eq!(self.command, 0x402);
            self.heads.push(head);
        }
        fn publish_read(&mut self, words: [u32; 16]) {
            assert_eq!(self.command, 0x402);
            assert_eq!(self.heads, [1, 2, 3]);
            assert_eq!(self.commands, [(1, create_cq_command()), (2, create_sq_command())]);
            self.read = Some(words);
        }
        fn ring_read(&mut self) {
            assert_eq!(self.command, 0x406);
            assert!(self.read.is_some());
            if !self.timeout_read {
                let status = if self.out_of_range { 0x8101 } else { 1 };
                self.iocq = [0, 0, 0x0001_0001, (status << 16) | u32::from(READ_CID)];
                if self.bad_io { self.iocq[2] ^= 1; }
            }
        }
        fn read_completion(&mut self) -> [u32; 4] { self.iocq }
        fn payload_matches(&mut self, out_of_range: bool) -> bool {
            assert_eq!(self.command & BUS_MASTER, 0);
            self.payload && out_of_range == self.out_of_range
        }
    }

    #[test]
    fn positive_and_expected_range_error_preserve_commands_and_stop_before_success() {
        for out_of_range in [false, true] {
            let mut io = Fake::new(out_of_range);
            assert_eq!(cycle(&mut io, out_of_range), Outcome {
                operation: Ok(Observation { cq_status: if out_of_range { 0x8101 } else { 1 } }), cleanup: Ok(()),
            });
            assert_eq!(io.command, 0x402);
            assert_eq!(io.registers[1..8], [0; 7]);
            assert_eq!(io.heads, [1, 2, 3]);
            assert_eq!(io.read, Some(read_command(out_of_range)));
            assert!(io.cq.iter().all(|entry| entry[3] & 0xffff0000 == 0x00010000));
            let stop = io.writes.iter().position(|row| row.0 == Register::Cc && row.1 != CONFIGURATION).unwrap();
            assert!(io.writes[stop..].iter().all(|row| row.2 & BUS_MASTER == 0));
        }
    }

    #[test]
    fn namespace_refusal_and_admin_failures_never_publish_unadmitted_work() {
        for failed_slot in 0..3 {
            for timeout in [false, true] {
                let mut io = Fake::new(false);
                if timeout { io.timeout_admin = Some(failed_slot); } else { io.bad_admin = Some(failed_slot); }
                let outcome = cycle(&mut io, false);
                assert!(outcome.operation.is_err());
                assert_eq!(outcome.cleanup, Ok(()));
                assert_eq!(io.commands.len(), failed_slot);
                assert!(io.read.is_none());
                assert_eq!(io.command, 0x402);
                assert_eq!(io.registers[1..8], [0; 7]);
            }
        }
        let mut io = Fake::new(false);
        io.namespace = false;
        assert_eq!(cycle(&mut io, false).operation, Err("read-namespace-evidence"));
        assert!(io.commands.is_empty() && io.read.is_none());
        assert_eq!(io.command, 0x402);
        assert_eq!(io.registers[1..8], [0; 7]);
    }

    #[test]
    fn io_timeout_status_fault_and_payload_failures_still_stop_and_retain() {
        for failure in 0..5 {
            let mut io = Fake::new(false);
            match failure {
                0 => io.timeout_read = true,
                1 => io.bad_io = true,
                2 => io.fault_read = true,
                3 => io.payload = false,
                4 => io.out_of_range = true, // Unexpected error status for positive arm.
                _ => unreachable!(),
            }
            let outcome = cycle(&mut io, false);
            assert!(outcome.operation.is_err());
            assert_eq!(outcome.cleanup, Ok(()));
            assert_eq!(io.command, 0x402);
            assert_eq!(io.registers[1..8], [0; 7]);
            assert!(io.read.is_some()); // Read command retained, no reuse API exists.
        }
    }

    #[test]
    fn failed_final_bme_readback_preserves_operation_without_touching_dma_buffers() {
        let mut io = Fake::new(false);
        io.fail_stop_bme = true;
        // payload_valid/payload_matches assert BME=0 on every read. An unsafe
        // post-stop revalidation would fail this test under the modeled BME.
        let outcome = cycle(&mut io, false);
        assert_eq!(outcome.operation, Ok(Observation { cq_status: 1 }));
        assert_eq!(outcome.cleanup, Err("dma-bus-master-disable"));
        assert_eq!(io.command, 0x406);
        assert_eq!(io.registers[1], CONFIGURATION);
        assert_eq!(io.registers[3], ADMIN_AQA);
        assert_eq!(outcome.into_result(), Err("dma-bus-master-disable"));
    }

    #[test]
    fn operation_and_cleanup_failure_remain_distinct_and_unknown_state_is_untouched() {
        let mut io = Fake::new(false);
        io.stall_stop = true;
        let outcome = cycle(&mut io, false);
        assert_eq!(outcome.operation, Ok(Observation { cq_status: 1 }));
        assert_eq!(outcome.cleanup, Err("dma-controller-transition-timeout"));
        assert_eq!(io.command, 0x402);
        assert_eq!(io.registers[3], ADMIN_AQA); // Active queue pages retained.
        let mut io = Fake::new(false);
        io.stall_enable = true;
        let outcome = cycle(&mut io, false);
        assert!(outcome.operation.is_err());
        assert_eq!(outcome.cleanup, Err("dma-stop-uncertain-state"));
        assert_eq!(io.command, 0x402);
        assert_eq!(io.registers[3], ADMIN_AQA);
        let mut io = Fake::new(false);
        io.command |= BUS_MASTER;
        assert_eq!(cycle(&mut io, false).operation, Err("read-initial-state"));
        assert!(io.writes.is_empty());
        let mut io = Fake::new(false);
        io.payload = false;
        io.stall_stop = true;
        let outcome = cycle(&mut io, false);
        assert_eq!(outcome.operation, Err("read-payload-evidence"));
        assert_eq!(outcome.cleanup, Err("dma-controller-transition-timeout"));
        assert_eq!(outcome.into_result(), Err("read-payload-evidence"));
    }
}
