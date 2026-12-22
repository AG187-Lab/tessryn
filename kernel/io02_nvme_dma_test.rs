//! One bounded Identify transfer through the pinned VT-d domain.

#[cfg(io02_nvme_namespace)]
#[path = "io02_nvme_namespace.rs"]
mod namespace;

#[cfg(any(not(io02_nvme_block_read), test))]
#[path = "io02_nvme_containment.rs"]
mod containment;

#[cfg(any(io02_nvme_block_read, test))]
#[path = "io02_nvme_block_read.rs"]
mod block_read;

#[cfg(any(io02_nvme_dma_revoke, test))]
#[path = "io02_nvme_dma_revoke.rs"]
mod revoke;

#[cfg(not(test))]
const PAGE_BYTES: usize = 4096;
const SQ_IOVA: u64 = 0x0100_0000;
const CQ_IOVA: u64 = 0x0100_1000;
const DATA_IOVA: u64 = 0x0100_2000;
const CID: u16 = 0x0037;
const CONFIGURATION: u32 = 0x0046_0001;
#[cfg(any(not(io02_nvme_block_read), test))]
const AQA: u32 = 0x0001_0001;
const BUS_MASTER: u16 = 4;
const READY_POLLS: usize = 1024;
const COMPLETION_POLLS: usize = 1_000_000;
#[cfg(any(not(io02_nvme_block_read), test))]
const EXPECTED_FAULT: u64 = 0x8000_0005_0000_0100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum Register {
    Intms = 0x0c,
    Cc = 0x14,
    Csts = 0x1c,
    Aqa = 0x24,
    AsqLow = 0x28,
    AsqHigh = 0x2c,
    AcqLow = 0x30,
    AcqHigh = 0x34,
    SqTail = 0x1000,
}

trait DeviceIo {
    fn command(&mut self) -> u16;
    fn set_command(&mut self, value: u16);
    fn read(&mut self, register: Register) -> u32;
    fn write(&mut self, register: Register, value: u32);
    #[cfg(any(not(io02_nvme_block_read), test))]
    fn completion(&mut self) -> [u32; 4];
    fn fault(&mut self) -> (u32, u64, u64);
    fn payload_valid(&mut self) -> bool;
    #[cfg(any(not(io02_nvme_block_read), test))]
    fn canary_unchanged(&mut self) -> bool;
}

#[derive(Debug, PartialEq, Eq)]
#[cfg(any(not(any(io02_nvme_dma_revoke, io02_nvme_block_read)), test))]
struct Observation {
    cq_status: u16,
    fsts: u32,
    fault_lo: u64,
    fault_hi: u64,
}

fn identify_command() -> [u32; 16] {
    let mut command = [0; 16];
    command[0] = 6 | (u32::from(CID) << 16);
    command[6] = DATA_IOVA as u32;
    if cfg!(io02_nvme_namespace) {
        command[1] = 1; // CNS=0, Identify Namespace, fixed NSID=1.
    } else {
        command[10] = 1; // CNS=1, Identify Controller, NSID=0.
    }
    command
}

fn interrupts_disabled(mut config: impl FnMut(u8) -> u32) -> Result<(), &'static str> {
    let mut offset = config(0x34) as u8;
    let mut seen = 0u64;
    let mut msix = false;
    while offset != 0 {
        if !(0x40..=0xfc).contains(&offset) || offset & 3 != 0 {
            return Err("dma-pci-capability-range");
        }
        let bit = 1u64 << ((offset - 0x40) / 4);
        if seen & bit != 0 {
            return Err("dma-pci-capability-cycle");
        }
        seen |= bit;
        let capability = config(offset);
        match capability as u8 {
            0x05 if capability & (1 << 16) != 0 => return Err("dma-msi-enabled"),
            0x11 => {
                if msix || capability & (1 << 31) != 0 {
                    return Err("dma-msix-enabled-or-duplicate");
                }
                msix = true;
            }
            _ => {}
        }
        offset = (capability >> 8) as u8;
    }
    if !msix { return Err("dma-msix-capability-missing"); }
    Ok(())
}

fn wait_status(io: &mut impl DeviceIo, expected: u32) -> Result<(), &'static str> {
    for _ in 0..READY_POLLS {
        let status = io.read(Register::Csts);
        if status == expected { return Ok(()); }
        if status & !1 != 0 { return Err("dma-controller-status"); }
        core::hint::spin_loop();
    }
    Err("dma-controller-transition-timeout")
}

fn queue_registers(io: &mut impl DeviceIo, aqa: u32, asq: u64, acq: u64) {
    for (register, value) in [
        (Register::Aqa, aqa),
        (Register::AsqLow, asq as u32),
        (Register::AsqHigh, (asq >> 32) as u32),
        (Register::AcqLow, acq as u32),
        (Register::AcqHigh, (acq >> 32) as u32),
    ] {
        io.write(register, value);
    }
}

fn queues_match(io: &mut impl DeviceIo, aqa: u32, asq: u64, acq: u64) -> bool {
    io.read(Register::Aqa) == aqa && io.read(Register::AsqLow) == asq as u32
        && io.read(Register::AsqHigh) == (asq >> 32) as u32
        && io.read(Register::AcqLow) == acq as u32
        && io.read(Register::AcqHigh) == (acq >> 32) as u32
}

#[cfg(any(not(io02_nvme_block_read), test))]
fn execute(io: &mut impl DeviceIo, command: u16) -> Result<[u32; 4], &'static str> {
    io.write(Register::Intms, u32::MAX);
    if io.read(Register::Intms) != u32::MAX { return Err("dma-interrupt-mask"); }
    queue_registers(io, AQA, SQ_IOVA, CQ_IOVA);
    if !queues_match(io, AQA, SQ_IOVA, CQ_IOVA) || io.read(Register::Cc) != 0
        || io.read(Register::Csts) != 0 || io.command() != command
    {
        return Err("dma-queue-setup");
    }
    io.write(Register::Cc, CONFIGURATION);
    wait_status(io, 1)?;
    if io.read(Register::Cc) != CONFIGURATION { return Err("dma-enable-readback"); }
    io.set_command(command | BUS_MASTER);
    if io.command() != command | BUS_MASTER { return Err("dma-bus-master-enable"); }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    io.write(Register::SqTail, 1);
    for _ in 0..COMPLETION_POLLS {
        let cqe = io.completion();
        if cqe[3] & (1 << 16) != 0 {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            return Ok(io.completion());
        }
        core::hint::spin_loop();
    }
    Err("dma-completion-timeout")
}

fn stop(io: &mut impl DeviceIo, command: u16) -> Result<(), &'static str> {
    // Clear BME before every post-enable return. A failed readback retains
    // every page and translation for host termination.
    io.set_command(command);
    if io.command() != command { return Err("dma-bus-master-disable"); }
    let cc = io.read(Register::Cc);
    let status = io.read(Register::Csts);
    match (cc, status) {
        (CONFIGURATION, 1) => {
            io.write(Register::Cc, CONFIGURATION & !1);
            wait_status(io, 0)?;
        }
        (0, 0) => {}
        _ => return Err("dma-stop-uncertain-state"),
    }
    if io.read(Register::Cc) != 0 || io.read(Register::Csts) != 0 {
        return Err("dma-stop-readback");
    }
    queue_registers(io, 0, 0, 0);
    if !queues_match(io, 0, 0, 0) || io.command() != command {
        return Err("dma-final-queue-readback");
    }
    Ok(())
}

#[cfg(any(not(any(io02_nvme_dma_revoke, io02_nvme_block_read)), test))]
fn cycle(io: &mut impl DeviceIo, denied: bool) -> Result<Observation, &'static str> {
    let command = io.command();
    if command == u16::MAX || command & 6 != 2 || io.read(Register::Cc) != 0
        || io.read(Register::Csts) != 0 || io.fault() != (0, 0, 0)
    {
        return Err("dma-initial-state");
    }
    let operation = execute(io, command);
    let cleanup = containment::CleanupOutcome::from_result(stop(io, command));
    let cqe = containment::AttemptOutcome { operation, cleanup }.into_legacy()?;
    // The pinned nvme_tx path discards the failed payload MemTxResult.
    // A successful CQE is expected in both arms; the VT-d fault and canary
    // establish denial independently.
    if cqe != [0, 0, 1, (1 << 16) | u32::from(CID)] {
        return Err("dma-completion-record");
    }
    let (fsts, fault_lo, fault_hi) = io.fault();
    if denied {
        if fsts != 2 || fault_lo != DATA_IOVA || fault_hi != EXPECTED_FAULT
            || !io.canary_unchanged()
        {
            return Err("dma-denial-evidence");
        }
    } else if (fsts, fault_lo, fault_hi) != (0, 0, 0) || !io.payload_valid() {
        return Err("dma-allowed-evidence");
    }
    Ok(Observation { cq_status: (cqe[3] >> 16) as u16, fsts, fault_lo, fault_hi })
}

#[cfg(not(test))]
pub(super) fn run(
    handoff: &crate::uefi::Handoff, bar: u64, asq: u64, acq: u64,
) -> Result<(), &'static str> {
    use core::ptr;
    use crate::paging::{Range, validate_range};

    #[repr(C, align(4096))]
    struct Data([u8; PAGE_BYTES]);
    static mut DATA: Data = Data([0; PAGE_BYTES]);
    let data = ptr::addr_of_mut!(DATA).cast::<u8>();
    let address = data.addr() as u64;
    let mut pages = [Range { start: 0, end: 0 }; 3];
    for (output, start) in pages.iter_mut().zip([asq, acq, address]) {
        if start == 0 || start & 4095 != 0 { return Err("dma-page-alignment"); }
        *output = Range::checked(start, PAGE_BYTES as u64).map_err(|error| error.label())?;
        validate_range(*output, handoff.physical_bits).map_err(|error| error.label())?;
        if output.start < handoff.image.start || output.end > handoff.image.end
            || output.end > crate::paging::LOW_LIMIT
        {
            return Err("dma-page-ownership");
        }
    }
    if pages[0].overlaps(pages[1]) || pages[0].overlaps(pages[2]) || pages[1].overlaps(pages[2]) {
        return Err("dma-page-alias");
    }
    interrupts_disabled(|offset| {
        // SAFETY: the exact endpoint was admitted before the old queue cycle.
        unsafe { super::super::read_config(0x8001_0000 | u32::from(offset)) }
    })?;
    // SAFETY: the prior BAR probe admitted this fixed model, and the CPU owns CR3.
    unsafe { crate::cpu::prepare_nvme_doorbell(handoff, bar) }?;
    for page in [asq, acq] {
        for index in 0..PAGE_BYTES / 4 {
            // SAFETY: these distinct whole pages belong to the loaded image.
            unsafe { ptr::without_provenance_mut::<u32>(page as usize).add(index).write_volatile(0) };
        }
    }
    for index in 0..PAGE_BYTES {
        // SAFETY: DATA is a dedicated static page, retained through VM exit.
        unsafe { data.add(index).write_volatile(0xa5) };
    }
    for (index, word) in identify_command().into_iter().enumerate() {
        // SAFETY: the 64-byte command occupies the first entry of the owned SQ.
        unsafe { ptr::without_provenance_mut::<u32>(asq as usize).add(index).write_volatile(word) };
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    #[cfg(io02_nvme_block_read)]
    { block_read::run(handoff, &mut Hardware { bar, acq, data }, asq, address) }
    #[cfg(not(io02_nvme_block_read))]
    {
        let denied = cfg!(io02_dma_denied);
        let root = crate::io02_vtd::activate_dma_test(handoff, asq, acq, address, denied)?;
        let mut device = Hardware { bar, acq, data };
        #[cfg(io02_nvme_dma_revoke)]
        { revoke::run(handoff, &mut device, asq, root, address) }
        #[cfg(not(io02_nvme_dma_revoke))]
        {
            let _ = root;
            let observed = cycle(&mut device, denied)?;
            let mode = if denied { "denied" } else { "allowed" };
            crate::diagnostics::print(format_args!(
                "TESSRYN_IO02_DMA_TEST mode={mode} data={address:#018x} cq_status={:#06x} fsts={:#010x} fault_lo={:#018x} fault_hi={:#018x} bme=0\n",
                observed.cq_status, observed.fsts, observed.fault_lo, observed.fault_hi,
            ));
            #[cfg(io02_nvme_namespace)]
            {
                // SAFETY: transport shutdown completed; DATA remains image-owned and
                // retained. Namespace parsing cannot authorize further commands.
                let geometry = namespace::identify(|index| unsafe { data.add(index).read_volatile() })?;
                namespace::report(geometry);
            }
            Ok(())
        }
    }
}

#[cfg(not(test))]
struct Hardware { bar: u64, acq: u64, data: *mut u8 }

#[cfg(not(test))]
impl Hardware {
    fn completion_at(&self, slot: usize) -> [u32; 4] {
        let mut entry = [0; 4];
        // SAFETY: callers use only slots admitted by their two/four-entry profile
        // in the retained, image-owned CQ page.
        let pointer = core::ptr::without_provenance::<u32>(self.acq as usize + slot * 16);
        entry[3] = unsafe { pointer.add(3).read_volatile() };
        if entry[3] & (1 << 16) == 0 { return entry; }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        for (index, word) in entry[..3].iter_mut().enumerate() {
            // SAFETY: observe the phase before loading other CQE fields.
            *word = unsafe { pointer.add(index).read_volatile() };
        }
        entry
    }
}

#[cfg(not(test))]
impl DeviceIo for Hardware {
    fn command(&mut self) -> u16 {
        // SAFETY: exact admitted endpoint on the sole masked BSP.
        unsafe { super::super::read_config(0x8001_0004) as u16 }
    }
    fn set_command(&mut self, value: u16) {
        // SAFETY: word-only Command access leaves Status W1C bits untouched.
        unsafe { super::super::write_config_command(super::CONTROLLER, value) };
    }
    fn read(&mut self, register: Register) -> u32 {
        // SAFETY: the admitted UC register/doorbell pages contain every offset.
        unsafe { core::ptr::without_provenance::<u32>(self.bar as usize + register as usize).read_volatile() }
    }
    fn write(&mut self, register: Register, value: u32) {
        // SAFETY: typed offsets restrict writes to this single controller.
        unsafe { core::ptr::without_provenance_mut::<u32>(self.bar as usize + register as usize).write_volatile(value) };
    }
    #[cfg(any(not(io02_nvme_block_read), test))]
    fn completion(&mut self) -> [u32; 4] {
        self.completion_at(0)
    }
    fn fault(&mut self) -> (u32, u64, u64) {
        // SAFETY: the fixed remapper page was admitted and mapped by activation.
        unsafe {
            (core::ptr::without_provenance::<u32>(0xfed9_0034).read_volatile(),
             core::ptr::without_provenance::<u64>(0xfed9_0220).read_volatile(),
             core::ptr::without_provenance::<u64>(0xfed9_0228).read_volatile())
        }
    }
    fn payload_valid(&mut self) -> bool {
        #[cfg(io02_nvme_namespace)]
        {
            // SAFETY: inspect the retained response page only after BME clears.
            return namespace::identify(|index| unsafe { self.data.add(index).read_volatile() })
                .is_ok_and(|geometry| geometry.is_none() == cfg!(io02_namespace_absent));
        }
        #[cfg(not(io02_nvme_namespace))]
        {
            let expected: &[u8; 24] = b"\x36\x1b\xf4\x1aTESSRYN-PCI         ";
            expected.iter().enumerate().all(|(index, expected)| {
                // SAFETY: DATA remains image-owned and has one 4 KiB DMA mapping.
                unsafe { self.data.add(index).read_volatile() == *expected }
            })
        }
    }
    #[cfg(any(not(io02_nvme_block_read), test))]
    fn canary_unchanged(&mut self) -> bool {
        (0..PAGE_BYTES).all(|index| {
            // SAFETY: inspect the entire image-owned page after BME clears.
            unsafe { self.data.add(index).read_volatile() == 0xa5 }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_has_one_command_with_only_the_selected_identity_and_one_pointer() {
        let mut expected = [0; 16];
        expected[0] = 0x0037_0006;
        expected[6] = 0x0100_2000;
        if cfg!(io02_nvme_namespace) {
            expected[1] = 1;
        } else {
            expected[10] = 1;
        }
        assert_eq!(identify_command(), expected);
    }

    #[test]
    fn msi_and_msix_must_be_disabled_and_capability_walk_is_bounded() {
        let valid = |offset| match offset { 0x34 => 0x40, 0x40 => 0x0000_8011, 0x80 => 0x10, _ => 0 };
        assert!(interrupts_disabled(valid).is_ok());
        for value in [0x8000_0011, 0x0001_0005, 0x0000_4011] {
            assert!(interrupts_disabled(|offset| if offset == 0x34 { 0x40 } else { value }).is_err());
        }
        assert!(interrupts_disabled(|_| 0x41).is_err());
        assert!(interrupts_disabled(|_| 0).is_err());
    }

    struct Fake {
        command: u16,
        registers: [u32; 9],
        completion: [u32; 4],
        fault: (u32, u64, u64),
        denied: bool,
        timeout: bool,
        corrupt_canary: bool,
        corrupt_payload: bool,
        corrupt_fault: bool,
        stall_enable: bool,
        transitions: Vec<(Register, u32, u16)>,
    }
    impl Fake {
        fn new(denied: bool) -> Self {
            Self { command: 0x402, registers: [0; 9], completion: [0; 4],
                   fault: (0, 0, 0), denied, timeout: false, corrupt_canary: false, corrupt_payload: false,
                   corrupt_fault: false, stall_enable: false, transitions: Vec::new() }
        }
        fn index(register: Register) -> usize {
            match register {
                Register::Intms => 0, Register::Cc => 1, Register::Csts => 2, Register::Aqa => 3,
                Register::AsqLow => 4, Register::AsqHigh => 5, Register::AcqLow => 6,
                Register::AcqHigh => 7, Register::SqTail => 8,
            }
        }
    }
    impl DeviceIo for Fake {
        fn command(&mut self) -> u16 { self.command }
        fn set_command(&mut self, value: u16) { self.command = value; }
        fn read(&mut self, register: Register) -> u32 { self.registers[Self::index(register)] }
        fn write(&mut self, register: Register, value: u32) {
            self.transitions.push((register, value, self.command));
            self.registers[Self::index(register)] = value;
            match (register, value) {
                (Register::Cc, CONFIGURATION) => self.registers[2] = u32::from(!self.stall_enable),
                (Register::Cc, _) => { self.registers[1] = 0; self.registers[2] = 0; }
                (Register::SqTail, 1) if !self.timeout => {
                    self.completion = [0, 0, 1, 0x0001_0037];
                    if self.denied {
                        self.fault = (2, DATA_IOVA, EXPECTED_FAULT ^ u64::from(self.corrupt_fault));
                    }
                }
                _ => {}
            }
        }
        fn completion(&mut self) -> [u32; 4] { self.completion }
        fn fault(&mut self) -> (u32, u64, u64) { self.fault }
        fn payload_valid(&mut self) -> bool { !self.denied && !self.corrupt_payload }
        fn canary_unchanged(&mut self) -> bool { self.denied && !self.corrupt_canary }
    }

    #[test]
    fn both_completed_arms_stop_bus_mastering_before_disable_and_scrub() {
        for denied in [false, true] {
            let mut io = Fake::new(denied);
            assert!(cycle(&mut io, denied).is_ok());
            assert_eq!(io.command, 0x402);
            assert_eq!(io.registers[1..8], [0; 7]);
            let bell = io.transitions.iter().position(|r| r.0 == Register::SqTail).unwrap();
            assert_eq!(io.transitions[bell], (Register::SqTail, 1, 0x406));
            assert!(io.transitions[bell + 1..].iter().all(|row| row.2 & BUS_MASTER == 0));
        }
    }

    #[test]
    fn completion_timeout_still_disables_bus_master_and_clears_known_ready_queues() {
        let mut io = Fake::new(false);
        io.timeout = true;
        assert_eq!(cycle(&mut io, false), Err("dma-completion-timeout"));
        assert_eq!(io.command, 0x402);
        assert_eq!(io.registers[1..8], [0; 7]);
    }

    #[test]
    fn malformed_allowed_payload_is_rejected_after_bus_master_and_queues_stop() {
        let mut io = Fake::new(false);
        io.corrupt_payload = true;
        assert_eq!(cycle(&mut io, false), Err("dma-allowed-evidence"));
        assert_eq!(io.command, 0x402);
        assert_eq!(io.registers[1..8], [0; 7]);
        let bell = io.transitions.iter().position(|row| row.0 == Register::SqTail).unwrap();
        assert!(io.transitions[bell + 1..].iter().all(|row| row.2 & BUS_MASTER == 0));
    }

    #[test]
    fn unknown_initial_state_makes_no_mutation() {
        let mut io = Fake::new(false);
        io.command |= BUS_MASTER;
        assert_eq!(cycle(&mut io, false), Err("dma-initial-state"));
        assert!(io.transitions.is_empty());
    }

    #[test]
    fn denial_requires_both_exact_requester_fault_and_intact_canary_after_completion() {
        for corrupt_fault in [false, true] {
            let mut io = Fake::new(true);
            io.corrupt_fault = corrupt_fault;
            io.corrupt_canary = !corrupt_fault;
            assert_eq!(cycle(&mut io, true), Err("dma-denial-evidence"));
            assert_eq!(io.command, 0x402);
            assert_eq!(io.registers[1..8], [0; 7]);
        }
    }

    #[test]
    fn unresolved_enable_transition_keeps_queues_and_never_clears_en() {
        let mut io = Fake::new(false);
        io.stall_enable = true;
        assert_eq!(cycle(&mut io, false), Err("dma-stop-uncertain-state"));
        assert_eq!(io.command, 0x402);
        assert_eq!(io.registers[1], CONFIGURATION);
        assert_eq!(io.registers[3], AQA);
        assert!(!io.transitions.iter().any(|row| row.0 == Register::SqTail));
        assert_eq!(io.transitions.iter().filter(|row| row.0 == Register::Cc).count(), 1);
    }
}
