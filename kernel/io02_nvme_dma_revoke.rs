//! Two bounded Identify commands separated by a payload mapping update.

use super::{BUS_MASTER, COMPLETION_POLLS, CONFIGURATION, DATA_IOVA, DeviceIo,
            EXPECTED_FAULT, Register};
use super::containment::{AttemptOutcome, CleanupOutcome};

const SECOND_CID: u16 = 0x0038;
const IOTLB_COMPLETED: u64 = 0x1200_0000_0000_0000;
#[cfg(not(test))]
const CONTROL_POLLS: usize = 100_000_000;

#[cfg(not(test))]
#[repr(usize)]
enum Doorbell { CqHead = 0x1004 }

trait RevocationIo {
    type Device: DeviceIo;
    fn device(&mut self) -> &mut Self::Device;
    fn checkpoint(&mut self, revoked: bool) -> Result<(), &'static str>;
    fn acknowledge_first(&mut self);
    fn update_mapping(&mut self, revoked: bool) -> Result<u64, &'static str>;
    fn reset_payload(&mut self) -> Result<(), &'static str>;
    fn prepare_second(&mut self);
    fn second_completion(&mut self) -> [u32; 4];
}

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    iotlb: u64,
    cq_status: u16,
    fsts: u32,
    fault_lo: u64,
    fault_hi: u64,
}

fn bus_master_off(io: &mut impl DeviceIo, command: u16) -> Result<(), &'static str> {
    io.set_command(command);
    if io.command() != command { return Err("revoke-bus-master-disable"); }
    Ok(())
}

fn transfer_pair(
    io: &mut impl RevocationIo, command: u16, revoked: bool, timeout_control: bool,
) -> Result<Observation, &'static str> {
    let first = super::execute(io.device(), command)?;
    bus_master_off(io.device(), command)?;
    if first != [0, 0, 1, 0x0001_0037] {
        return Err("revoke-first-completion");
    }
    if io.device().fault() != (0, 0, 0) || !io.device().payload_valid()
        || io.device().read(Register::Cc) != CONFIGURATION
        || io.device().read(Register::Csts) != 1
        || !super::queues_match(io.device(), super::AQA, super::SQ_IOVA, super::CQ_IOVA)
    {
        return Err("revoke-first-evidence");
    }
    // No mutation of queues, tables or payload occurs while the host captures
    // the actual first response. Only the fixed COM1 resume byte releases us.
    io.checkpoint(revoked)?;
    // The dedicated timeout image never publishes a second command, including
    // when a host unexpectedly supplies the ordinary release byte.
    if timeout_control { return Err("revoke-control-unexpected-resume"); }
    if io.device().command() != command { return Err("revoke-checkpoint-bus-master"); }
    // A two-entry CQ is full after one unacknowledged completion. Advance its
    // head to 1 before posting the next command; its second slot still uses P=1.
    io.acknowledge_first();
    let iotlb = io.update_mapping(revoked)?;
    if iotlb != IOTLB_COMPLETED { return Err("revoke-invalidate-readback"); }
    io.reset_payload()?;
    if !io.device().canary_unchanged() { return Err("revoke-canary-reset"); }
    io.prepare_second();
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    if io.device().command() != command
        || io.device().read(Register::Cc) != CONFIGURATION
        || io.device().read(Register::Csts) != 1 || io.device().fault() != (0, 0, 0)
    {
        return Err("revoke-second-initial-state");
    }
    io.device().set_command(command | BUS_MASTER);
    if io.device().command() != command | BUS_MASTER { return Err("revoke-bus-master-enable"); }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    io.device().write(Register::SqTail, 0); // Slot 1 published, two-entry SQ wraps.
    let mut completed = None;
    for _ in 0..COMPLETION_POLLS {
        let entry = io.second_completion();
        if entry[3] & (1 << 16) != 0 {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            completed = Some(io.second_completion());
            break;
        }
        core::hint::spin_loop();
    }
    bus_master_off(io.device(), command)?;
    let cqe = completed.ok_or("revoke-second-completion-timeout")?;
    if cqe != [0, 0, 0, (1 << 16) | u32::from(SECOND_CID)] {
        return Err("revoke-second-completion");
    }
    let (fsts, fault_lo, fault_hi) = io.device().fault();
    if revoked {
        // The pinned Identify implementation ignores payload MemTxResult, so
        // status=success is expected. Fault + complete canary establish denial.
        if (fsts, fault_lo, fault_hi) != (2, DATA_IOVA, EXPECTED_FAULT)
            || !io.device().canary_unchanged()
        {
            return Err("revoke-denial-evidence");
        }
    } else if (fsts, fault_lo, fault_hi) != (0, 0, 0) || !io.device().payload_valid() {
        return Err("revoke-retained-evidence");
    }
    Ok(Observation { iotlb, cq_status: (cqe[3] >> 16) as u16, fsts, fault_lo, fault_hi })
}

fn attempt(
    io: &mut impl RevocationIo, revoked: bool, timeout_control: bool,
) -> AttemptOutcome<Observation> {
    let command = io.device().command();
    if command == u16::MAX || command & 6 != 2 || io.device().read(Register::Cc) != 0
        || io.device().read(Register::Csts) != 0 || io.device().fault() != (0, 0, 0)
    {
        // Unknown initial state is refused without claiming attempted cleanup.
        return AttemptOutcome::refused("revoke-initial-state");
    }
    let operation = transfer_pair(io, command, revoked, timeout_control);
    // This also runs after UART, mapping, timeout and evidence failures. Clear
    // BME first, then disable/scrub only a known controller state. Retain every
    // page, table, RTADDR and TE bit through host termination on every path.
    let cleanup = CleanupOutcome::from_result(super::stop(io.device(), command));
    AttemptOutcome { operation, cleanup }
}

#[cfg(any(not(io02_nvme_dma_timeout), test))]
fn cycle(io: &mut impl RevocationIo, revoked: bool) -> Result<Observation, &'static str> {
    let observed = attempt(io, revoked, false).into_legacy()?;
    if io.device().fault() != (observed.fsts, observed.fault_lo, observed.fault_hi)
        || (revoked && !io.device().canary_unchanged())
        || (!revoked && !io.device().payload_valid())
    {
        return Err("revoke-final-evidence");
    }
    Ok(observed)
}

#[cfg(any(io02_nvme_dma_timeout, test))]
fn timeout_result(
    io: &mut impl RevocationIo, outcome: &AttemptOutcome<Observation>,
) -> Result<(), &'static str> {
    match outcome.cleanup {
        CleanupOutcome::RetainedUnresolved { reason } => Err(reason),
        CleanupOutcome::ControllerDisabledAdminRegistersCleared => match &outcome.operation {
            Err("revoke-uart-resume-timeout") => {
                if io.device().fault() != (0, 0, 0) || !io.device().payload_valid() {
                    return Err("revoke-timeout-final-evidence");
                }
                Ok(())
            }
            Err(reason) => Err(*reason),
            Ok(_) => Err("revoke-control-timeout-not-observed"),
        },
    }
}

#[cfg(test)]
fn timeout_control(io: &mut impl RevocationIo) -> Result<(), &'static str> {
    let outcome = attempt(io, false, true);
    timeout_result(io, &outcome)
}

trait SerialIo {
    fn status(&mut self) -> u8;
    fn receive(&mut self) -> u8;
}

fn empty_receiver(serial: &mut impl SerialIo) -> Result<(), &'static str> {
    let status = serial.status();
    if status & 0x1e != 0 { return Err("revoke-uart-error"); }
    if status & 1 != 0 { return Err("revoke-uart-input-before-checkpoint"); }
    Ok(())
}

fn wait_resume(serial: &mut impl SerialIo, budget: usize) -> Result<(), &'static str> {
    for _ in 0..budget {
        let status = serial.status();
        if status & 0x1e != 0 { return Err("revoke-uart-error"); }
        if status & 1 != 0 {
            if serial.receive() != b'R' { return Err("revoke-uart-resume-byte"); }
            let status = serial.status();
            if status & 0x1e != 0 { return Err("revoke-uart-error"); }
            if status & 1 != 0 { return Err("revoke-uart-extra-input"); }
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err("revoke-uart-resume-timeout")
}

#[cfg(not(test))]
struct Serial;

#[cfg(not(test))]
impl SerialIo for Serial {
    fn status(&mut self) -> u8 {
        let value: u8;
        // SAFETY: only the dedicated emulator image grants COM1 port access.
        unsafe { core::arch::asm!("in al, dx", in("dx") 0x3fdu16, out("al") value,
                                 options(nomem, nostack, preserves_flags)) };
        value
    }
    fn receive(&mut self) -> u8 {
        let value: u8;
        // SAFETY: the caller first observed DR on this admitted COM1 receiver.
        unsafe { core::arch::asm!("in al, dx", in("dx") 0x3f8u16, out("al") value,
                                 options(nomem, nostack, preserves_flags)) };
        value
    }
}

#[cfg(not(test))]
struct Hardware<'a> {
    device: &'a mut super::Hardware,
    handoff: &'a crate::uefi::Handoff,
    asq: u64,
    root: u64,
    data: u64,
}

#[cfg(not(test))]
impl RevocationIo for Hardware<'_> {
    type Device = super::Hardware;
    fn device(&mut self) -> &mut Self::Device { self.device }
    fn checkpoint(&mut self, revoked: bool) -> Result<(), &'static str> {
        let mut serial = Serial;
        empty_receiver(&mut serial)?;
        let case = if revoked { "revoked" } else { "retained" };
        crate::diagnostics::print(format_args!(
            "TESSRYN_IO02_DMA_REVOKE_CHECKPOINT case={case} data={:#018x} cid=0x0037 cq_status=0x0001 bme=0 await=R\n", self.data,
        ));
        // A poll bound does not advance while QMP pauses the CPU. The host also
        // imposes its whole-process deadline and kills the owned process group.
        wait_resume(&mut serial, CONTROL_POLLS)
    }
    fn acknowledge_first(&mut self) {
        // SAFETY: the admitted UC doorbell page includes CQ0 Head at +0x1004.
        unsafe {
            core::ptr::without_provenance_mut::<u32>(self.device.bar as usize + Doorbell::CqHead as usize).write_volatile(1);
        }
    }
    fn update_mapping(&mut self, revoked: bool) -> Result<u64, &'static str> {
        // SAFETY: transfer_pair observed CQ37 and verified BME off twice before
        // this call. The static root and exact geometry are checked by VT-d.
        unsafe { crate::io02_vtd::update_dma_test_payload(
            self.handoff, self.root, self.asq, self.device.acq, self.data, revoked,
        ) }
    }
    fn reset_payload(&mut self) -> Result<(), &'static str> {
        for index in 0..super::PAGE_BYTES {
            // SAFETY: the retained image-owned page has no in-flight DMA.
            unsafe { self.device.data.add(index).write_volatile(0xa5) };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn prepare_second(&mut self) {
        let mut command = super::identify_command();
        command[0] = 6 | (u32::from(SECOND_CID) << 16);
        for (index, word) in command.into_iter().enumerate() {
            // SAFETY: append at SQ slot 1, leaving the first command intact.
            unsafe {
                core::ptr::without_provenance_mut::<u32>(self.asq as usize)
                    .add(16 + index).write_volatile(word);
            }
        }
    }
    fn second_completion(&mut self) -> [u32; 4] { self.device.completion_at(1) }
}

#[cfg(not(test))]
pub(super) fn run(
    handoff: &crate::uefi::Handoff,
    device: &mut super::Hardware,
    asq: u64,
    root: u64,
    data: u64,
) -> Result<(), &'static str> {
    #[cfg(io02_nvme_dma_timeout)]
    {
        let mut io = Hardware { device, handoff, asq, root, data };
        let outcome = attempt(&mut io, false, true);
        // Emit both original outcomes even when cleanup or later evidence
        // validation rejects the dedicated control. Never infer BME on failure.
        crate::diagnostics::print(format_args!("{}\n", outcome.report()));
        timeout_result(&mut io, &outcome)
    }
    #[cfg(not(io02_nvme_dma_timeout))]
    {
        let revoked = cfg!(io02_dma_revoked);
        let observed = cycle(&mut Hardware { device, handoff, asq, root, data }, revoked)?;
        let case = if revoked { "revoked" } else { "retained" };
        crate::diagnostics::print(format_args!(
            "TESSRYN_IO02_DMA_REVOKE case={case} data={data:#018x} cid=0x0038 cq_status={:#06x} iotlb={:#018x} fsts={:#010x} fault_lo={:#018x} fault_hi={:#018x} bme=0\n",
            observed.cq_status, observed.iotlb, observed.fsts, observed.fault_lo, observed.fault_hi,
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event { Command(u16), Register(Register, u32, u16), Checkpoint, Ack, Update(bool), Reset, Prepare }

    struct Fake {
        command: u16,
        registers: [u32; 9],
        first: [u32; 4],
        second: [u32; 4],
        fault: (u32, u64, u64),
        payload: bool,
        canary: bool,
        revoked: bool,
        fail: Option<&'static str>,
        cleanup_failure: bool,
        events: Vec<Event>,
    }
    impl Fake {
        fn new() -> Self {
            Self { command: 0x402, registers: [0; 9], first: [0; 4], second: [0; 4],
                   fault: (0, 0, 0), payload: false, canary: true, revoked: false,
                   fail: None, cleanup_failure: false, events: Vec::new() }
        }
        fn index(register: Register) -> usize {
            match register {
                Register::Intms => 0, Register::Cc => 1, Register::Csts => 2, Register::Aqa => 3,
                Register::AsqLow => 4, Register::AsqHigh => 5, Register::AcqLow => 6,
                Register::AcqHigh => 7, Register::SqTail => 8,
            }
        }
        fn second_submitted(&self) -> bool {
            self.events.iter().any(|row| matches!(row, Event::Register(Register::SqTail, 0, _)))
        }
        fn assert_stopped(&self) {
            assert_eq!(self.command, 0x402);
            assert_eq!(self.registers[1..8], [0; 7]);
        }
    }
    impl DeviceIo for Fake {
        fn command(&mut self) -> u16 { self.command }
        fn set_command(&mut self, value: u16) {
            self.events.push(Event::Command(value));
            self.command = value;
        }
        fn read(&mut self, register: Register) -> u32 { self.registers[Self::index(register)] }
        fn write(&mut self, register: Register, value: u32) {
            self.events.push(Event::Register(register, value, self.command));
            self.registers[Self::index(register)] = value;
            match (register, value) {
                (Register::Cc, CONFIGURATION) => self.registers[2] = 1,
                (Register::Cc, _) => {
                    if !self.cleanup_failure {
                        self.registers[1] = 0;
                        self.registers[2] = 0;
                    } else {
                        self.registers[1] = CONFIGURATION;
                    }
                    if self.fail == Some("cleanup-canary") { self.canary = false; }
                    if self.fail == Some("timeout-final-payload") { self.payload = false; }
                }
                (Register::SqTail, 1) => {
                    self.first = [0, 0, 1, 0x0001_0037];
                    self.payload = self.fail != Some("first-payload");
                    self.canary = false;
                }
                (Register::SqTail, 0) => {
                    assert_eq!(self.command & BUS_MASTER, BUS_MASTER);
                    assert!(self.events.iter().any(|row| *row == Event::Prepare));
                    if self.fail != Some("second-timeout") {
                        self.second = [0, 0, 0, 0x0001_0038];
                        if self.fail == Some("second-cid") { self.second[3] ^= 1; }
                        if self.fail == Some("second-phase") { self.second[3] &= !(1 << 16); }
                        if self.revoked {
                            self.fault = (2, DATA_IOVA, EXPECTED_FAULT);
                            if self.fail == Some("fault") { self.fault.2 ^= 1; }
                            if self.fail == Some("canary") { self.canary = false; }
                        } else {
                            self.payload = self.fail != Some("second-payload");
                            self.canary = false;
                        }
                    }
                }
                _ => {}
            }
        }
        fn completion(&mut self) -> [u32; 4] { self.first }
        fn fault(&mut self) -> (u32, u64, u64) { self.fault }
        fn payload_valid(&mut self) -> bool { self.payload }
        fn canary_unchanged(&mut self) -> bool { self.canary }
    }
    impl RevocationIo for Fake {
        type Device = Self;
        fn device(&mut self) -> &mut Self { self }
        fn checkpoint(&mut self, _: bool) -> Result<(), &'static str> {
            assert_eq!(self.command & BUS_MASTER, 0);
            assert_eq!(self.registers[1], CONFIGURATION);
            self.events.push(Event::Checkpoint);
            if self.fail == Some("checkpoint") { return Err("injected-checkpoint"); }
            if matches!(self.fail, Some("timeout" | "timeout-final-payload")) {
                let mut serial = Uart { input: Vec::new(), errors: 0, statuses: 0 };
                empty_receiver(&mut serial)?;
                return wait_resume(&mut serial, 3);
            }
            Ok(())
        }
        fn acknowledge_first(&mut self) {
            assert_eq!(self.command & BUS_MASTER, 0);
            assert_eq!(self.events.last(), Some(&Event::Checkpoint));
            self.events.push(Event::Ack);
        }
        fn update_mapping(&mut self, revoked: bool) -> Result<u64, &'static str> {
            assert_eq!(self.command & BUS_MASTER, 0);
            assert_eq!(self.events.last(), Some(&Event::Ack));
            self.events.push(Event::Update(revoked));
            self.revoked = revoked;
            if self.fail == Some("invalidation") { return Err("injected-invalidation-timeout"); }
            if self.fail == Some("iotlb") { return Ok(0); }
            Ok(IOTLB_COMPLETED)
        }
        fn reset_payload(&mut self) -> Result<(), &'static str> {
            assert_eq!(self.command & BUS_MASTER, 0);
            self.events.push(Event::Reset);
            self.canary = self.fail != Some("reset");
            self.payload = false;
            Ok(())
        }
        fn prepare_second(&mut self) {
            assert_eq!(self.command & BUS_MASTER, 0);
            assert!(self.canary);
            self.events.push(Event::Prepare);
        }
        fn second_completion(&mut self) -> [u32; 4] { self.second }
    }

    #[test]
    fn both_arms_pause_before_changes_ack_and_wrap_the_two_entry_queues() {
        for revoked in [false, true] {
            let mut io = Fake::new();
            let observed = cycle(&mut io, revoked).unwrap();
            assert_eq!(observed.iotlb, IOTLB_COMPLETED);
            assert_eq!(observed.cq_status, 1);
            assert_eq!(observed.fsts, if revoked { 2 } else { 0 });
            io.assert_stopped();
            let first = io.events.iter().position(|event| *event == Event::Register(Register::SqTail, 1, 0x406)).unwrap();
            let checkpoint = io.events.iter().position(|event| *event == Event::Checkpoint).unwrap();
            let prepare = io.events.iter().position(|event| *event == Event::Prepare).unwrap();
            let second = io.events.iter().position(|event| *event == Event::Register(Register::SqTail, 0, 0x406)).unwrap();
            assert!(first < checkpoint && checkpoint < prepare && prepare < second);
            assert_eq!(&io.events[checkpoint..=prepare], [Event::Checkpoint, Event::Ack,
                       Event::Update(revoked), Event::Reset, Event::Prepare]);
            assert_eq!(io.events[second - 1], Event::Command(0x406));
            assert_eq!(io.events[second + 1], Event::Command(0x402));
            assert_eq!(io.first, [0, 0, 1, 0x0001_0037]);
            assert_eq!(io.second, [0, 0, 0, 0x0001_0038]);
        }
    }

    #[test]
    fn initial_unknown_state_does_not_mutate_or_submit() {
        let mut io = Fake::new();
        io.command |= BUS_MASTER;
        let outcome = attempt(&mut io, true, false);
        assert_eq!(outcome.operation, Err("revoke-initial-state"));
        assert_eq!(outcome.cleanup,
                   CleanupOutcome::RetainedUnresolved { reason: "revoke-initial-state" });
        assert_eq!(outcome.into_legacy(), Err("revoke-initial-state"));
        assert!(io.events.is_empty());
    }

    #[test]
    fn timeout_control_preserves_the_first_transfer_and_never_prepares_a_second() {
        let mut io = Fake::new();
        io.fail = Some("timeout");
        let outcome = attempt(&mut io, false, true);
        assert_eq!(outcome.operation, Err("revoke-uart-resume-timeout"));
        assert_eq!(outcome.cleanup, CleanupOutcome::ControllerDisabledAdminRegistersCleared);
        assert_eq!(io.first, [0, 0, 1, 0x0001_0037]);
        assert_eq!(io.second, [0; 4]);
        assert!(io.payload);
        assert_eq!(io.fault, (0, 0, 0));
        assert!(!io.events.iter().any(|event| matches!(event,
            Event::Ack | Event::Update(_) | Event::Reset | Event::Prepare)));
        assert!(!io.second_submitted());
        io.assert_stopped();

        let mut dedicated = Fake::new();
        dedicated.fail = Some("timeout");
        assert_eq!(timeout_control(&mut dedicated), Ok(()));
        dedicated.assert_stopped();
        assert!(!dedicated.second_submitted());

        let mut ordinary = Fake::new();
        ordinary.fail = Some("timeout");
        assert_eq!(cycle(&mut ordinary, false), Err("revoke-uart-resume-timeout"));
    }

    #[test]
    fn operation_and_cleanup_failures_remain_distinct_and_cleanup_takes_legacy_priority() {
        let mut io = Fake::new();
        io.fail = Some("timeout");
        io.cleanup_failure = true;
        let outcome = attempt(&mut io, false, true);
        assert_eq!(outcome.operation, Err("revoke-uart-resume-timeout"));
        assert_eq!(outcome.cleanup, CleanupOutcome::RetainedUnresolved {
            reason: "dma-controller-transition-timeout",
        });
        assert_eq!(outcome.report().to_string(),
            "TESSRYN_IO02_CONTAINMENT operation=control_timeout operation_reason=revoke-uart-resume-timeout cleanup=retained_unresolved cleanup_reason=dma-controller-transition-timeout dma_disposition=reserved_until_vm_exit bme=unresolved");
        assert_eq!(outcome.into_legacy(), Err("dma-controller-transition-timeout"));
        assert_eq!(io.command, 0x402);
        assert_eq!(io.registers[1], CONFIGURATION);
        assert_eq!(io.registers[3], super::super::AQA);
        assert!(!io.second_submitted());

        let mut dedicated = Fake::new();
        dedicated.fail = Some("timeout");
        dedicated.cleanup_failure = true;
        assert_eq!(timeout_control(&mut dedicated), Err("dma-controller-transition-timeout"));
    }

    #[test]
    fn timeout_control_rejects_resume_other_errors_and_changed_final_payload() {
        for (failure, expected) in [(None, "revoke-control-unexpected-resume"),
            (Some("checkpoint"), "injected-checkpoint"),
            (Some("timeout-final-payload"), "revoke-timeout-final-evidence")]
        {
            let mut io = Fake::new();
            io.fail = failure;
            assert_eq!(timeout_control(&mut io), Err(expected));
            assert!(!io.second_submitted());
            io.assert_stopped();
        }
    }

    #[test]
    fn final_payload_rejection_preserves_the_attempted_operation_and_cleanup_report() {
        let mut io = Fake::new();
        io.fail = Some("timeout-final-payload");
        let outcome = attempt(&mut io, false, true);
        let report = outcome.report();
        assert_eq!(timeout_result(&mut io, &outcome), Err("revoke-timeout-final-evidence"));
        assert_eq!(outcome.operation, Err("revoke-uart-resume-timeout"));
        assert_eq!(outcome.cleanup, CleanupOutcome::ControllerDisabledAdminRegistersCleared);
        assert_eq!(outcome.report(), report);
        assert!(!io.second_submitted());
        io.assert_stopped();
    }

    #[test]
    fn checkpoint_invalidation_and_canary_reset_failures_never_submit_second() {
        for (failure, expected) in [("first-payload", "revoke-first-evidence"),
            ("checkpoint", "injected-checkpoint"), ("invalidation", "injected-invalidation-timeout"),
            ("iotlb", "revoke-invalidate-readback"), ("reset", "revoke-canary-reset")]
        {
            let mut io = Fake::new();
            io.fail = Some(failure);
            assert_eq!(cycle(&mut io, true), Err(expected));
            assert!(!io.second_submitted());
            io.assert_stopped();
        }
    }

    #[test]
    fn timeout_or_stale_phase_still_stops_the_controller() {
        for failure in ["second-timeout", "second-phase"] {
            let mut io = Fake::new();
            io.fail = Some(failure);
            assert_eq!(cycle(&mut io, true), Err("revoke-second-completion-timeout"));
            assert!(io.second_submitted());
            io.assert_stopped();
        }
    }

    #[test]
    fn successful_cqe_is_insufficient_without_matching_payload_or_fault_and_canary() {
        for (failure, revoked, expected) in [
            ("fault", true, "revoke-denial-evidence"), ("canary", true, "revoke-denial-evidence"),
            ("second-payload", false, "revoke-retained-evidence"),
            ("second-cid", true, "revoke-second-completion"),
            ("cleanup-canary", true, "revoke-final-evidence"),
        ] {
            let mut io = Fake::new();
            io.fail = Some(failure);
            assert_eq!(cycle(&mut io, revoked), Err(expected));
            io.assert_stopped();
        }
    }

    struct Uart { input: Vec<u8>, errors: u8, statuses: usize }
    impl SerialIo for Uart {
        fn status(&mut self) -> u8 {
            self.statuses += 1;
            self.errors | u8::from(!self.input.is_empty())
        }
        fn receive(&mut self) -> u8 { self.input.remove(0) }
    }

    #[test]
    fn uart_requires_empty_checkpoint_then_exactly_one_resume_byte() {
        let mut serial = Uart { input: Vec::new(), errors: 0, statuses: 0 };
        assert_eq!(empty_receiver(&mut serial), Ok(()));
        serial.input.push(b'R');
        assert_eq!(wait_resume(&mut serial, 4), Ok(()));
        serial.input.push(b'R');
        assert_eq!(empty_receiver(&mut serial), Err("revoke-uart-input-before-checkpoint"));
        serial.input = vec![b'R', b'R'];
        assert_eq!(wait_resume(&mut serial, 4), Err("revoke-uart-extra-input"));
        serial.input = vec![b'X'];
        assert_eq!(wait_resume(&mut serial, 4), Err("revoke-uart-resume-byte"));
    }

    #[test]
    fn uart_errors_and_no_input_are_bounded_failures() {
        for error in [2, 4, 8, 16] {
            let mut serial = Uart { input: vec![b'R'], errors: error, statuses: 0 };
            assert_eq!(empty_receiver(&mut serial), Err("revoke-uart-error"));
            assert_eq!(wait_resume(&mut serial, 4), Err("revoke-uart-error"));
        }
        let mut serial = Uart { input: Vec::new(), errors: 0, statuses: 0 };
        assert_eq!(wait_resume(&mut serial, 4), Err("revoke-uart-resume-timeout"));
        assert_eq!(serial.statuses, 4);
    }
}
