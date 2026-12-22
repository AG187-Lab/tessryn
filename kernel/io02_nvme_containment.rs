//! Keep an attempted operation distinct from bounded controller cleanup.
//!
//! Every outcome retains all image-owned DMA pages and translation tables
//! until VM exit. Successful register cleanup never authorizes page reuse.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CleanupOutcome {
    ControllerDisabledAdminRegistersCleared,
    RetainedUnresolved { reason: &'static str },
}

impl CleanupOutcome {
    pub(super) fn from_result(result: Result<(), &'static str>) -> Self {
        match result {
            Ok(()) => Self::ControllerDisabledAdminRegistersCleared,
            Err(reason) => Self::RetainedUnresolved { reason },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct AttemptOutcome<T> {
    pub(super) operation: Result<T, &'static str>,
    pub(super) cleanup: CleanupOutcome,
}

#[cfg(any(io02_nvme_dma_timeout, test))]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ContainmentReport {
    pub(super) operation: &'static str,
    pub(super) operation_reason: &'static str,
    pub(super) cleanup: &'static str,
    pub(super) cleanup_reason: &'static str,
    pub(super) bme: &'static str,
}

#[cfg(any(io02_nvme_dma_timeout, test))]
impl core::fmt::Display for ContainmentReport {
    fn fmt(&self, output: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(output,
            "TESSRYN_IO02_CONTAINMENT operation={} operation_reason={} cleanup={} cleanup_reason={} dma_disposition=reserved_until_vm_exit bme={}",
            self.operation, self.operation_reason, self.cleanup, self.cleanup_reason, self.bme)
    }
}

impl<T> AttemptOutcome<T> {
    #[cfg(any(io02_nvme_dma_revoke, test))]
    pub(super) fn refused(reason: &'static str) -> Self {
        Self { operation: Err(reason), cleanup: CleanupOutcome::RetainedUnresolved { reason } }
    }

    #[cfg(any(not(io02_nvme_dma_timeout), test))]
    pub(super) fn into_legacy(self) -> Result<T, &'static str> {
        match self.cleanup {
            CleanupOutcome::ControllerDisabledAdminRegistersCleared => self.operation,
            CleanupOutcome::RetainedUnresolved { reason } => Err(reason),
        }
    }

    #[cfg(any(io02_nvme_dma_timeout, test))]
    pub(super) fn report(&self) -> ContainmentReport {
        let (operation, operation_reason) = match &self.operation {
            Ok(_) => ("completed", "none"),
            Err("revoke-uart-resume-timeout") => ("control_timeout", "revoke-uart-resume-timeout"),
            Err("dma-completion-timeout") => ("completion_unobserved", "dma-completion-timeout"),
            Err(reason) => ("rejected", *reason),
        };
        let (cleanup, cleanup_reason, bme) = match self.cleanup {
            CleanupOutcome::ControllerDisabledAdminRegistersCleared =>
                ("controller_disabled_admin_registers_cleared", "none", "0"),
            CleanupOutcome::RetainedUnresolved { reason } => ("retained_unresolved", reason, "unresolved"),
        };
        ContainmentReport { operation, operation_reason, cleanup, cleanup_reason, bme }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_failure_does_not_overwrite_the_operation_result() {
        let outcome = AttemptOutcome::<()> {
            operation: Err("operation-failed"),
            cleanup: CleanupOutcome::from_result(Err("cleanup-failed")),
        };
        assert_eq!(outcome.operation, Err("operation-failed"));
        assert_eq!(outcome.cleanup, CleanupOutcome::RetainedUnresolved { reason: "cleanup-failed" });
        assert_eq!(outcome.into_legacy(), Err("cleanup-failed"));
    }

    #[test]
    fn successful_cleanup_preserves_the_original_operation_result() {
        for operation in [Ok(7), Err("operation-failed")] {
            let outcome = AttemptOutcome {
                operation, cleanup: CleanupOutcome::from_result(Ok(())),
            };
            assert_eq!(outcome.into_legacy(), operation);
        }
        let refused = AttemptOutcome::<()>::refused("unsafe-initial-state");
        assert_eq!(refused.operation, Err("unsafe-initial-state"));
        assert_eq!(refused.cleanup,
                   CleanupOutcome::RetainedUnresolved { reason: "unsafe-initial-state" });
    }

    #[test]
    fn report_labels_preserve_operation_and_cleanup_independently() {
        for (operation, label, reason) in [
            (Ok(()), "completed", "none"),
            (Err("revoke-uart-resume-timeout"), "control_timeout", "revoke-uart-resume-timeout"),
            (Err("dma-completion-timeout"), "completion_unobserved", "dma-completion-timeout"),
            (Err("revoke-uart-error"), "rejected", "revoke-uart-error"),
        ] {
            for cleanup in [CleanupOutcome::ControllerDisabledAdminRegistersCleared,
                CleanupOutcome::RetainedUnresolved { reason: "dma-stop-uncertain-state" }]
            {
                let outcome = AttemptOutcome { operation, cleanup };
                let report = outcome.report();
                assert_eq!(report.operation, label);
                assert_eq!(report.operation_reason, reason);
                assert_eq!(outcome.operation, operation);
                assert_eq!(outcome.cleanup, cleanup);
                if cleanup == CleanupOutcome::ControllerDisabledAdminRegistersCleared {
                    assert_eq!((report.cleanup, report.cleanup_reason, report.bme),
                               ("controller_disabled_admin_registers_cleared", "none", "0"));
                } else {
                    assert_eq!((report.cleanup, report.cleanup_reason, report.bme),
                               ("retained_unresolved", "dma-stop-uncertain-state", "unresolved"));
                }
            }
        }
    }

    #[test]
    fn timeout_success_report_keeps_its_exact_serial_contract() {
        let outcome = AttemptOutcome::<()> {
            operation: Err("revoke-uart-resume-timeout"),
            cleanup: CleanupOutcome::ControllerDisabledAdminRegistersCleared,
        };
        assert_eq!(outcome.report().to_string(),
            "TESSRYN_IO02_CONTAINMENT operation=control_timeout operation_reason=revoke-uart-resume-timeout cleanup=controller_disabled_admin_registers_cleared cleanup_reason=none dma_disposition=reserved_until_vm_exit bme=0");
    }
}
