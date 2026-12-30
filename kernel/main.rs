// Tessryn's original first kernel. Apache-2.0; no Cargo or third-party crates.
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg_attr(any(native_benchmarks, k03_smp, io01_pci, k04_channel), allow(dead_code))]
mod cpu;
mod diagnostics;
mod framebuffer;
#[cfg(io01_pci)]
mod io01_pci;
#[cfg(io02_nvme_dma_isolation)]
mod io02_vtd;
#[cfg(io02_nvme_dma_isolation)]
mod io02_vtd_acpi;
#[cfg(all(io02_nvme_registers, not(io01_pci)))]
compile_error!("the NVMe register probe requires the separate IO01 emulator image");
#[cfg(all(io02_nvme_admin_queues, not(io02_nvme_registers)))]
compile_error!("the NVMe admin queue experiment requires the separate NVMe register image");
#[cfg(all(io02_nvme_dma_isolation, not(io02_nvme_admin_queues)))]
compile_error!("the NVMe DMA isolation experiment requires the separate admin queue image");
#[cfg(all(io02_nvme_dma_test, not(io02_nvme_dma_isolation)))]
compile_error!("the NVMe DMA transfer test requires the separate VT-d image");
#[cfg(all(io02_dma_denied, not(io02_nvme_dma_test)))]
compile_error!("the denied DMA arm requires the separate NVMe transfer test");
#[cfg(all(io02_nvme_namespace, any(not(io02_nvme_dma_test), io02_dma_denied)))]
compile_error!("namespace discovery requires the writable separate NVMe transfer image");
#[cfg(all(io02_nvme_namespace, io02_nvme_dma_revoke))]
compile_error!("namespace discovery and DMA revocation require separate images");
#[cfg(all(io02_namespace_absent, not(io02_nvme_namespace)))]
compile_error!("the absent namespace arm requires the separate namespace discovery image");
#[cfg(all(io02_nvme_dma_revoke, any(not(io02_nvme_dma_test), io02_dma_denied)))]
compile_error!("DMA mapping revocation requires its separate initially allowed transfer image");
#[cfg(all(io02_dma_revoked, not(io02_nvme_dma_revoke)))]
compile_error!("the revoked DMA arm requires the separate mapping revocation image");
#[cfg(all(io02_nvme_dma_timeout, any(not(io02_nvme_dma_revoke),
    not(io02_nvme_dma_test), io02_dma_revoked, io02_dma_denied)))]
compile_error!("the UART timeout control requires its separate initially allowed revocation image");
#[cfg(all(io02_nvme_block_read, any(not(io02_nvme_namespace), io02_namespace_absent,
    io02_nvme_dma_revoke, io02_dma_denied)))]
compile_error!("block Read requires its separate present namespace image with writable DMA responses");
#[cfg(all(io02_read_out_of_range, not(io02_nvme_block_read)))]
compile_error!("the out-of-range Read arm requires the separate block Read image");
#[cfg(all(io02_read_four_blocks, not(io02_nvme_block_read)))]
compile_error!("the four-block Read arm requires the separate block Read image");
#[cfg(all(io01_pci, any(not(k01_emulator), not(k01_case = "normal"), k01_aws,
    k01_high_handoff, k02_native, k02_matrix, k02_region_service, k03_timer,
    k03_smp, k03_smp_user, k03_smp_budget, native_benchmarks, smp_benchmarks)))]
compile_error!("PCI discovery requires its separate single-CPU emulator profile");
mod paging;
mod uefi;
#[cfg(k03_smp)]
mod smp;
#[cfg(any(k03_smp, io02_nvme_dma_isolation))]
#[cfg_attr(io02_nvme_dma_isolation, allow(dead_code))]
mod smp_acpi;
#[cfg(smp_benchmarks)]
mod contention_benchmarks;
#[cfg(all(smp_benchmarks, any(not(k03_smp), not(k01_emulator), k01_aws,
    k02_native, k02_matrix, k02_region_service, native_benchmarks, k03_timer, k03_smp_user,
    not(smp_case = "rendezvous"))))]
compile_error!("contention benchmarks require the separate two-CPU rendezvous emulator image");
#[cfg(k03_smp_user)]
mod smp_user;
#[cfg(all(k03_smp_budget, not(k03_smp_user)))]
compile_error!("SMP budgets require the separate SMP user execution profile");
#[cfg(all(k03_smp_workload, any(not(k03_smp_user), k03_smp_budget,
    smp_case = "missing_ap", not(smp_user_case = "rendezvous"))))]
compile_error!("scheduled workload requires the separate SMP user rendezvous image");
#[cfg(all(k03_smp_workload_media, not(k03_smp_workload)))]
compile_error!("the media selector requires the scheduled workload image");
#[cfg(all(k03_smp_user, not(k03_smp)))]
compile_error!("SMP user execution requires the separate SMP emulator profile");
#[cfg(all(k03_smp, any(not(k01_emulator), k01_aws, k02_native, native_benchmarks, k03_timer)))]
compile_error!("SMP bootstrap is a separate emulator-only image");
#[cfg(all(native_benchmarks, any(k02_native, k02_matrix, k02_region_service)))]
compile_error!("native_benchmarks and k02_native are separate opt-in images");
#[cfg(all(native_benchmarks, any(k01_aws, not(k01_emulator))))]
compile_error!("the first native benchmark profile requires k01_emulator only");
#[cfg(native_benchmarks)]
mod benchmark_clock;
#[cfg(native_benchmarks)]
mod native_benchmarks;
#[cfg(any(native_benchmarks, k03_timer, k03_smp_budget, k03_smp_workload))]
extern crate tessryn_scheduler;
#[cfg(k03_timer)]
mod preempt_timer;
#[cfg(k03_timer)]
mod preempt_policy;
#[cfg(all(k03_timer, any(not(k02_region_service), k02_matrix, native_benchmarks)))]
compile_error!("timer preemption requires the separate region-service emulator profile");
#[cfg(any(k02_native, native_benchmarks))]
extern crate tessryn_owned_memory;
#[cfg(k02_native)]
#[cfg_attr(k04_channel, allow(dead_code))]
mod k02;
#[cfg(k02_native)]
#[cfg_attr(k04_channel, allow(dead_code))]
mod k02_cpu;
#[cfg(k02_native)]
#[cfg_attr(k04_channel, allow(dead_code))]
mod k02_memory;
#[cfg(any(k02_native, k03_smp_user))]
#[cfg_attr(any(k03_smp_user, k04_channel), allow(dead_code))]
mod k02_paging;
#[cfg(k02_matrix)]
mod k02_matrix;
#[cfg(k02_matrix)]
mod k02_sha256;
#[cfg(all(k02_region_service, k02_matrix))]
compile_error!("region service and fixed matrix are separate profiles");
#[cfg(all(k02_region_service, any(k01_aws, not(k01_emulator), not(k02_native))))]
compile_error!("the first region service profile requires K02 native emulator only");
#[cfg(all(k04_channel, any(not(k02_region_service), k03_timer, k02_service_case = "sharing",
    k02_service_case = "authority", k02_service_case = "revocation")))]
compile_error!("the channel exercise requires a separate region runtime image");
#[cfg(k02_region_service)]
#[cfg_attr(k04_channel, allow(dead_code))]
mod region_service;
#[cfg(k02_region_service)]
#[cfg_attr(k04_channel, allow(dead_code))]
mod region_runtime;
#[cfg(any(all(k02_region_service, not(k02_matrix)), k03_smp_user))]
mod k02_sha256;

#[cfg(not(any(native_benchmarks, k03_smp, io01_pci, k02_region_service)))]
use core::arch::asm;
use core::mem::MaybeUninit;
use core::panic::PanicInfo;
use core::ptr;
#[cfg(not(any(native_benchmarks, k03_smp, k02_region_service)))]
use diagnostics::fail;
use diagnostics::{finish, print};

static mut HANDOFF: MaybeUninit<uefi::Handoff> = MaybeUninit::uninit();

#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(image: uefi::Handle, system: *const uefi::SystemTable) -> usize {
    diagnostics::init();
    print(format_args!("TESSRYN_K01_ENTRY\n"));
    // SAFETY: firmware supplied the documented x64 entry parameters. No pointer
    // to firmware boot services is retained in the kernel handoff.
    let handoff = match unsafe { uefi::leave_firmware(image, system) } {
        Ok(handoff) => handoff,
        Err(status) => return status,
    };
    let stack_top = handoff.stack.end;
    // SAFETY: loader image data belongs to this kernel and is reserved by its
    // memory inventory. The assembly changes stack and never returns.
    unsafe {
        let destination = ptr::addr_of_mut!(HANDOFF).cast::<uefi::Handoff>();
        destination.write(handoff);
        cpu::kernel_enter(stack_top, destination.cast())
    }
}

#[unsafe(no_mangle)]
pub extern "sysv64" fn kernel_main(handoff: &uefi::Handoff) -> ! {
    // SAFETY: firmware has exited; kernel owns its loaded image and stack.
    unsafe { cpu::take_ownership(handoff) };
    #[cfg(k03_smp)]
    smp::run(handoff);
    #[cfg(native_benchmarks)]
    native_benchmarks::run(handoff);
    #[cfg(k02_region_service)]
    region_runtime::run(handoff);
    #[cfg(not(any(native_benchmarks, k03_smp, k02_region_service)))]
    {
    #[cfg(k02_matrix)]
    k02_matrix::run(handoff);
    #[cfg(all(k02_native, not(any(k02_matrix, k02_region_service))))]
    k02::run(handoff);
    // Read/write one page from conventional RAM only. Every live allocation,
    // runtime, ACPI and reserved descriptor has been excluded by validation.
    let scratch = handoff.scratch as *mut u64;
    let pattern = 0x5445_5353_5259_4e01u64;
    unsafe {
        scratch.write_volatile(pattern);
        if scratch.read_volatile() != pattern { fail("owned-memory-readback"); }
        scratch.write_volatile(0);
    }
    print(format_args!("TESSRYN_K01_MEMORY_OWNERSHIP_OK scratch={:#x} free_pages={} loader=reserved runtime=reserved firmware=quarantined\n",
        handoff.scratch, handoff.free_pages));
    #[cfg(all(io01_pci, not(io02_nvme_registers)))]
    io01_pci::run();
    #[cfg(all(io01_pci, io02_nvme_registers))]
    io01_pci::run(handoff);
    #[cfg(not(io01_pci))]
    {
    if cfg!(k01_high_handoff) {
        print(format_args!("TESSRYN_K01_HIGH_OWNERSHIP_OK scratch={:#x} pattern={pattern:#x}\n", handoff.scratch));
    }
    if cfg!(k01_case = "int3") {
        // SAFETY: vector 3 is installed with a returning normalized trap stub.
        if unsafe { cpu::probe_int3() } != 1 { fail("trap-fp-state-preservation"); }
        print(format_args!("TESSRYN_K01_INT3_RECOVERED fp_state=preserved\n"));
    } else if cfg!(k01_case = "invalid_opcode") {
        // SAFETY: this intentionally tests the terminal #UD diagnostic path.
        unsafe { asm!("ud2", options(noreturn)) };
    } else if cfg!(k01_case = "page_fault") {
        // SAFETY: intentional supervisor read from the reserved, unmapped,
        // canonical guard. High live mappings never consume this region.
        unsafe { asm!("mov rax, qword ptr [rcx]", in("rcx") paging::GUARD, out("rax") _, options(nostack)) };
        fail("page-fault-did-not-trap");
    } else if cfg!(k01_case = "panic") {
        panic!("intentional K01 panic");
    } else if cfg!(k01_case = "reboot") {
        print(format_args!("TESSRYN_K01_REBOOT_REQUEST method=uefi-runtime-cold-reset\n"));
        // SAFETY: runtime code/data are preserved and identity mapped, flat
        // selectors and ABI alignment are restored, and CPU FP state remains
        // the UEFI entry state. Runtime reset remains legal after firmware exit.
        unsafe { (handoff.reset)(0, 0, 0, ptr::null()) };
    }
    print(format_args!("TESSRYN_K01_PASS\n"));
    finish(true)
    }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    #[cfg(k03_smp)]
    smp::panic_park_if_ap();
    // No allocator, locks, firmware console or stack unwinding on this path.
    print(format_args!("TESSRYN_K01_PANIC {info}\n"));
    finish(cfg!(k01_case = "panic"))
}
