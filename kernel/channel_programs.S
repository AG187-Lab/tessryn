// Fixed CPL3 client and stateless service. The private mailbox is zeroed on
// admission. The kernel supplies the registered region in R12 and the
// completion endpoint in R13. Neither is a physical address.
.text
.p2align 12
.global region_program_a_start
region_program_a_start:
    movabs rdi, 0x10000f000
    mov esi, 128
    mov word ptr [rdi], 1
    mov dword ptr [rdi + 4], 128
    mov word ptr [rdi + 8], 3
    mov qword ptr [rdi + 16], 1
    mov qword ptr [rdi + 24], 11
    mov dword ptr [rdi + 40], 2
    mov [rdi + 48], r12
    mov qword ptr [rdi + 56], 2  // forged owner, must be denied
    mov qword ptr [rdi + 72], 8
    mov [rdi + 80], r13
    mov qword ptr [rdi + 88], 1
    mov qword ptr [rdi + 112], 12
    mov edx, 40
    mov eax, 1
    int 0x80
    cmp rax, 3
    jne .Lclient_fail
    mov qword ptr [rdi + 56], 1
    mov edx, 40
    mov eax, 1
    int 0x80
    test rax, rax
    jne .Lclient_fail
    cmp rdx, 41
    jne .Lclient_fail
    mov qword ptr [rdi + 16], 2
    mov edx, 50
    mov eax, 1
    int 0x80
    test rax, rax
    jne .Lclient_fail
    mov edx, 2
    mov eax, 2                    // cancel before dispatch
    int 0x80
    cmp rax, 10
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail
    mov qword ptr [rdi + 16], 3
    mov edx, 60
    mov eax, 1
    int 0x80                     // the fenced slice still belongs to request 2
    cmp rax, 14                  // backpressure, no new ID consumed
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail
    mov edx, 60
    mov eax, 1
    int 0x80                     // retry the identical descriptor after drain
    cmp rax, 15                  // peer fault
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail
    mov qword ptr [rdi + 16], 4
    mov edx, 70
    mov eax, 1
    int 0x80
    test rax, rax
    jne .Lclient_fail
    cmp rdx, 71
    jne .Lclient_fail
    mov eax, 3                   // confirmed both replies and both errors
    int 0x80
.Lclient_fail:
    ud2
    .zero 4096 - (. - region_program_a_start)
.global region_program_a_end
region_program_a_end:

.p2align 12
.global region_program_b_start
region_program_b_start:
.Lservice_entry:
    // Only the request ID and copied input scalar cross the service boundary.
    cmp rcx, 3
    je .Lservice_fault
    inc rdx
    mov eax, 4
    int 0x80
    jmp .Lservice_entry
.global channel_service_fault
channel_service_fault:
.Lservice_fault:
    ud2
    .zero 4096 - (. - region_program_b_start)
.global region_program_b_end
region_program_b_end:
