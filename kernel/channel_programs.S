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
    // Fill the two slots using disjoint eight-byte slices. Only the
    // acceptance status returns here. Completions use a separate poll.
    mov qword ptr [rdi + 16], 5
    mov edx, 80
    mov eax, 5
    int 0x80
    test rax, rax
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail
    mov qword ptr [rdi + 16], 6
    mov qword ptr [rdi + 64], 8
    mov edx, 90
    mov eax, 5
    int 0x80
    test rax, rax
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail
    mov qword ptr [rdi + 16], 7
    mov qword ptr [rdi + 64], 16
    mov edx, 100
    mov eax, 5
    int 0x80
    cmp rax, 14                  // full despite the disjoint third slice
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail

    mov eax, 6                   // 6 has replied, 5 is still running
    int 0x80
    test rax, rax
    jne .Lclient_fail
    test rcx, rcx                // no earlier result, no publication
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail
    mov eax, 6
    int 0x80
    test rax, rax
    jne .Lclient_fail
    cmp rcx, 5
    jne .Lclient_fail
    cmp rdx, 81
    jne .Lclient_fail
    mov eax, 6
    int 0x80
    test rax, rax
    jne .Lclient_fail
    cmp rcx, 6
    jne .Lclient_fail
    cmp rdx, 91
    jne .Lclient_fail

    mov ecx, 0
    mov edx, 100
    mov eax, 5                   // retry the unchanged request 7
    int 0x80
    test rax, rax
    jne .Lclient_fail
    test rdx, rdx
    jne .Lclient_fail
    mov eax, 6
    int 0x80
    test rax, rax
    jne .Lclient_fail
    cmp rcx, 7
    jne .Lclient_fail
    cmp rdx, 101
    jne .Lclient_fail
    mov eax, 3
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
    cmp rcx, 5
    je .Lservice_defer
    cmp rcx, 3
    je .Lservice_fault
    inc rdx
    mov eax, 4
    int 0x80
    jmp .Lservice_entry
.Lservice_defer:
    // Keep the first request in the service's own saved context. Fetch the
    // next pair of scalars, reply to that one first, then resume the first.
    mov r8, rdx
    mov r9, rcx
    mov eax, 5
    int 0x80
    inc rdx
    mov eax, 4
    int 0x80
    mov rcx, r9
    mov rdx, r8
    mov r8d, 0
    mov r9d, 0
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
