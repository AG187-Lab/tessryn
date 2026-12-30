// Single CPU, masked interrupts. Only capture() runs on the trap path.
// Neither it nor either endpoint can access the channel or its policy.
use tessryn_channel::{Channel, ChannelError, Config, Work};
use tessryn_owned_memory::RegionView;
use tessryn_owned_memory::abi;

unsafe extern "sysv64" {
    static channel_service_fault: u8;
}

const CLIENT: u64 = 1;
const CONFIG: Config = Config {
    client: CLIENT,
    service: 2,
    task_id: 11,
    budget_id: 12,
    completion: CapabilityRef {
        slot: 9,
        generation: 1,
        domain: CLIENT,
    },
};

fn enter_endpoint(index: usize) -> Task {
    let mut t = task(index);
    if !matches!(t.state, 0 | 2)
        || t.domain != index as u64 + 1
        || t.root != root(t.domain).root()
        || t.resumes >= if index == 0 { 16 } else { 5 }
    {
        fail("channel-entry");
    }
    checked(root(t.domain).validate(), "channel-entry-tables");
    t.state = 1;
    t.resumes += 1;
    save(index, t);
    // SAFETY: this CPU owns the protected state and validated root. The
    // trap stub restores the kernel continuation after capturing the frame.
    let result = unsafe {
        ptr::addr_of_mut!(ACTIVE).write(index);
        region_resume_user(
            t.root,
            ptr::addr_of!(TASKS)
                .cast::<Task>()
                .add(index)
                .cast::<Saved>(),
        )
    };
    let stopped = task(index);
    if result != 1 || stopped.state != 2 || stopped.saved.error != 0 {
        fail("channel-return");
    }
    stopped
}

fn descriptor(t: &Task) -> [u8; 128] {
    if t.domain != CLIENT || t.saved.registers[8] != REQUEST || t.saved.registers[9] != 128 {
        fail("channel-mailbox");
    }
    let entry = checked(root(t.domain).translate(REQUEST), "channel-translation");
    if !entry.user
        || !entry.writable
        || entry.executable
        || entry.page_bytes != 4096
        || entry.physical != t.request_physical
    {
        fail("channel-mailbox-mapping");
    }
    // SAFETY: the retained private lease covers the aligned mailbox. The
    // caller is stopped and there is no second CPU or device in this path.
    core::array::from_fn(|i| unsafe { (entry.physical as *const u8).add(i).read_volatile() })
}

fn retire_endpoints(
    handoff: &crate::uefi::Handoff,
    memory: &mut NativeMemory,
    pages: [Baseline; TASK_COUNT],
) {
    let mut journal = Journal { caps: [None; 32] };
    let mut adapter = Adapter {
        memory,
        journal: &mut journal,
        kernel_root: handoff.cr3,
    };
    for (index, baseline) in pages.into_iter().enumerate() {
        let domain = index as u64 + 1;
        if task(index).state != 3 {
            fail("channel-endpoint-live");
        }
        let (a, leaves) = retire_baseline(&mut adapter, domain, baseline);
        record("FINAL", || {
            n("domain", domain);
            n("charged", a.charged_pages);
            n("leaves", leaves as u64);
            n("traps", task(index).resumes);
        });
    }
}

// Work objects stay inside this serialized supervisor continuation. Validate
// the admitted view before any access to the page and retain the operation
// lease through the last copy, including when a later reply arrives first.
fn launch(index: usize, work: Work, buffer: RegionView, id: u64, offset: u64, input: u64) -> Task {
    if work.request_id != id
        || work.view.length != 8
        || offset % 8 != 0
        || offset.checked_add(8).is_none_or(|end| end > buffer.length)
        || buffer.physical_start.checked_add(offset) != Some(work.view.physical_start)
    {
        fail("channel-view");
    }
    let mut peer = task(index);
    let page = work.view.physical_start as *mut u64;
    // SAFETY: this is the aligned, admitted slice under an exclusive lease.
    // Neither endpoint maps the page. Only the scalar crosses the boundary.
    unsafe {
        page.write_volatile(input);
        peer.saved.registers[12] = page.read_volatile();
    }
    peer.saved.registers[13] = id;
    save(index, peer);
    enter_endpoint(index)
}

fn commit_reply(peer: &Task, work: Work, input: u64) {
    if peer.saved.vector != 128
        || peer.saved.registers[14] != 4
        || peer.saved.registers[13] != work.request_id
        || peer.saved.registers[12] != input.wrapping_add(1)
    {
        fail("channel-reply-trap");
    }
    // SAFETY: both tasks are stopped and this launched operation still
    // owns the checked slice. Only a validated reply reaches the page.
    unsafe {
        (work.view.physical_start as *mut u64).write_volatile(peer.saved.registers[12]);
    }
}

fn read_output(work: Work) -> u64 {
    // SAFETY: the matching launch and checked write precede this copy.
    // The supervisor still holds the lease and has not acknowledged drain.
    unsafe { (work.view.physical_start as *const u64).read_volatile() }
}

fn client_call(command: u64) -> Task {
    let caller = enter_endpoint(0);
    if caller.saved.vector != 128 || caller.saved.registers[14] != command {
        fail("channel-client-call");
    }
    caller
}

fn resume_with(mut caller: Task, status: u32, id: u64, value: u64) {
    caller.saved.registers[14] = status.into();
    caller.saved.registers[13] = id;
    caller.saved.registers[12] = value;
    save(0, caller);
}

fn completion_record(result: &abi::Completion, service: u64, output: u64) {
    record("RESULT", || {
        n("id", result.request_id);
        n("service", service);
        n("status", result.status.into());
        n("milestone", result.milestone.into());
        n("output", output);
        n("generation", result.ownership_generation.into());
    });
}

fn drain_record(id: u64, account: Accounting) {
    record("DRAIN", || {
        n("id", id);
        n("charged", account.charged_pages);
        n("committed", account.committed_pages);
    });
}

// One replacement service, two slots, three non-overlapping slices. The
// third descriptor is retried only after the client observes both results.
fn queued_round_trip<
    const D: usize,
    const R: usize,
    const C: usize,
    const O: usize,
    const F: usize,
>(
    ch: &mut Channel<'_, 2, D, R, C, O, F>,
    region: CapabilityRef,
    buffer: RegionView,
    index: usize,
) {
    let service = task(index).domain;
    let mut inputs = [0; 3];
    for (slot, input) in inputs.iter_mut().enumerate() {
        let id = 5 + slot as u64;
        let offset = slot as u64 * 8;
        let caller = client_call(5);
        let frame = descriptor(&caller);
        if frame != tessryn_channel::encode_submission(CONFIG, id, region, offset, 8) {
            fail("channel-queue-frame");
        }
        *input = caller.saved.registers[12];
        let accepted = ch.submit(caller.domain, &frame);
        if id == 7 {
            if accepted != Err(ChannelError::Backpressure) {
                fail("channel-full");
            }
            record("FULL", || {
                n("id", id);
                n("offset", offset);
                n("status", abi::STATUS_BACKPRESSURE.into());
            });
            resume_with(caller, abi::STATUS_BACKPRESSURE, 0, 0);
        } else {
            checked(accepted, "channel-queue-admit");
            record("ACCEPT", || {
                n("id", id);
                n("input", *input);
                n("offset", offset);
            });
            resume_with(caller, abi::STATUS_OK, 0, 0);
        }
    }

    let first = checked(ch.dispatch(service), "channel-first");
    let held = launch(index, first, buffer, 5, 0, inputs[0]);
    if held.saved.vector != 128
        || held.saved.registers[14] != 5
        || held.saved.registers[13] != first.request_id
        || held.saved.registers[12] != inputs[0]
    {
        fail("channel-defer");
    }
    let second = checked(ch.dispatch(service), "channel-second");
    let reply = launch(index, second, buffer, 6, 8, inputs[1]);
    commit_reply(&reply, second, inputs[1]);
    checked(
        ch.reply(reply.domain, second.request_id, 8),
        "channel-later-reply",
    );

    // The client polls after the second reply, while the first is
    // outstanding. A zero ID marks an empty poll in this private protocol.
    let probe = client_call(6);
    if ch.poll(probe.domain) != Err(ChannelError::Empty) {
        fail("channel-premature-publication");
    }
    record("EMPTY", || {
        n("waiting", first.request_id);
        n("replied", second.request_id);
    });
    resume_with(probe, abi::STATUS_OK, 0, 0);

    let reply = enter_endpoint(index);
    commit_reply(&reply, first, inputs[0]);
    checked(
        ch.reply(reply.domain, first.request_id, 8),
        "channel-earlier-reply",
    );

    // Consume in admission order. Generation numbers belong to lease slots,
    // so the second slot starts at one even though its request ID is six.
    for id in 5..=7 {
        let (work, generation) = match id {
            5 => (first, 5),
            6 => (second, 1),
            _ => {
                let retry = client_call(5);
                let frame = descriptor(&retry);
                if frame != tessryn_channel::encode_submission(CONFIG, id, region, 16, 8)
                    || retry.saved.registers[12] != inputs[2]
                {
                    fail("channel-retry-changed");
                }
                checked(ch.submit(retry.domain, &frame), "channel-retry");
                resume_with(retry, abi::STATUS_OK, 0, 0);
                record("ACCEPT", || {
                    n("id", id);
                    n("input", inputs[2]);
                    n("offset", 16);
                });
                let last = checked(ch.dispatch(service), "channel-last");
                let reply = launch(index, last, buffer, id, 16, inputs[2]);
                commit_reply(&reply, last, inputs[2]);
                checked(
                    ch.reply(reply.domain, last.request_id, 8),
                    "channel-last-reply",
                );
                (last, 6)
            }
        };
        let caller = client_call(6);
        let result = checked(ch.poll(caller.domain), "channel-ordered-poll");
        if result.request_id != id
            || result.sequence != id
            || result.status != abi::STATUS_OK
            || result.milestone != abi::MILESTONE_EXECUTION_COMPLETED
            || result.produced_length != 8
            || result.region != region
            || result.ownership_generation != generation
        {
            fail("channel-ordered-completion");
        }
        let output = read_output(work);
        completion_record(&result, service, output);
        resume_with(caller, result.status, result.request_id, output);
        checked(ch.quiesce(id), "channel-queue-drain");
        drain_record(
            id,
            checked(ch.memory().accounting(CLIENT), "channel-queue-account"),
        );
    }
    if ch.poll(CLIENT) != Err(ChannelError::Empty)
        || ch.dispatch(service) != Err(ChannelError::Empty)
    {
        fail("channel-queue-residual");
    }
}

pub fn run(handoff: &crate::uefi::Handoff) -> ! {
    crate::k02_cpu::initialize(handoff);
    admit();
    if code(0) == code(1)
        || code(0) % 4096 != 0
        || code(1) % 4096 != 0
        || ptr::addr_of!(region_program_a_end) as u64 != code(0) + 4096
        || ptr::addr_of!(region_program_b_end) as u64 != code(1) + 4096
    {
        fail("channel-code-pages");
    }
    // SAFETY: one-shot initialization on the sole CPU after firmware exit.
    let memory = checked(
        unsafe { crate::k02_memory::initialize(handoff) },
        "channel-memory",
    );
    let pages: [Baseline; TASK_COUNT] = core::array::from_fn(|i| {
        let domain = i as u64 + 1;
        checked(memory.create_domain(domain, 16), "channel-domain");
        crate::k02::seed_root(root(domain), handoff);
        checked(root(domain).map_trusted_code(CODE, code(i)), "channel-code");
        let b = baseline(memory, domain);
        save(
            i,
            Task {
                domain,
                root: root(domain).root(),
                request_physical: b.pages[1].physical,
                request_cap: b.caps[1],
                ..EMPTY_TASK
            },
        );
        record("ENDPOINT", || {
            n("domain", domain);
            x("root", task(i).root);
            x("code", code(i));
            x("stack", b.pages[0].physical);
            x("mailbox", b.pages[1].physical);
        });
        b
    });
    let region = checked(memory.allocate_page(CLIENT), "channel-region");
    let buffer = checked(
        memory.authorize(
            CLIENT,
            region,
            Rights::READ | Rights::WRITE | Rights::SUBMIT,
            0,
            24,
        ),
        "channel-register",
    );
    let info = checked(memory.region_info(CLIENT, region), "channel-backing");
    if info.charge_owner != CLIENT
        || info.backing.start() != buffer.physical_start
        || info.committed_pages != 1
        || info.reserved_pages != 0
    {
        fail("channel-backing-owner");
    }
    record("REGISTER", || {
        n("owner", info.charge_owner);
        x("frame", info.backing.start());
        n("length", buffer.length);
        n(
            "charged",
            checked(memory.accounting(CLIENT), "channel-account").charged_pages,
        );
    });
    let mut client = task(0);
    client.saved.registers[3] = packed(region);
    client.saved.registers[2] = packed(CONFIG.completion);
    save(0, client);
    let mut ch: Channel<2, _, _, _, _, _> = checked(
        Channel::new(memory.channel_policy(), CONFIG),
        "channel-create",
    );
    let mut service_index = 1;
    let mut previous_generation = 0;

    for id in 0..=4 {
        let mut caller = client_call(1);
        let frame = descriptor(&caller);
        let expected = if id == 0 {
            CapabilityRef {
                domain: CONFIG.service,
                ..region
            }
        } else {
            region
        };
        // The negative control changes exactly the owner.
        if frame != tessryn_channel::encode_submission(CONFIG, id.max(1), expected, 0, 8) {
            fail("channel-unregistered-request");
        }
        let accepted = ch.submit(caller.domain, &frame);
        if id == 0 {
            if accepted != Err(ChannelError::Memory(MemoryError::InvalidAuthority)) {
                fail("channel-forged-owner");
            }
            caller.saved.registers[14] = abi::STATUS_INVALID_AUTHORITY.into();
            save(0, caller);
            record("DENIED", || {
                n("caller", caller.domain);
                n("status", abi::STATUS_INVALID_AUTHORITY.into());
            });
            continue;
        }
        checked(accepted, "channel-submit");
        let input = caller.saved.registers[12];
        record("ACCEPT", || {
            n("id", id);
            n("input", input);
        });
        let mut output = 0;
        if id == 2 {
            caller.saved.registers[14] = 0;
            save(0, caller);
            caller = client_call(2);
            if caller.saved.registers[12] != id {
                fail("channel-cancel-trap");
            }
            checked(ch.cancel(caller.domain, id), "channel-cancel");
            if ch.dispatch(task(service_index).domain) != Err(ChannelError::Empty) {
                fail("channel-cancel-dispatch");
            }
        } else {
            let work = checked(ch.dispatch(task(service_index).domain), "channel-dispatch");
            let mut peer = launch(service_index, work, buffer, id, 0, input);
            if id == 3 {
                let fault = ptr::addr_of!(channel_service_fault) as u64 - code(1) + CODE;
                if peer.saved.vector != 6
                    || peer.saved.rip != fault
                    || peer.saved.registers[13] != id
                {
                    fail("channel-fault-location");
                }
                peer.state = 3;
                save(service_index, peer);
                checked(ch.fault(peer.domain), "channel-fault");
                if ch.restart(3) != Err(ChannelError::Phase) {
                    fail("channel-early-restart");
                }
            } else {
                commit_reply(&peer, work, input);
                output = read_output(work);
                checked(ch.reply(peer.domain, id, 8), "channel-reply");
            }
        }

        let result = checked(ch.poll(caller.domain), "channel-poll");
        let (status, milestone) = match id {
            2 => (abi::STATUS_CANCELLED, abi::MILESTONE_OUTPUT_FENCED),
            3 => (abi::STATUS_PEER_FAULT, abi::MILESTONE_FAULT_REPORTED),
            _ => (abi::STATUS_OK, abi::MILESTONE_EXECUTION_COMPLETED),
        };
        // With one operation at a time the allocator reuses its first free
        // lease slot. A successful reply must name a newer generation.
        if status == abi::STATUS_OK {
            if result.ownership_generation <= previous_generation {
                fail("channel-stale-generation");
            }
            previous_generation = result.ownership_generation;
        } else if result.ownership_generation != 0 {
            fail("channel-error-generation");
        }
        if result.request_id != id
            || result.sequence != id
            || result.status != status
            || result.milestone != milestone
            || result.produced_length != if status == abi::STATUS_OK { 8 } else { 0 }
            || result.region
                != if status == abi::STATUS_OK {
                    region
                } else {
                    EMPTY_CAP
                }
            || ch.poll(caller.domain) != Err(ChannelError::Empty)
        {
            fail("channel-completion");
        }
        completion_record(&result, task(service_index).domain, output);
        resume_with(caller, result.status, 0, output);
        if id == 3 && ch.restart(3) != Err(ChannelError::Phase) {
            fail("channel-restart-before-drain");
        }
        if id == 2 {
            // Let the client try the same slice after observing cancellation,
            // while its previous lease is still fenced. A free ring slot alone
            // must not allow reuse. Only the supervisor can acknowledge drain.
            caller = client_call(1);
            let retry = descriptor(&caller);
            if retry != tessryn_channel::encode_submission(CONFIG, 3, region, 0, 8)
                || ch.submit(caller.domain, &retry) != Err(ChannelError::Memory(MemoryError::Busy))
            {
                fail("channel-premature-reuse");
            }
            resume_with(caller, abi::STATUS_BACKPRESSURE, 0, 0);
            record("BUSY", || {
                n("held", id);
                n("rejected", 3);
                n("status", abi::STATUS_BACKPRESSURE.into());
            });
        }
        // The only consumer has trapped, or the queued operation was never
        // dispatched. No endpoint, device or remote CPU has a buffer mapping.
        checked(ch.quiesce(id), "channel-drain");
        drain_record(
            id,
            checked(ch.memory().accounting(CLIENT), "channel-drain-account"),
        );
        if id == 3 {
            service_index = 2;
            checked(ch.restart(task(service_index).domain), "channel-restart");
            if ch.dispatch(2) != Err(ChannelError::Denied) {
                fail("channel-old-peer");
            }
            record("RESTART", || {
                n("old", 2);
                n("new", 3);
            });
        }
    }
    queued_round_trip(&mut ch, region, buffer, service_index);
    let done = client_call(3);
    if done.saved.registers[13] != 7 || done.saved.registers[12] != 101 {
        fail("channel-confirm");
    }
    for i in [0, service_index] {
        let mut t = task(i);
        t.state = 3;
        save(i, t);
    }
    checked(memory.release(CLIENT, region), "channel-region-release");
    let account = checked(memory.accounting(CLIENT), "channel-release-account");
    record("RELEASE", || {
        n("owner", CLIENT);
        n("charged", account.charged_pages);
        n("committed", account.committed_pages);
    });
    retire_endpoints(handoff, memory, pages);
    if memory.allocated_pages() != 0 {
        fail("channel-leak");
    }
    record("PASS", || {
        n("requests", 7);
        n("allocated", memory.allocated_pages());
    });
    crate::diagnostics::finish(true)
}
