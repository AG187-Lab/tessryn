use super::*;
use tessryn_channel::ChannelError::*;
use tessryn_owned_memory::{Access, Error};

const REPLACEMENT: u64 = 3;
type Policy = MemoryPolicy<3, 5, 6, 4, 8>;
type Queue<'a, const N: usize> = Channel<'a, N, 3, 5, 6, 4, 8>;

fn fixture() -> (Policy, CapabilityRef) {
    let mut memory = Policy::new(36, &[]).unwrap();
    memory
        .add_free_extent(FrameRange::new(BASE, 8).unwrap())
        .unwrap();
    for domain in [CLIENT, SERVICE, REPLACEMENT] {
        memory.create_domain(domain, 6).unwrap();
    }
    let region = memory
        .allocate(CLIENT, 1, 1, Rights::ALL, |_| Ok(()))
        .unwrap();
    (memory, region)
}

fn request(id: u64, region: CapabilityRef, offset: u64) -> [u8; 128] {
    encode_submission(CONFIG, id, region, offset, 8)
}

fn check_failure(result: abi::Completion, id: u64, status: u32, milestone: u32) {
    assert_eq!(result.request_id, id);
    assert_eq!((result.status, result.milestone), (status, milestone));
    assert_eq!(result.region, CapabilityRef::default());
    assert_eq!(result.produced_length, 0);
    assert_eq!(result.ownership_generation, 0);
}

#[test]
fn submission_matches_little_endian_g02_vector_with_local_epoch() {
    // interfaces/abi-v1/vectors.json, positive "submission", except epoch zero.
    let client = 0x1122_3344_5566_7788;
    let config = Config {
        client,
        service: SERVICE,
        task_id: 0x1112_1314_1516_1718,
        budget_id: 23,
        completion: CapabilityRef {
            domain: client,
            slot: 3,
            generation: 4,
        },
    };
    let region = CapabilityRef {
        domain: client,
        slot: 7,
        generation: 9,
    };
    let bytes = encode_submission(config, 0x0102_0304_0506_0708, region, 64, 256);
    let expected = concat!(
        "01000000800000000300000000000000",
        "08070605040302011817161514131211",
        "00000000000000000200000000000000",
        "07000000090000008877665544332211",
        "40000000000000000001000000000000",
        "03000000040000008877665544332211",
        "00000000000000000000000000000000",
        "17000000000000000000000000000000",
    );
    for (i, byte) in bytes.iter().enumerate() {
        assert_eq!(
            *byte,
            u8::from_str_radix(&expected[2 * i..2 * i + 2], 16).unwrap()
        );
    }
}

#[test]
fn exhausted_owner_table_does_not_consume_request_id_or_completion_slot() {
    let (mut memory, region) = fixture();
    let mut queue = Queue::<5>::new(&mut memory, CONFIG).unwrap();
    for id in 1..=4 {
        queue.submit(CLIENT, &request(id, region, id * 8)).unwrap();
    }
    let retry = request(5, region, 40);
    assert_eq!(queue.submit(CLIENT, &retry), Err(Memory(Error::Capacity)));
    queue.cancel(CLIENT, 1).unwrap();
    queue.poll(CLIENT).unwrap();
    assert_eq!(queue.submit(CLIENT, &retry), Err(Memory(Error::Capacity)));
    queue.quiesce(1).unwrap();
    queue.submit(CLIENT, &retry).unwrap();
    for id in 2..=5 {
        assert_eq!(queue.dispatch(SERVICE).unwrap().request_id, id);
    }
    assert_eq!(queue.dispatch(SERVICE), Err(Empty));
}

#[test]
fn copy_through_private_service_storage() {
    let (answer, result) = round_trip().unwrap();
    assert_eq!(&answer, b"PING");
    assert_eq!(
        result.header,
        abi::Header {
            major: 1,
            minor: 0,
            size: 80,
            kind: 4,
            flags: 0,
            reserved: 0
        }
    );
    assert_eq!(
        (result.request_id, result.sequence, result.placement_epoch),
        (1, 1, 0)
    );
    assert_eq!(
        (result.status, result.milestone),
        (abi::STATUS_OK, abi::MILESTONE_EXECUTION_COMPLETED)
    );
    assert_eq!(
        (result.produced_length, result.ownership_generation),
        (4, 1)
    );
    assert_eq!(
        result.region,
        CapabilityRef {
            domain: CLIENT,
            generation: 1,
            slot: 0
        }
    );
}

#[test]
fn provisioning_rejects_bad_endpoints_and_absent_domains() {
    let (mut memory, _) = fixture();
    assert!(matches!(Queue::<0>::new(&mut memory, CONFIG), Err(Denied)));
    for config in [
        Config {
            client: SERVICE,
            ..CONFIG
        },
        Config {
            service: CLIENT,
            ..CONFIG
        },
        Config {
            task_id: 0,
            ..CONFIG
        },
        Config {
            budget_id: 0,
            ..CONFIG
        },
        Config {
            completion: CapabilityRef {
                generation: 0,
                ..CONFIG.completion
            },
            ..CONFIG
        },
        Config {
            completion: CapabilityRef {
                domain: SERVICE,
                ..CONFIG.completion
            },
            ..CONFIG
        },
    ] {
        assert!(matches!(Queue::<1>::new(&mut memory, config), Err(Denied)));
    }
    let config = Config {
        service: 99,
        ..CONFIG
    };
    assert!(matches!(
        Queue::<1>::new(&mut memory, config),
        Err(Memory(Error::UnknownDomain))
    ));
}

#[test]
fn all_frame_lengths_and_fixed_field_bit_flips_reject_before_admission() {
    let (mut memory, region) = fixture();
    let mut queue = Queue::<1>::new(&mut memory, CONFIG).unwrap();
    let good = request(1, region, 0);
    for end in 0..128 {
        assert_eq!(queue.submit(CLIENT, &good[..end]), Err(InvalidDescriptor));
    }
    let mut oversized = [0; 129];
    oversized[..128].copy_from_slice(&good);
    assert_eq!(queue.submit(CLIENT, &oversized), Err(InvalidDescriptor));
    for index in (0..16).chain(24..48).chain(80..128) {
        for bit in 0..8 {
            let mut bad = good;
            bad[index] ^= 1 << bit;
            assert_eq!(queue.submit(CLIENT, &bad), Err(InvalidDescriptor));
        }
    }
    for bad in [
        request(0, region, 0),
        request(1, CapabilityRef::default(), 0),
        request(
            1,
            CapabilityRef {
                generation: 0,
                ..region
            },
            0,
        ),
        request(1, region, u64::MAX - 6),
        encode_submission(CONFIG, 1, region, 0, 0),
    ] {
        assert_eq!(queue.submit(CLIENT, &bad), Err(InvalidDescriptor));
    }
    // The aligned wire format does not require the source slice to be aligned.
    oversized[1..].copy_from_slice(&good);
    queue.submit(CLIENT, &oversized[1..]).unwrap();
    oversized.fill(0);
    assert_eq!(queue.dispatch(SERVICE).unwrap().request_id, 1);
}

#[test]
fn checked_ranges_rights_and_generations_precede_lease_acquisition() {
    let (mut memory, region) = fixture();
    let restricted = [
        Rights::READ | Rights::WRITE,
        Rights::SUBMIT | Rights::READ,
        Rights::SUBMIT | Rights::WRITE,
    ]
    .map(|rights| {
        memory
            .delegate(CLIENT, region, CLIENT, rights, 0, 8)
            .unwrap()
    });
    let alias = memory
        .delegate(CLIENT, region, CLIENT, Rights::ALL, 99, 8)
        .unwrap();
    let mut queue = Queue::<3>::new(&mut memory, CONFIG).unwrap();
    for cap in restricted {
        assert_eq!(
            queue.submit(CLIENT, &request(1, cap, 0)),
            Err(Memory(Error::InsufficientRights))
        );
    }
    let foreign = CapabilityRef {
        domain: SERVICE,
        ..region
    };
    assert_eq!(
        queue.submit(CLIENT, &request(1, foreign, 0)),
        Err(Memory(Error::InvalidAuthority))
    );
    let stale = CapabilityRef {
        generation: 2,
        ..region
    };
    assert_eq!(
        queue.submit(CLIENT, &request(1, stale, 0)),
        Err(Memory(Error::StaleHandle))
    );
    assert_eq!(
        queue.submit(CLIENT, &request(1, region, PAGE_SIZE - 7)),
        Err(Memory(Error::Bounds))
    );
    assert_eq!(
        queue.submit(CLIENT, &request(1, alias, 1)),
        Err(Memory(Error::Bounds))
    );
    queue.submit(CLIENT, &request(1, alias, 0)).unwrap();
    assert_eq!(
        queue.dispatch(SERVICE).unwrap().view.physical_start,
        BASE + 99
    );
    assert_eq!(
        queue.submit(CLIENT, &request(2, region, 106)),
        Err(Memory(Error::Busy))
    );
    queue.submit(CLIENT, &request(2, region, 107)).unwrap();
    queue
        .submit(CLIENT, &request(3, region, PAGE_SIZE - 8))
        .unwrap();
    assert_eq!(queue.memory().accounting(CLIENT).unwrap().charged_pages, 2);
}

#[test]
fn caller_identity_controls_both_endpoints_and_ordered_teardown() {
    let (mut memory, region) = fixture();
    let mut queue = Queue::<1>::new(&mut memory, CONFIG).unwrap();
    let bytes = request(1, region, 0);
    assert_eq!(queue.submit(SERVICE, &bytes), Err(Denied));
    queue.submit(CLIENT, &bytes).unwrap();
    assert_eq!(queue.reply(SERVICE, 1, 1), Err(Phase));
    assert_eq!(queue.fault(CLIENT), Err(Denied));
    assert_eq!(queue.dispatch(CLIENT), Err(Denied));
    assert_eq!(queue.cancel(SERVICE, 1), Err(Denied));
    assert_eq!(queue.poll(SERVICE), Err(Denied));
    queue.dispatch(SERVICE).unwrap();
    assert_eq!(queue.dispatch(SERVICE), Err(Empty));
    assert_eq!(queue.reply(CLIENT, 1, 1), Err(Denied));
    assert_eq!(queue.reply(SERVICE, 2, 1), Err(Empty));
    assert_eq!(queue.reply(SERVICE, 1, 9), Err(Memory(Error::Bounds)));
    queue.reply(SERVICE, 1, 8).unwrap();
    assert_eq!(queue.reply(SERVICE, 1, 0), Err(Phase));
    assert_eq!(queue.cancel(CLIENT, 1), Err(Phase));
    assert_eq!(queue.quiesce(1), Err(Phase));
    assert_eq!(queue.poll(CLIENT).unwrap().produced_length, 8);
    assert_eq!(queue.poll(CLIENT), Err(Empty));
    queue.quiesce(1).unwrap();
    assert_eq!(queue.quiesce(1), Err(Phase));
}

#[test]
fn out_of_order_replies_and_partial_drains_preserve_fifo_slots() {
    let (mut memory, region) = fixture();
    let mut queue = Queue::<2>::new(&mut memory, CONFIG).unwrap();
    queue.submit(CLIENT, &request(1, region, 0)).unwrap();
    queue.submit(CLIENT, &request(2, region, 8)).unwrap();
    assert_eq!(queue.dispatch(SERVICE).unwrap().request_id, 1);
    assert_eq!(queue.dispatch(SERVICE).unwrap().request_id, 2);
    queue.reply(SERVICE, 2, 7).unwrap();
    assert_eq!(queue.poll(CLIENT), Err(Empty));
    queue.reply(SERVICE, 1, 6).unwrap();
    assert_eq!(queue.poll(CLIENT).unwrap().produced_length, 6);
    assert_eq!(queue.poll(CLIENT).unwrap().produced_length, 7);
    assert_eq!(
        queue.submit(CLIENT, &request(3, region, 16)),
        Err(Backpressure)
    );
    assert_eq!(queue.quiesce(2), Err(Phase));
    queue.quiesce(1).unwrap();
    assert_eq!(
        queue.submit(CLIENT, &request(3, region, 8)),
        Err(Memory(Error::Busy))
    );
    queue.submit(CLIENT, &request(3, region, 0)).unwrap();
    assert_eq!(queue.dispatch(SERVICE).unwrap().request_id, 3);
    queue.reply(SERVICE, 3, 8).unwrap();
    let third = queue.poll(CLIENT).unwrap();
    assert_eq!(
        (third.request_id, third.sequence, third.ownership_generation),
        (3, 3, 2)
    );
    assert_eq!(queue.quiesce(1), Err(Phase));
    queue.quiesce(2).unwrap();
    queue.quiesce(3).unwrap();
    memory.release_capability(CLIENT, region).unwrap();
    assert_eq!(memory.accounting(CLIENT).unwrap().charged_pages, 0);
}

#[test]
fn cancellation_stops_dispatch_and_fences_results_until_drain() {
    let (mut memory, region) = fixture();
    let mut queue = Queue::<3>::new(&mut memory, CONFIG).unwrap();
    queue.submit(CLIENT, &request(1, region, 0)).unwrap();
    queue.submit(CLIENT, &request(2, region, 8)).unwrap();
    queue.dispatch(SERVICE).unwrap();
    queue.cancel(CLIENT, 1).unwrap();
    queue.cancel(CLIENT, 2).unwrap();
    assert_eq!(queue.reply(SERVICE, 1, 8), Err(Phase));
    assert_eq!(queue.cancel(CLIENT, 2), Err(Phase));
    assert_eq!(queue.dispatch(SERVICE), Err(Empty));
    for id in 1..=2 {
        check_failure(
            queue.poll(CLIENT).unwrap(),
            id,
            abi::STATUS_CANCELLED,
            abi::MILESTONE_OUTPUT_FENCED,
        );
    }
    assert_eq!(
        queue.submit(CLIENT, &request(3, region, 0)),
        Err(Memory(Error::Busy))
    );
    queue.quiesce(1).unwrap();
    queue.submit(CLIENT, &request(3, region, 0)).unwrap();
    assert_eq!(queue.reply(SERVICE, 1, 8), Err(Empty));
    queue.quiesce(2).unwrap();
    assert_eq!(queue.dispatch(SERVICE).unwrap().request_id, 3);
}

#[test]
fn failed_service_must_drain_before_a_fresh_domain_can_resume() {
    let (mut memory, region) = fixture();
    let mut queue = Queue::<3>::new(&mut memory, CONFIG).unwrap();
    for i in 1..=3 {
        queue.submit(CLIENT, &request(i, region, i * 8)).unwrap();
    }
    queue.dispatch(SERVICE).unwrap();
    queue.reply(SERVICE, 1, 4).unwrap();
    queue.dispatch(SERVICE).unwrap();
    queue.fault(SERVICE).unwrap();
    assert_eq!(queue.submit(CLIENT, &request(4, region, 8)), Err(Offline));
    assert_eq!(queue.reply(SERVICE, 2, 2), Err(Offline));
    assert_eq!(queue.dispatch(SERVICE), Err(Offline));
    assert_eq!(queue.poll(CLIENT).unwrap().status, abi::STATUS_OK);
    queue.quiesce(1).unwrap();
    for i in [2, 3] {
        check_failure(
            queue.poll(CLIENT).unwrap(),
            i,
            abi::STATUS_PEER_FAULT,
            abi::MILESTONE_FAULT_REPORTED,
        );
        assert_eq!(queue.restart(REPLACEMENT), Err(Phase));
        queue.quiesce(i).unwrap();
    }
    assert_eq!(queue.restart(SERVICE), Err(Denied));
    assert_eq!(queue.restart(99), Err(Memory(Error::UnknownDomain)));
    queue.restart(REPLACEMENT).unwrap();
    assert_eq!(queue.submit(CLIENT, &request(3, region, 0)), Err(Replay));
    queue.submit(CLIENT, &request(4, region, 0)).unwrap();
    assert_eq!(queue.dispatch(SERVICE), Err(Denied));
    queue.dispatch(REPLACEMENT).unwrap();
    assert_eq!(queue.reply(SERVICE, 4, 1), Err(Denied));
    queue.reply(REPLACEMENT, 4, 1).unwrap();
    let result = queue.poll(CLIENT).unwrap();
    assert_eq!((result.request_id, result.sequence), (4, 4));
    queue.quiesce(4).unwrap();
}

#[test]
fn ancestor_revocation_suppresses_unpublished_results_and_denies_redispatch() {
    let (mut memory, _) = fixture();
    let owner = memory
        .allocate(REPLACEMENT, 1, 0, Rights::ALL, |_| Ok(()))
        .unwrap();
    let alias = memory
        .delegate(REPLACEMENT, owner, CLIENT, Rights::ALL, 0, 32)
        .unwrap();
    let mut queue = Queue::<3>::new(&mut memory, CONFIG).unwrap();
    for i in 1..=3 {
        queue
            .submit(CLIENT, &request(i, alias, (i - 1) * 8))
            .unwrap();
    }
    queue.dispatch(SERVICE).unwrap();
    queue.reply(SERVICE, 1, 4).unwrap();
    queue.dispatch(SERVICE).unwrap();
    queue.revoke(REPLACEMENT, owner).unwrap();
    assert_eq!(queue.reply(SERVICE, 2, 1), Err(Phase));
    assert_eq!(queue.dispatch(SERVICE), Err(Empty));
    for i in 1..=3 {
        check_failure(
            queue.poll(CLIENT).unwrap(),
            i,
            abi::STATUS_INVALID_AUTHORITY,
            abi::MILESTONE_OUTPUT_FENCED,
        );
        queue.quiesce(i).unwrap();
    }
    assert_eq!(
        queue.submit(CLIENT, &request(4, alias, 0)),
        Err(Memory(Error::Revoked))
    );
    memory.release_capability(CLIENT, alias).unwrap();
    memory.release_capability(REPLACEMENT, owner).unwrap();
    assert_eq!(memory.accounting(REPLACEMENT).unwrap().charged_pages, 0);
}

#[test]
fn dropping_a_channel_never_fabricates_backend_quiescence() {
    let (mut memory, region) = fixture();
    {
        let mut queue = Queue::<1>::new(&mut memory, CONFIG).unwrap();
        queue.submit(CLIENT, &request(1, region, 0)).unwrap();
        queue.cancel(CLIENT, 1).unwrap();
        queue.poll(CLIENT).unwrap();
    }
    assert_eq!(memory.release_capability(CLIENT, region), Err(Error::Busy));
    assert_eq!(
        memory.acquire(CLIENT, region, Access::Read, 0, 1),
        Err(Error::Busy)
    );
    assert_eq!(memory.accounting(CLIENT).unwrap().charged_pages, 2);
}

#[test]
fn repeated_non_power_of_two_wrap_and_request_exhaustion_never_replay() {
    let (mut memory, region) = fixture();
    let mut queue = Queue::<3>::new(&mut memory, CONFIG).unwrap();
    for base in (1..=12_288).step_by(3) {
        for n in 0..3 {
            queue
                .submit(CLIENT, &request(base + n, region, n * 8))
                .unwrap();
        }
        queue.cancel(CLIENT, base + 1).unwrap();
        for id in [base, base + 2] {
            assert_eq!(queue.dispatch(SERVICE).unwrap().request_id, id);
            queue.reply(SERVICE, id, 8).unwrap();
        }
        for id in base..base + 3 {
            let result = queue.poll(CLIENT).unwrap();
            assert_eq!((result.sequence, result.request_id), (id, id));
            let status = if id == base + 1 {
                abi::STATUS_CANCELLED
            } else {
                abi::STATUS_OK
            };
            assert_eq!(result.status, status);
            queue.quiesce(id).unwrap();
        }
    }
    let last = request(u64::MAX, region, 0);
    queue.submit(CLIENT, &last).unwrap();
    queue.cancel(CLIENT, u64::MAX).unwrap();
    assert_eq!(queue.poll(CLIENT).unwrap().sequence, 12_289);
    queue.quiesce(u64::MAX).unwrap();
    assert_eq!(queue.submit(CLIENT, &last), Err(Replay));
    assert_eq!(queue.submit(CLIENT, &request(1, region, 0)), Err(Replay));
}
