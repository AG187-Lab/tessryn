//! A freestanding, in-process correctness reference for a local service.
//! Mock RAM and caller IDs exercise policy. No CPU mappings or traps are used.
#![no_std]
#![forbid(unsafe_code)]

pub mod channel_client;

use channel_client::Client;
use tessryn_channel::{Channel, ChannelError, Config};
use tessryn_owned_memory::{CapabilityRef, FrameRange, MemoryPolicy, PAGE_SIZE, Rights, abi};

const CLIENT: u64 = 1;
const SERVICE: u64 = 2;
const BASE: u64 = 0x10_0000;
const CONFIG: Config = Config {
    client: CLIENT,
    service: SERVICE,
    task_id: 7,
    budget_id: 17,
    completion: CapabilityRef {
        domain: CLIENT,
        slot: 0,
        generation: 1,
    },
};

pub type Reply = ([u8; 4], abi::Completion);

pub fn round_trip() -> Result<Reply, ChannelError> {
    Ok(exchange([*b"ping"])?[0])
}

/// One registered page, two disjoint requests, and service replies in reverse.
pub fn paired_round_trip() -> Result<[Reply; 2], ChannelError> {
    exchange([*b"ping", *b"pong"])
}

fn exchange<const N: usize>(words: [[u8; 4]; N]) -> Result<[Reply; N], ChannelError> {
    let mut ram = [0xa5; PAGE_SIZE as usize];
    let mut memory = MemoryPolicy::<2, 1, 1, N, 1>::new(36, &[])?;
    let backing = FrameRange::new(BASE, 1)?;
    memory.add_free_extent(backing)?;
    memory.create_domain(CLIENT, 1)?;
    memory.create_domain(SERVICE, 0)?;
    let rights = Rights::READ | Rights::WRITE | Rights::SUBMIT;
    let region = memory.allocate(CLIENT, 1, 0, rights, |range| {
        if range != backing {
            return Err(());
        }
        ram.fill(0);
        Ok(())
    })?;
    let mut channel: Channel<N, _, _, _, _, _> = Channel::new(&mut memory, CONFIG)?;
    let mut client = Client::new(CONFIG, region);
    for (i, word) in words.iter().enumerate() {
        let start = 12 + i * word.len();
        ram[start..start + word.len()].copy_from_slice(word);
        client.submit(start as u64, word.len() as u64, |frame| {
            channel.submit(CLIENT, frame)
        })?;
    }

    // The trusted adapter dispatches in order. Only private copies of the
    // admitted bytes go to the simulated service. Commit before the next poll.
    let mut jobs = [None; N];
    for job in &mut jobs {
        *job = Some(channel.dispatch(SERVICE)?);
    }
    for work in jobs.into_iter().rev().flatten() {
        let start = (work.view.physical_start - BASE) as usize;
        let slice = &mut ram[start..start + work.view.length as usize];
        let mut private = [0; 4];
        private.copy_from_slice(slice);
        private.make_ascii_uppercase();
        channel.reply(SERVICE, work.request_id, private.len() as u64)?;
        slice.copy_from_slice(&private);
    }

    let mut replies = [([0; 4], abi::Completion::default()); N];
    for (word, result) in &mut replies {
        *result = channel.poll(CLIENT)?;
        let output = client.observe(*result)?;
        // The adapter knows the local copy has returned and no user mapping,
        // device or task can still access these bytes.
        channel.quiesce(result.request_id)?;
        let output = output.ok_or(ChannelError::Phase)?;
        *word = ram[output.start as usize..output.end as usize]
            .try_into()
            .map_err(|_| ChannelError::InvalidDescriptor)?;
    }
    memory.release_capability(CLIENT, region)?;
    Ok(replies)
}

#[cfg(test)]
#[path = "channel_tests.rs"]
mod tests;
