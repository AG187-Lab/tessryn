//! A freestanding, in-process correctness reference for a local service.
//! Mock RAM and caller IDs exercise policy. No CPU mappings or traps are used.
#![no_std]
#![forbid(unsafe_code)]

use tessryn_channel::{Channel, ChannelError, Config, encode_submission};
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

/// Simulate the trusted adapter copying a bounded request to private service
/// storage, then accepting the answer before committing the returned bytes.
pub fn round_trip() -> Result<([u8; 4], abi::Completion), ChannelError> {
    let mut ram = [0xa5; PAGE_SIZE as usize];
    let mut memory = MemoryPolicy::<2, 1, 1, 1, 1>::new(36, &[])?;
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
    ram[12..16].copy_from_slice(b"ping");
    let mut channel: Channel<1, _, _, _, _, _> = Channel::new(&mut memory, CONFIG)?;
    let request = encode_submission(CONFIG, 1, region, 12, 4);
    channel.submit(CLIENT, &request)?;
    let work = channel.dispatch(SERVICE)?;
    let start = (work.view.physical_start - BASE) as usize;
    let slice = &mut ram[start..start + work.view.length as usize];
    let mut private = [0; 4];
    private.copy_from_slice(slice);
    private.make_ascii_uppercase();
    channel.reply(SERVICE, work.request_id, private.len() as u64)?;
    slice.copy_from_slice(&private);
    let completion = channel.poll(CLIENT)?;
    // The local copy has returned. No mappings, tasks or devices retain RAM.
    channel.quiesce(completion.request_id)?;
    let mut response = [0; 4];
    response.copy_from_slice(&ram[12..16]);
    memory.release_capability(CLIENT, region)?;
    Ok((response, completion))
}

#[cfg(test)]
#[path = "channel_tests.rs"]
mod tests;
