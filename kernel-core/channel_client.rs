//! Two outstanding requests on one freshly provisioned local channel.
//! Keep one client for its lifetime, including across service restarts.
//! The dispatcher authenticates callers and enforces rights, bounds and leases.

use core::ops::Range;
use tessryn_channel::{ChannelError, Config, encode_submission};
use tessryn_owned_memory::{CapabilityRef, abi};

pub struct Client {
    config: Config,
    region: CapabilityRef,
    completed: u64,
    pending: [Option<Range<u64>>; 2],
}

impl Client {
    pub fn new(config: Config, region: CapabilityRef) -> Self {
        Self {
            config,
            region,
            completed: 0,
            pending: [None, None],
        }
    }

    /// The transport returns Ok only for an accepted submission. Definitive
    /// rejections consume neither a request ID nor a client slot.
    pub fn submit(
        &mut self,
        offset: u64,
        length: u64,
        send: impl FnOnce(&[u8; 128]) -> Result<(), ChannelError>,
    ) -> Result<u64, ChannelError> {
        let index = self
            .pending
            .iter()
            .position(Option::is_none)
            .ok_or(ChannelError::Backpressure)?;
        let end = offset
            .checked_add(length)
            .filter(|&end| end > offset)
            .ok_or(ChannelError::InvalidDescriptor)?;
        // This client assigns consecutive IDs starting at one. Only accepted
        // requests count, so their IDs also match the completion sequence.
        let id = self
            .completed
            .checked_add(index as u64 + 1)
            .ok_or(ChannelError::Replay)?;
        send(&encode_submission(
            self.config,
            id,
            self.region,
            offset,
            length,
        ))?;
        self.pending[index] = Some(offset..end);
        Ok(id)
    }

    /// Match an authenticated, typed local completion to its submitted bytes.
    /// A valid terminal error has no output. A range describes the result only.
    /// The trusted adapter alone owns the lease and determines safe reuse.
    pub fn observe(&mut self, result: abi::Completion) -> Result<Option<Range<u64>>, ChannelError> {
        let slice = self.pending[0].as_ref().ok_or(ChannelError::Empty)?;
        let header = abi::Header {
            major: abi::ABI_MAJOR,
            minor: abi::ABI_MINOR,
            size: 80,
            kind: abi::KIND_COMPLETION,
            ..Default::default()
        };
        let next = self.completed + 1; // A pending ID already passed checked_add.
        if result.header != header
            || result.placement_epoch != 0
            || result.reserved != 0
            || result.request_id != next
            || result.sequence != next
        {
            return Err(ChannelError::InvalidDescriptor);
        }
        let output = match (result.status, result.milestone) {
            (abi::STATUS_OK, abi::MILESTONE_EXECUTION_COMPLETED)
                if result.region == self.region
                    && result.ownership_generation != 0
                    && result.produced_length <= slice.end - slice.start =>
            {
                Some(slice.start..slice.start + result.produced_length)
            }
            (
                abi::STATUS_CANCELLED | abi::STATUS_INVALID_AUTHORITY,
                abi::MILESTONE_OUTPUT_FENCED,
            )
            | (abi::STATUS_PEER_FAULT, abi::MILESTONE_FAULT_REPORTED)
                if result.region == CapabilityRef::default()
                    && result.ownership_generation == 0
                    && result.produced_length == 0 =>
            {
                None
            }
            _ => return Err(ChannelError::InvalidDescriptor),
        };
        self.pending[0] = self.pending[1].take();
        self.completed = next;
        Ok(output)
    }
}
