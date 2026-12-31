//! K04 local, serialized registered-buffer channels. All caller IDs must be
//! authenticated by the dispatcher. No physical addresses cross that boundary.
#![no_std]
#![forbid(unsafe_code)]

use tessryn_owned_memory::{
    Access, CapabilityRef, Error, LeaseId, MemoryPolicy, RegionView, Rights, abi,
};

/// Installed by a trusted dispatcher after negotiating the local ABI profile.
/// The completion endpoint has its own namespace, separate from RAM handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    pub client: u64,
    pub service: u64,
    pub task_id: u64,
    pub budget_id: u64,
    pub completion: CapabilityRef,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelError {
    InvalidDescriptor,
    Denied,
    Replay,
    Backpressure,
    Empty,
    Phase,
    Offline,
    Memory(Error),
}

impl From<Error> for ChannelError {
    fn from(error: Error) -> Self {
        Self::Memory(error)
    }
}

/// For the trusted adapter only. Copy the checked slice to a service-private
/// buffer or install a separately authorized mapping before entering user mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Work {
    pub request_id: u64,
    pub view: RegionView,
}

fn put_capability(bytes: &mut [u8], cap: CapabilityRef) {
    bytes[..4].copy_from_slice(&cap.slot.to_le_bytes());
    bytes[4..8].copy_from_slice(&cap.generation.to_le_bytes());
    bytes[8..16].copy_from_slice(&cap.domain.to_le_bytes());
}

/// The single supported operation reads and replaces a bounded slice in place.
pub fn encode_submission(
    config: Config,
    request_id: u64,
    region: CapabilityRef,
    offset: u64,
    length: u64,
) -> [u8; 128] {
    let mut bytes = [0; 128];
    bytes[0..2].copy_from_slice(&abi::ABI_MAJOR.to_le_bytes());
    bytes[2..4].copy_from_slice(&abi::ABI_MINOR.to_le_bytes());
    bytes[4..8].copy_from_slice(&128u32.to_le_bytes());
    bytes[8..10].copy_from_slice(&abi::KIND_SUBMISSION.to_le_bytes());
    bytes[16..24].copy_from_slice(&request_id.to_le_bytes());
    bytes[24..32].copy_from_slice(&config.task_id.to_le_bytes());
    bytes[40..44].copy_from_slice(&abi::OP_EXECUTE.to_le_bytes());
    put_capability(&mut bytes[48..64], region);
    bytes[64..72].copy_from_slice(&offset.to_le_bytes());
    bytes[72..80].copy_from_slice(&length.to_le_bytes());
    put_capability(&mut bytes[80..96], config.completion);
    bytes[112..120].copy_from_slice(&config.budget_id.to_le_bytes());
    bytes
}

#[derive(Clone, Copy)]
struct Submission {
    request_id: u64,
    region: CapabilityRef,
    offset: u64,
    length: u64,
}

fn decode(config: Config, bytes: &[u8]) -> Result<Submission, ChannelError> {
    let frame: &[u8; 128] = bytes
        .try_into()
        .map_err(|_| ChannelError::InvalidDescriptor)?;
    let request_id = u64::from_le_bytes(frame[16..24].try_into().unwrap());
    let region = CapabilityRef {
        slot: u32::from_le_bytes(frame[48..52].try_into().unwrap()),
        generation: u32::from_le_bytes(frame[52..56].try_into().unwrap()),
        domain: u64::from_le_bytes(frame[56..64].try_into().unwrap()),
    };
    let offset = u64::from_le_bytes(frame[64..72].try_into().unwrap());
    let length = u64::from_le_bytes(frame[72..80].try_into().unwrap());
    // Compare every other byte against the provisioned, canonical v1 request.
    // This also rejects nonzero epochs, dependencies, deadlines and padding.
    if request_id == 0
        || region.generation == 0
        || region.domain == 0
        || length == 0
        || offset.checked_add(length).is_none()
        || *frame != encode_submission(config, request_id, region, offset, length)
    {
        return Err(ChannelError::InvalidDescriptor);
    }
    Ok(Submission {
        request_id,
        region,
        offset,
        length,
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Queued,
    Running,
    Replied(u64),
    Cancelled,
    Faulted,
    Revoked,
}

impl State {
    fn pending(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }
}

#[derive(Clone, Copy)]
struct Entry {
    work: Work,
    region: CapabilityRef,
    lease: LeaseId,
    state: State,
}

/// One ring reserves both request and completion space at acceptance. The
/// first `reported` occupied slots await trusted teardown. Polling a completion
/// never frees its slot or backing, even on cancellation or service failure.
pub struct Channel<
    'a,
    const N: usize,
    const D: usize,
    const R: usize,
    const C: usize,
    const O: usize,
    const F: usize,
> {
    memory: &'a mut MemoryPolicy<D, R, C, O, F>,
    config: Config,
    entries: [Option<Entry>; N],
    head: usize,
    occupied: usize,
    reported: usize,
    last_request: u64,
    sequence: u64,
    offline: bool,
}

impl<
    'a,
    const N: usize,
    const D: usize,
    const R: usize,
    const C: usize,
    const O: usize,
    const F: usize,
> Channel<'a, N, D, R, C, O, F>
{
    pub fn new(
        memory: &'a mut MemoryPolicy<D, R, C, O, F>,
        config: Config,
    ) -> Result<Self, ChannelError> {
        if N == 0
            || config.client == config.service
            || config.completion.domain != config.client
            || config.completion.generation == 0
            || config.task_id == 0
            || config.budget_id == 0
        {
            return Err(ChannelError::Denied);
        }
        memory.accounting(config.client)?;
        memory.accounting(config.service)?;
        Ok(Self {
            memory,
            config,
            entries: [None; N],
            head: 0,
            occupied: 0,
            reported: 0,
            last_request: 0,
            sequence: 0,
            offline: false,
        })
    }

    pub fn memory(&self) -> &MemoryPolicy<D, R, C, O, F> {
        self.memory
    }

    fn client(&self, caller: u64) -> Result<(), ChannelError> {
        if caller == self.config.client {
            Ok(())
        } else {
            Err(ChannelError::Denied)
        }
    }

    fn service(&self, caller: u64) -> Result<(), ChannelError> {
        if caller != self.config.service {
            return Err(ChannelError::Denied);
        }
        if self.offline {
            Err(ChannelError::Offline)
        } else {
            Ok(())
        }
    }

    fn find(entries: &mut [Option<Entry>; N], request_id: u64) -> Result<&mut Entry, ChannelError> {
        entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.work.request_id == request_id)
            .ok_or(ChannelError::Empty)
    }

    /// Accept once. A rejected frame consumes neither an ID nor a lease.
    pub fn submit(&mut self, caller: u64, bytes: &[u8]) -> Result<(), ChannelError> {
        self.client(caller)?;
        if self.offline {
            return Err(ChannelError::Offline);
        }
        let Submission {
            request_id,
            region,
            offset,
            length,
        } = decode(self.config, bytes)?;
        if request_id <= self.last_request {
            return Err(ChannelError::Replay);
        }
        if self.occupied == N {
            return Err(ChannelError::Backpressure);
        }
        let rights = Rights::READ | Rights::WRITE | Rights::SUBMIT;
        let view = self
            .memory
            .authorize(caller, region, rights, offset, length)?;
        let lease = self
            .memory
            .acquire(caller, region, Access::Write, offset, length)?;
        self.entries[(self.head + self.occupied) % N] = Some(Entry {
            work: Work { request_id, view },
            region,
            lease,
            state: State::Queued,
        });
        self.last_request = request_id;
        self.occupied += 1;
        Ok(())
    }

    /// Return the oldest queued request once. The trusted adapter must retain
    /// the work handle privately and mediate every service access to its bytes.
    pub fn dispatch(&mut self, caller: u64) -> Result<Work, ChannelError> {
        self.service(caller)?;
        for i in self.reported..self.occupied {
            let entry = self.entries[(self.head + i) % N].as_mut().unwrap();
            if entry.state == State::Queued {
                entry.state = State::Running;
                return Ok(entry.work);
            }
        }
        Err(ChannelError::Empty)
    }

    pub fn reply(
        &mut self,
        caller: u64,
        request_id: u64,
        produced_length: u64,
    ) -> Result<(), ChannelError> {
        self.service(caller)?;
        let entry = Self::find(&mut self.entries, request_id)?;
        if entry.state != State::Running {
            return Err(ChannelError::Phase);
        }
        if produced_length > entry.work.view.length {
            return Err(ChannelError::Memory(Error::Bounds));
        }
        self.memory.complete(self.config.client, entry.lease)?;
        entry.state = State::Replied(produced_length);
        Ok(())
    }

    /// Stop future dispatch and fence output in this serialized operation.
    /// The backend may still need to drain an already dispatched operation.
    pub fn cancel(&mut self, caller: u64, request_id: u64) -> Result<(), ChannelError> {
        self.client(caller)?;
        let entry = Self::find(&mut self.entries, request_id)?;
        if !entry.state.pending() {
            return Err(ChannelError::Phase);
        }
        self.memory.fence(entry.lease)?;
        entry.state = State::Cancelled;
        Ok(())
    }

    /// Trusted service failure notification. Preserve previously final outcomes.
    pub fn fault(&mut self, service: u64) -> Result<(), ChannelError> {
        self.service(service)?;
        self.offline = true;
        for entry in self
            .entries
            .iter_mut()
            .flatten()
            .filter(|e| e.state.pending())
        {
            self.memory.fence(entry.lease)?;
            entry.state = State::Faulted;
        }
        Ok(())
    }

    /// Propagate revocation through delegated views, suppressing even completed
    /// but unpublished output. Published entries still await their drain.
    pub fn revoke(&mut self, caller: u64, handle: CapabilityRef) -> Result<(), ChannelError> {
        self.memory.revoke(caller, handle)?;
        for i in self.reported..self.occupied {
            let entry = self.entries[(self.head + i) % N].as_mut().unwrap();
            if self.memory.region_info(self.config.client, entry.region) == Err(Error::Revoked) {
                if entry.state.pending() {
                    self.memory.fence(entry.lease)?;
                    entry.state = State::Revoked;
                } else if matches!(entry.state, State::Replied(_)) {
                    entry.state = State::Revoked;
                }
            }
        }
        Ok(())
    }

    /// Completions are observed once in acceptance order. Sequence exhaustion
    /// cannot precede request ID exhaustion since every accepted ID increases.
    pub fn poll(&mut self, caller: u64) -> Result<abi::Completion, ChannelError> {
        self.client(caller)?;
        if self.reported == self.occupied {
            return Err(ChannelError::Empty);
        }
        let entry = self.entries[(self.head + self.reported) % N].unwrap();
        let (status, milestone) = match entry.state {
            State::Queued | State::Running => return Err(ChannelError::Empty),
            State::Replied(_) => (abi::STATUS_OK, abi::MILESTONE_EXECUTION_COMPLETED),
            State::Cancelled => (abi::STATUS_CANCELLED, abi::MILESTONE_OUTPUT_FENCED),
            State::Faulted => (abi::STATUS_PEER_FAULT, abi::MILESTONE_FAULT_REPORTED),
            State::Revoked => (abi::STATUS_INVALID_AUTHORITY, abi::MILESTONE_OUTPUT_FENCED),
        };
        self.sequence += 1;
        self.reported += 1;
        let mut result = abi::Completion {
            header: abi::Header {
                major: abi::ABI_MAJOR,
                minor: abi::ABI_MINOR,
                size: 80,
                kind: abi::KIND_COMPLETION,
                ..Default::default()
            },
            request_id: entry.work.request_id,
            sequence: self.sequence,
            status,
            milestone,
            ..Default::default()
        };
        if let State::Replied(length) = entry.state {
            result.region = entry.region;
            result.produced_length = length;
            result.ownership_generation = entry.lease.generation();
        }
        Ok(result)
    }

    /// Trusted, in-order backend drain acknowledgment. Never expose this to
    /// either endpoint or call it merely because a terminal result was polled.
    pub fn quiesce(&mut self, request_id: u64) -> Result<(), ChannelError> {
        if self.reported == 0 {
            return Err(ChannelError::Phase);
        }
        let entry = self.entries[self.head].unwrap();
        if entry.work.request_id != request_id {
            return Err(ChannelError::Phase);
        }
        self.memory.quiesce(entry.lease)?;
        self.entries[self.head] = None;
        self.head = (self.head + 1) % N;
        self.reported -= 1;
        self.occupied -= 1;
        Ok(())
    }

    /// Rebind only to a newly provisioned domain. Never reset client IDs,
    /// completion sequence, or memory generations across a service restart.
    pub fn restart(&mut self, service: u64) -> Result<(), ChannelError> {
        if !self.offline || self.occupied != 0 {
            return Err(ChannelError::Phase);
        }
        if service <= self.config.service || service == self.config.client {
            return Err(ChannelError::Denied);
        }
        self.memory.accounting(service)?;
        self.config.service = service;
        self.offline = false;
        Ok(())
    }
}
