//! The DTLS 1.2 flight retransmission state machine (RFC 6347 section 4.2.4, Figure 3, and section 4.2.4.1 for the
//! timer values).
//!
//! The component reads no clock and performs no I/O. The caller passes a monotonic time in milliseconds
//! (`now_ms`) with every call, reports what happened as an [`Event`], and acts on the returned [`Action`]. After each
//! call [`Retransmitter::next_deadline`] says when [`Retransmitter::handle_timeout`] must be called next.
//!
//! States: `Preparing` (the caller builds the next flight), `Sending` (the caller transmits a flight; entered after a
//! [`Action::Retransmit`] until the caller reports [`Event::FlightSent`]), `Waiting` (the timer runs) and `Finished`.
//!
//! Policy that RFC 6347 leaves open and this module fixes (all in [`Config`]): the retransmission cap, the hold time
//! after the last flight (the RFC says "at least twice the default MSL"; RFC 9293 takes the MSL as 2 minutes), and a
//! minimum interval between duplicate-triggered retransmissions, which bounds the amplification a peer can cause.
//! Time that goes backwards never panics: differences saturate at zero and a timer does not fire early.
//!
//! Rehandshake (`HelloRequest`, the `Finished` to `Preparing` edge of Figure 3) is not modelled.

/// Which side of the handshake this machine serves; it only decides the starting state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Sends the first flight: starts in `Preparing`.
    Client,
    /// Starts in `Waiting` with an empty buffer and no timer.
    Server,
}

/// The state of Figure 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The caller computes and buffers the next flight.
    Preparing,
    /// The caller transmits the buffered flight and then reports [`Event::FlightSent`].
    Sending,
    /// A flight is out and the retransmit timer runs (or, for a server before the first flight, nothing is buffered).
    Waiting,
    /// The handshake is over, failed, or the final flight is being held for retransmission.
    Finished,
}

/// Timer and policy parameters. Times are milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Initial retransmit timer; RFC 6347 section 4.2.4.1 recommends 1 second.
    pub initial_ms: u64,
    /// Upper bound of the doubled timer; the RFC says "no less than" 60 seconds.
    pub max_ms: u64,
    /// Retransmissions by timer expiry before [`Action::Fail`]. Not set by the RFC.
    pub max_retransmits: u32,
    /// How long the sender of the last flight keeps answering a peer retransmission (twice the 2 minute MSL).
    pub hold_ms: u64,
    /// Minimum time between two retransmissions of a flight that a peer duplicate can trigger.
    pub dup_min_interval_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            initial_ms: 1_000,
            max_ms: 60_000,
            max_retransmits: 10,
            hold_ms: 240_000,
            dup_min_interval_ms: 500,
        }
    }
}

/// What the caller reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The buffered flight was transmitted. `last` is true for the final flight of the handshake (only read for the
    /// first transmission of a flight).
    FlightSent {
        /// This is the final flight of the handshake.
        last: bool,
    },
    /// Records of the peer's next flight were processed. A flight that is not `complete` (a partial message or only
    /// some of the messages) changes nothing. A complete flight with `new == false` is a retransmission, treated as
    /// [`Event::PeerDuplicate`].
    PeerFlightReceived {
        /// Every message of the flight has arrived.
        complete: bool,
        /// The flight is the next one, not a repeat of one already processed.
        new: bool,
        /// It is the final flight of the handshake as seen by this side (nothing further to send).
        last: bool,
    },
    /// The peer repeated a flight we have already processed.
    PeerDuplicate,
}

/// What the caller must do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing.
    None,
    /// Transmit the buffered flight again, then report [`Event::FlightSent`] (not needed while holding after the
    /// final flight).
    Retransmit,
    /// The retransmission budget is spent: abandon the handshake.
    Fail,
    /// The handshake is complete.
    Done,
    /// The hold after the final flight ended: the flight buffer can be dropped.
    Release,
}

/// The retransmission state machine.
#[derive(Clone, Debug)]
pub struct Retransmitter {
    cfg: Config,
    state: State,
    deadline: Option<u64>,
    interval: u64,
    retransmits: u32,
    last_tx: u64,
    has_flight: bool,
    flight_last: bool,
    holding: bool,
    end: End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Open,
    Failed,
}

impl Retransmitter {
    /// A machine in its role's starting state.
    #[must_use]
    pub fn new(role: Role, cfg: Config) -> Self {
        Retransmitter {
            cfg,
            state: match role {
                Role::Client => State::Preparing,
                Role::Server => State::Waiting,
            },
            deadline: None,
            interval: cfg.initial_ms,
            retransmits: 0,
            last_tx: 0,
            has_flight: false,
            flight_last: false,
            holding: false,
            end: End::Open,
        }
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The current timer interval in milliseconds.
    #[must_use]
    pub fn interval_ms(&self) -> u64 {
        self.interval
    }

    /// Timer-driven retransmissions of the current flight so far.
    #[must_use]
    pub fn retransmits(&self) -> u32 {
        self.retransmits
    }

    /// True after [`Action::Fail`].
    #[must_use]
    pub fn failed(&self) -> bool {
        self.end == End::Failed
    }

    /// The time at which [`Self::handle_timeout`] must be called, if a timer (or hold) is running.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.deadline
    }

    fn reset_timer(&mut self) {
        self.interval = self.cfg.initial_ms;
        self.retransmits = 0;
        self.deadline = None;
    }

    /// Feed one event at time `now_ms`.
    pub fn handle_event(&mut self, now_ms: u64, event: Event) -> Action {
        match event {
            Event::FlightSent { last } => self.flight_sent(now_ms, last),
            Event::PeerDuplicate => self.duplicate(now_ms),
            Event::PeerFlightReceived {
                complete,
                new,
                last,
            } => {
                if !complete {
                    Action::None
                } else if !new {
                    self.duplicate(now_ms)
                } else {
                    self.next_flight(last)
                }
            }
        }
    }

    fn flight_sent(&mut self, now_ms: u64, last: bool) -> Action {
        match self.state {
            State::Preparing => {
                self.has_flight = true;
                self.flight_last = last;
                self.reset_timer();
                self.start_wait_or_finish(now_ms)
            }
            State::Sending => self.start_wait_or_finish(now_ms),
            State::Waiting | State::Finished => Action::None,
        }
    }

    fn start_wait_or_finish(&mut self, now_ms: u64) -> Action {
        self.last_tx = now_ms;
        if self.flight_last {
            self.state = State::Finished;
            self.holding = true;
            self.deadline = Some(now_ms.saturating_add(self.cfg.hold_ms));
            Action::Done
        } else {
            self.state = State::Waiting;
            self.deadline = Some(now_ms.saturating_add(self.interval));
            Action::None
        }
    }

    fn next_flight(&mut self, last: bool) -> Action {
        if self.state != State::Waiting {
            return Action::None;
        }
        self.reset_timer();
        self.has_flight = false;
        if last {
            self.state = State::Finished;
            Action::Done
        } else {
            self.state = State::Preparing;
            Action::None
        }
    }

    fn duplicate(&mut self, now_ms: u64) -> Action {
        let waiting = self.state == State::Waiting && self.has_flight;
        let holding = self.state == State::Finished && self.holding;
        if !(waiting || holding)
            || now_ms.saturating_sub(self.last_tx) < self.cfg.dup_min_interval_ms
        {
            return Action::None;
        }
        self.last_tx = now_ms;
        if waiting {
            self.state = State::Sending;
            self.deadline = None;
        }
        Action::Retransmit
    }

    /// Call when `now_ms` reaches [`Self::next_deadline`]. An early or backwards `now_ms` does nothing.
    pub fn handle_timeout(&mut self, now_ms: u64) -> Action {
        let Some(deadline) = self.deadline else {
            return Action::None;
        };
        if now_ms < deadline {
            return Action::None;
        }
        match self.state {
            State::Waiting => {
                if self.retransmits >= self.cfg.max_retransmits {
                    self.state = State::Finished;
                    self.end = End::Failed;
                    self.deadline = None;
                    return Action::Fail;
                }
                self.retransmits += 1;
                self.interval = self.interval.saturating_mul(2).min(self.cfg.max_ms);
                self.last_tx = now_ms;
                self.state = State::Sending;
                self.deadline = None;
                Action::Retransmit
            }
            State::Finished if self.holding => {
                self.holding = false;
                self.has_flight = false;
                self.deadline = None;
                Action::Release
            }
            _ => Action::None,
        }
    }
}
