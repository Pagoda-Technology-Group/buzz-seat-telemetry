//! Buzz seat telemetry bridge library.
//!
//! Tails local agent harness transcripts (Claude Code, Codex, Goose) and publishes
//! NIP-44 encrypted kind-24200 observer frames signed by each seat to the seat's
//! configured Buzz relay.

pub mod dash;
pub mod frame;
pub mod keys;
pub mod run;
pub mod seats;
pub mod sources;
