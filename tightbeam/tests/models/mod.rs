//! The state models, which the house checker in `tightbeam::testing::fdr`
//! reads.
//!
//! Each model drives the code under test through every state it reaches, and
//! its module doc names its steps and its properties.

#[cfg(feature = "colony")]
mod circuit_breaker;
#[cfg(feature = "colony")]
mod control_order;
#[cfg(feature = "colony")]
mod flood;
#[cfg(feature = "colony")]
mod lease;
#[cfg(feature = "colony")]
mod peer_table;
#[cfg(feature = "colony")]
mod replay_guard;
#[cfg(feature = "colony")]
mod route_ownership;

#[cfg(feature = "transport-cms")]
mod handshake;
#[cfg(all(feature = "transport-hpke", feature = "tcp", feature = "tokio", mux_rekey))]
mod mux_client;
#[cfg(mux_rekey)]
mod mux_server;
#[cfg(all(feature = "transport-cms", mux_rekey))]
mod rekey;
#[cfg(all(feature = "transport-cms", any(feature = "tcp", feature = "async-transport")))]
mod server_session;
#[cfg(feature = "instrument")]
mod trace_collector;
