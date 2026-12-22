//! The integration tests of the transport layer.

mod cms_socket;
mod cms_toolkit;
mod connection_pool;
mod connection_reuse;
mod key_purposes;
mod loopback;
mod macros;
pub(crate) mod multiplex;
mod mutual_auth;
mod negotiation;
mod paywall;
mod pool_mux;
mod receipt;
mod split;
mod tcp_transport;

#[cfg(all(
	feature = "transport-hpke",
	feature = "tcp",
	feature = "tokio",
	feature = "testing"
))]
mod fixtures;
#[cfg(feature = "hex")]
mod static_pair;
