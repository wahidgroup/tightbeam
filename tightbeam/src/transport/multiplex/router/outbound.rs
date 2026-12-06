//! Writer-queue command protocol.
//!
//! [`Outbound`] is the one vocabulary that every producer shares with the
//! writer driver. The producers are the handle, the sinks, the reader, and
//! the responder.

use crate::transport::envelopes::{CancelReason, MuxEnvelope, TransportEnvelope};

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::crypto::aead::SendCipher;

/// One command a producer queues for the writer driver.
pub enum Outbound {
	/// Write the envelope to the connection.
	Envelope(TransportEnvelope),
	/// Write the refusal of a stream that the peer opened past the caps or
	/// past this endpoint's GoAway. No drain owes a refusal, so the writer
	/// drops it below the control reserve.
	Refusal(TransportEnvelope),
	/// Write the envelope, then switch the send direction to the new epoch
	/// cipher. The switch sits at the client `RekeyAck` boundary or the server
	/// `RekeyDone` boundary.
	///
	/// # Sources
	///
	/// - RFC 9846 § 4.7.3, the TLS KeyUpdate message:
	///   <https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.3>
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	EnvelopeThenInstall(TransportEnvelope, Box<SendCipher>),
	/// Budget-watermark renewal trigger from a handle, on which the writer
	/// opens the exchange.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	StartRenewal,
	/// Stop the writer driver, which ends its run with `Ok(())`.
	Close,
}

impl Outbound {
	/// Whether this command is a buffered credit grant for `stream_id`.
	pub(crate) fn is_credit_grant_for(&self, stream_id: u32) -> bool {
		matches!(
			self,
			Outbound::Envelope(TransportEnvelope::Mux(MuxEnvelope::Credit(package)))
				if package.stream_id() == stream_id
		)
	}

	/// Whether this command is a buffered ping ack.
	pub(crate) fn is_ping_ack(&self) -> bool {
		matches!(self, Outbound::Envelope(TransportEnvelope::Mux(MuxEnvelope::Ping(_))))
	}

	/// Whether this command is a buffered refusal of a peer stream.
	pub(crate) fn is_refusal(&self) -> bool {
		matches!(self, Outbound::Refusal(_))
	}

	/// Whether this command is a buffered cancel of a stream that no
	/// responder serves.
	pub(crate) fn is_unserved_end(&self) -> bool {
		matches!(
			self,
			Outbound::Envelope(TransportEnvelope::Mux(MuxEnvelope::Cancel(package)))
				if package.reason() == CancelReason::Rejected
		)
	}
}

/// What the record of one queued envelope spends, which the writer reads
/// below the control reserve of a drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordUse {
	/// The open of a stream, which the peer does not know before it arrives.
	Open(u32),
	/// A later chunk of a stream that the peer knows.
	Payload(u32),
	/// The one record that ends a stream: a cancel or a trailer.
	Terminal(u32),
	/// The GoAway of the connection.
	GoAway,
	/// A record that no drain owes: a refusal, a credit grant, a ping, a rekey
	/// leg, or an envelope outside the mux plane.
	Auxiliary,
}

impl RecordUse {
	/// What the record of the envelope that `command` writes spends. Its
	/// producer names a refusal, and the kind of the envelope names the rest.
	pub(crate) fn of(command: &Outbound) -> Self {
		match command {
			Outbound::Envelope(envelope) => Self::from(envelope),
			_ => Self::Auxiliary,
		}
	}

	/// The stream whose record this is, if any.
	pub(crate) fn stream(self) -> Option<u32> {
		match self {
			Self::Open(stream_id) | Self::Payload(stream_id) | Self::Terminal(stream_id) => Some(stream_id),
			Self::GoAway | Self::Auxiliary => None,
		}
	}
}

impl From<&TransportEnvelope> for RecordUse {
	fn from(envelope: &TransportEnvelope) -> Self {
		let TransportEnvelope::Mux(envelope) = envelope else {
			return Self::Auxiliary;
		};

		match envelope {
			MuxEnvelope::Open(package) => Self::Open(package.stream_id()),
			MuxEnvelope::Data(package) => Self::Payload(package.stream_id()),
			MuxEnvelope::End(package) => Self::Terminal(package.stream_id()),
			MuxEnvelope::Cancel(package) => Self::Terminal(package.stream_id()),
			MuxEnvelope::GoAway(_) => Self::GoAway,
			MuxEnvelope::Credit(_)
			| MuxEnvelope::Ping(_)
			| MuxEnvelope::RekeyRequest(_)
			| MuxEnvelope::RekeyResponse(_)
			| MuxEnvelope::RekeyAck(_)
			| MuxEnvelope::RekeyDone(_) => Self::Auxiliary,
		}
	}
}

#[cfg(test)]
impl Outbound {
	/// The mux envelope this command writes, or `None` for a command that
	/// writes another envelope or none.
	pub(crate) fn mux(&self) -> Option<&MuxEnvelope> {
		match self {
			Outbound::Envelope(TransportEnvelope::Mux(envelope))
			| Outbound::Refusal(TransportEnvelope::Mux(envelope)) => Some(envelope),
			_ => None,
		}
	}

	/// The mux envelope this command writes, taken out of the command.
	pub(crate) fn into_mux(self) -> Option<MuxEnvelope> {
		match self {
			Outbound::Envelope(TransportEnvelope::Mux(envelope))
			| Outbound::Refusal(TransportEnvelope::Mux(envelope)) => Some(envelope),
			_ => None,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::policy::TransitStatus;
	use crate::tb_cases;
	use crate::transport::envelopes::{
		GoAwayPackage, GoAwayReason, MuxCancelPackage, MuxCreditPackage, MuxDataPackage, MuxEndPackage, MuxOpenPackage,
		MuxPingPackage, MuxStreamKind,
	};

	/// A queued open of stream 1.
	fn open() -> Outbound {
		let package = MuxOpenPackage::new(1, false, MuxStreamKind::Unary, [1]).expect("a one-octet open fits");
		Outbound::Envelope(package.into())
	}

	/// A queued chunk of stream 1.
	fn data() -> Outbound {
		let package = MuxDataPackage::new(1, false, [1]).expect("a one-octet chunk fits");
		Outbound::Envelope(package.into())
	}

	/// A queued trailer of stream 2.
	fn trailer() -> Outbound {
		let package = MuxEndPackage::new(2, TransitStatus::Ok, [1]).expect("a one-octet trailer fits");
		Outbound::Envelope(package.into())
	}

	/// A queued cancel of stream 3.
	fn cancel() -> Outbound {
		Outbound::Envelope(MuxCancelPackage::new(3, CancelReason::Cancelled).into())
	}

	/// A queued `Rejected` cancel of stream 4, which no responder serves.
	fn unserved_end() -> Outbound {
		Outbound::Envelope(MuxCancelPackage::new(4, CancelReason::Rejected).into())
	}

	/// A queued refusal of stream 5, which its producer names.
	fn refusal() -> Outbound {
		Outbound::Refusal(MuxCancelPackage::new(5, CancelReason::Rejected).into())
	}

	/// A queued GoAway.
	fn goaway() -> Outbound {
		Outbound::Envelope(GoAwayPackage::new(0, GoAwayReason::Shutdown).into())
	}

	/// A queued credit grant of stream 1.
	fn credit() -> Outbound {
		Outbound::Envelope(MuxCreditPackage::new(1, 8).into())
	}

	/// A queued ping.
	fn ping() -> Outbound {
		Outbound::Envelope(MuxPingPackage::new(false, 0).into())
	}

	// Each queued command spends its record as its kind reads, and a refusal
	// that its producer names is a record that no drain owes.
	tb_cases! {
		fn a_queued_command_spends_its_record_as_its_kind((command, spend): (fn() -> Outbound, RecordUse)) {
			assert_eq!(RecordUse::of(&command()), spend);
		}
		cases {
			an_open => (open, RecordUse::Open(1)),
			a_chunk => (data, RecordUse::Payload(1)),
			a_trailer => (trailer, RecordUse::Terminal(2)),
			a_cancel => (cancel, RecordUse::Terminal(3)),
			the_end_of_an_unserved_stream => (unserved_end, RecordUse::Terminal(4)),
			a_refusal => (refusal, RecordUse::Auxiliary),
			a_goaway => (goaway, RecordUse::GoAway),
			a_credit_grant => (credit, RecordUse::Auxiliary),
			a_ping => (ping, RecordUse::Auxiliary),
		}
	}
}
