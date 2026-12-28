//! Hive registration and servlet address-update request handlers.

use core::str::FromStr;
use std::borrow::Cow;
use std::sync::Arc;

use crate::asn1::ArrivedElement;
use crate::clock::UnixMillis;
use crate::cms::signed_data::SignerIdentifier;
use crate::colony::cluster::runtime::bounds::{ColonyConfig, GatewayRuntimeCtx};
use crate::colony::cluster::runtime::verify::{RequestAudit, VerifiedControlFrame, VerifiedSignerId};
use crate::colony::cluster::{ClusterConfig, ClusterError, DialTarget, HiveSlate};
use crate::colony::protocol::{
	IssuedAt, RegisterHiveRequestRef, RegisterHiveResponse, ReplyForm, ServletAddressUpdateRef,
	ServletAddressUpdateResponse, ServletInfo,
};
use crate::crypto::sign::VerifiedSignature;
use crate::instrumentation::events::{
	CLUSTER_HIVE_REGISTERED, CLUSTER_REGISTER_REFUSED, CLUSTER_UPDATE_ACCEPTED, CLUSTER_UPDATE_REFUSED,
};
use crate::policy::TransitStatus;
use crate::trace::TraceCollector;
use crate::transport::Protocol;
use crate::urn::Urn;
use crate::Frame;
use crate::TightBeamError;

/// A hive control frame that the origin and freshness gate admitted.
struct AdmittedControl<'a> {
	/// The frame that verified on the hive plane, which names its signer and
	/// holds the replay key a refusal releases.
	verified: VerifiedControlFrame<'a>,
	/// The audit trace, which each record of the request goes on.
	trace: &'a TraceCollector,
}

/// A hive registration that the gateway admits: what the membership step
/// installs, beside the hive identity the reply names.
struct AdmittedRegistration {
	/// The identity URN that the hive's address yields.
	hive_identity: Urn<'static>,
	/// The signer the verified frame names, which the hive's entry binds, so
	/// the next registration of the hive must come from it (CWE-639).
	signer: Arc<SignerIdentifier>,
	/// The slate of the hive's servlets, each under the locator rule.
	slate: HiveSlate,
	/// The metadata that the hive sent, which the membership step installs.
	metadata: Option<Vec<u8>>,
	/// The issue time the verified frame states, which the hive's entry
	/// records once the step lands.
	order: UnixMillis,
}

impl AdmittedRegistration {
	/// Admits `request`, which `verified` carried, under the namespace and the
	/// slate rule of `config`.
	///
	/// The checks run in this order:
	///
	/// 1. The hive address MUST yield an exact hive identity URN.
	/// 2. The protocol MUST parse the hive address to dial. The heartbeat dials
	///    that address, so a hive whose address no dial reaches would register,
	///    fail every heartbeat, and hold its routes until its lease ends.
	/// 3. Each servlet MUST name the address beside it as its locator, so no
	///    servlet advertises one address under the identity of another.
	///
	/// # Errors
	///
	/// - [`TransitStatus::PermissionDenied`] -- a check above refuses the registration.
	fn admit<P>(
		verified: &VerifiedControlFrame<'_>,
		request: RegisterHiveRequestRef<'_>,
		config: &ColonyConfig<P>,
	) -> Result<Self, TransitStatus>
	where
		P: Protocol,
		P::Address: FromStr,
	{
		let Some(hive_identity) = config.namespace.hive_from_bytes(request.hive_addr.as_bytes()) else {
			return Err(TransitStatus::PermissionDenied);
		};

		let hive_addr: Arc<[u8]> = Arc::from(request.hive_addr.as_bytes());
		let dialable = DialTarget::of_registered(&hive_addr).protocol_address::<P::Address>();
		if dialable.is_err() {
			return Err(TransitStatus::PermissionDenied);
		}

		let slate = config.servlet_slate(request.servlet_addresses, &hive_addr);
		let slate = slate.map_err(|_| TransitStatus::PermissionDenied)?;
		let signer = Arc::new(verified.signer_identifier().clone());
		let order = verified.frame().issued_at();
		Ok(Self { hive_identity, signer, slate, metadata: request.metadata, order })
	}
}

/// A servlet address update that the gateway admits: the signer the
/// membership step checks, and the parsed delta.
struct AdmittedUpdate<'a> {
	/// The signer the verified frame names, which the hive's entry MUST bind.
	signer: &'a SignerIdentifier,
	/// The added routes, which the hive owns.
	added: HiveSlate,
	/// The locators of the instances the update removes, percent-decoded.
	removed: Vec<Cow<'a, [u8]>>,
	/// The issue time the verified frame states, which MUST pass the newest
	/// order applied for the hive.
	order: UnixMillis,
}

impl<'a> AdmittedUpdate<'a> {
	/// Admits the update of `hive_id`, with its `added` servlets and its
	/// `removed` instances, which `verified` carried, under the namespace and
	/// the slate rule of `config`.
	///
	/// # Errors
	///
	/// - [`ClusterError`] -- the errors of [`ClusterConfig::parse_address_update`].
	fn admit(
		verified: &VerifiedControlFrame<'a>,
		hive_id: &Urn<'_>,
		added: impl IntoIterator<Item = ServletInfo>,
		removed: &'a (impl AsRef<[Urn<'static>]> + ?Sized),
		config: &ClusterConfig,
	) -> Result<Self, ClusterError> {
		let (added, removed) = config.parse_address_update(hive_id, added, removed)?;
		let signer = verified.signer_identifier();
		let order = verified.frame().issued_at();
		Ok(Self { signer, added, removed, order })
	}
}

/// A hive control frame that the origin and freshness gate refused, one
/// variant per cause.
enum RefusedControl<'a> {
	/// The frame's signature failed verification.
	Unverified {
		/// The status that the hive reads.
		status: TransitStatus,
		/// The trace that the record of the refusal goes on.
		trace: &'a TraceCollector,
	},
	/// The frame verified, and it names another gateway than this one as its
	/// audience.
	Misdirected {
		/// The audience refusal, which names the status and the label. It is
		/// boxed, so the `Err` of an admission stays small.
		error: Box<ClusterError>,
		/// The trace that the record of the refusal goes on.
		trace: &'a TraceCollector,
		/// The signer of the verified frame, which the record names.
		signer: VerifiedSignerId,
	},
	/// The frame verified, and the freshness gate refused it as a replay or
	/// as outside its window.
	Stale {
		/// The status that the hive reads.
		status: TransitStatus,
		/// The trace that the record of the refusal goes on.
		trace: &'a TraceCollector,
		/// The signer of the verified frame, which the record names.
		signer: VerifiedSignerId,
	},
}

impl<'a> RefusedControl<'a> {
	/// The status that the hive reads.
	fn status(&self) -> TransitStatus {
		match self {
			Self::Unverified { status, .. } | Self::Stale { status, .. } => *status,
			Self::Misdirected { error, .. } => error.transit_status(),
		}
	}

	/// The label of the record: the name of the status, and the cause of an
	/// audience refusal beside it (CWE-778).
	fn label(&self) -> Cow<'static, str> {
		match self {
			Self::Unverified { status, .. } | Self::Stale { status, .. } => Cow::Borrowed(status.as_str()),
			Self::Misdirected { error, .. } => Cow::Owned(error.refusal_label()),
		}
	}

	/// The trace that the record of the refusal goes on.
	fn trace(&self) -> &'a TraceCollector {
		match self {
			Self::Unverified { trace, .. } | Self::Misdirected { trace, .. } | Self::Stale { trace, .. } => trace,
		}
	}

	/// The signer that the record names: the signer of a verified frame, and
	/// none for a frame whose signature failed verification.
	fn signer(&self) -> Option<&VerifiedSignerId> {
		match self {
			Self::Unverified { .. } => None,
			Self::Misdirected { signer, .. } | Self::Stale { signer, .. } => Some(signer),
		}
	}
}

impl<P: Protocol> GatewayRuntimeCtx<P> {
	/// Admits one hive registration and installs its servlet slate.
	pub(crate) async fn handle_register(
		&self,
		frame: &Frame,
		request: RegisterHiveRequestRef<'_>,
		audit: &RequestAudit,
	) -> Result<Option<Frame>, TightBeamError>
	where
		P::Address: FromStr,
	{
		let AdmittedControl { verified, trace } = match self.admit_hive_control(frame, request.gateway, audit) {
			Ok(admitted) => admitted,
			Err(refused) => {
				let status = refused.status();
				return self.refuse_register(frame, status, || refused.label(), refused.trace(), refused.signer());
			}
		};

		// Each record after the verification names the verified signer
		// (CWE-778).
		let fingerprint = verified.fingerprint();
		let signer = Some(&fingerprint);

		let admitted = match AdmittedRegistration::admit(&verified, request, &self.config) {
			Ok(admitted) => admitted,
			Err(status) => return self.refuse_register(frame, status, || status.as_str(), trace, signer),
		};

		// The entry and its slate install atomically and replace the rows of a
		// prior registration.
		let AdmittedRegistration { hive_identity, signer: bound, slate, metadata, order } = admitted;
		match self.membership().admit(metadata, bound, slate, order) {
			Ok(hive_count) => {
				let evidence = Some(fingerprint.as_shared().as_ref());
				trace.emit_event_with_value_and_evidence(CLUSTER_HIVE_REGISTERED, "", hive_count, evidence)?;

				let response = RegisterHiveResponse { status: TransitStatus::Ok, hive_id: Some(hive_identity) };
				ReplyForm::Plain.reply(frame.metadata().id(), response)
			}
			Err(error) => {
				// The record names the cause, so the trail tells a stale frame
				// from a foreign signer (CWE-778).
				self.settle_replay(&error, verified.signature());
				let status = error.transit_status();
				self.refuse_register(frame, status, || error.refusal_label(), trace, signer)
			}
		}
	}

	/// Applies one hive's servlet address additions and removals.
	pub(crate) async fn handle_address_update(
		&self,
		frame: &Frame,
		update: ServletAddressUpdateRef<'_>,
		audit: &RequestAudit,
	) -> Result<Option<Frame>, TightBeamError> {
		let ServletAddressUpdateRef { hive_id, added, removed, gateway } = update;
		let AdmittedControl { verified, trace } = match self.admit_hive_control(frame, gateway, audit) {
			Ok(admitted) => admitted,
			Err(refused) => {
				let status = refused.status();
				return self.refuse_update(frame, status, || refused.label(), refused.trace(), refused.signer());
			}
		};

		// Each record after the verification names the verified signer
		// (CWE-778).
		let fingerprint = verified.fingerprint();
		let signer = Some(&fingerprint);

		// An update that does not parse names its cause in the record, so the
		// trail tells a foreign identity from a refused route.
		let admitted = match AdmittedUpdate::admit(&verified, &hive_id, added, &removed, &self.config) {
			Ok(admitted) => admitted,
			Err(error) => {
				let status = error.transit_status();
				return self.refuse_update(frame, status, || error.refusal_label(), trace, signer);
			}
		};

		// The signer bind, the order check, the route write, and the record of
		// the order are one membership step, so a retirement lands before or
		// after all four (CWE-362).
		let AdmittedUpdate { signer: claimed, added, removed, order } = admitted;
		let removed: Vec<&[u8]> = removed.iter().map(AsRef::as_ref).collect();
		match self.membership().update_addresses(claimed, added, &removed, order) {
			Ok(()) => {
				let evidence = || Some(fingerprint.as_shared().as_ref());
				trace.emit_marker_with_evidence(CLUSTER_UPDATE_ACCEPTED, evidence)?;

				let response = ServletAddressUpdateResponse { status: TransitStatus::Ok };
				ReplyForm::Plain.reply(frame.metadata().id(), response)
			}
			Err(error) => {
				self.settle_replay(&error, verified.signature());
				let status = error.transit_status();
				self.refuse_update(frame, status, || error.refusal_label(), trace, signer)
			}
		}
	}

	/// The origin, audience, and freshness gate that register and
	/// address-update share.
	///
	/// - A record goes on the audit trace once the signature verifies.
	/// - The audience check runs before the freshness gate. A frame of the
	///   hive for another gateway that a party sends here spends no replay
	///   slot of the hive, so the frame that the hive sends here at that order
	///   still applies.
	fn admit_hive_control<'a>(
		&'a self,
		frame: &'a Frame,
		audience: ArrivedElement<'_>,
		audit: &'a RequestAudit,
	) -> Result<AdmittedControl<'a>, RefusedControl<'a>> {
		let verified = match self.config.verify_hive(frame) {
			Ok(verified) => verified,
			Err(refusal) => {
				let trace = audit.unproven();
				return Err(RefusedControl::Unverified { status: refusal.into(), trace });
			}
		};

		let signer = verified.fingerprint();
		let trace = audit.signed(Some(&signer));

		if let Err(error) = self.config.refuse_other_audience(audience) {
			return Err(RefusedControl::Misdirected { error: Box::new(error), trace, signer });
		}

		let freshness_status = self.replay_guard.admits(frame, verified.signature());
		if freshness_status != TransitStatus::Ok {
			return Err(RefusedControl::Stale { status: freshness_status, trace, signer });
		}

		Ok(AdmittedControl { verified, trace })
	}

	/// Answers a registration with `status` and no hive identity, and records
	/// the refusal on `trace` under the label that `label` renders, with the
	/// fingerprint of the verified `signer` as its payload.
	///
	/// The trace runs `label` only when its sink keeps the event, so a record
	/// that the sink drops renders no label.
	fn refuse_register<L>(
		&self,
		frame: &Frame,
		status: TransitStatus,
		label: impl FnOnce() -> L,
		trace: &TraceCollector,
		signer: Option<&VerifiedSignerId>,
	) -> Result<Option<Frame>, TightBeamError>
	where
		L: Into<Cow<'static, str>>,
	{
		let evidence = signer.map(|signer| signer.as_shared().as_ref());
		trace.emit_rendered_event(CLUSTER_REGISTER_REFUSED, label, status, || evidence)?;

		let response = RegisterHiveResponse { status, hive_id: None };
		ReplyForm::Plain.reply(frame.metadata().id(), response)
	}

	/// Frees the replay slot that `signature` spent when the membership step
	/// refused its frame with an `error` that can clear, so the hive can resend
	/// the same signed frame. Any other refusal keeps the slot spent.
	fn settle_replay(&self, error: &ClusterError, signature: &VerifiedSignature) {
		if error.releases_replay() {
			self.replay_guard.release(signature);
		}
	}

	/// Answers an address update with `status`, and records the refusal on
	/// `trace` under the label that `label` renders, with the fingerprint of
	/// the verified `signer` as its payload.
	///
	/// The trace runs `label` only when its sink keeps the event, so a record
	/// that the sink drops renders no label.
	fn refuse_update<L>(
		&self,
		frame: &Frame,
		status: TransitStatus,
		label: impl FnOnce() -> L,
		trace: &TraceCollector,
		signer: Option<&VerifiedSignerId>,
	) -> Result<Option<Frame>, TightBeamError>
	where
		L: Into<Cow<'static, str>>,
	{
		let evidence = signer.map(|signer| signer.as_shared().as_ref());
		trace.emit_rendered_event(CLUSTER_UPDATE_REFUSED, label, (), || evidence)?;

		let response = ServletAddressUpdateResponse { status };
		ReplyForm::Plain.reply(frame.metadata().id(), response)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::builder::TypeBuilder;
	use crate::colony::cluster::runtime::bounds::fixtures::Audited;
	use crate::colony::cluster::ClusterTlsConfig;
	use crate::colony::protocol::{ClusterRequest, IssuedOrder, RegisterHiveRequest, ServletAddressUpdate};
	use crate::colony::urn::ColonyNamespace;
	use crate::crypto::sign::ecdsa::Secp256k1SigningKey;
	use crate::crypto::x509::store::CertificateTrust;
	use crate::policy::SessionContext;
	use crate::tb_cases;
	use crate::testing::fixtures::{TestIdentity, TestStore};
	use crate::testing::{TestCertificate, TestFrame, TestKey, TestResult};

	/// The address of the hive of these tests.
	const HIVE_ADDR: &str = "127.0.0.1:9000";

	/// A gateway that presents a certificate of `key`, and whose hive trust
	/// enrolls the fixed test certificate, which signs each hive frame of
	/// these tests.
	fn gateway_of(key: Secp256k1SigningKey) -> Audited {
		let hive_trust: Arc<dyn CertificateTrust> = Arc::new(TestStore::holding([TestCertificate::insecure_fixed()]));
		let certificate = TestCertificate::self_signed(&key);
		let tls = ClusterTlsConfig::fixture_of(certificate, key).with_hive_trust(hive_trust);
		Audited::of(ClusterConfig::new(tls))
	}

	/// The `SignerIdentifier` that names `gateway` as the audience of a frame.
	fn audience_of(gateway: &Audited) -> SignerIdentifier {
		gateway.gateway.config.tls.audience().clone()
	}

	/// `request` in a frame of the hive, at the next order of `gateway`.
	fn hive_frame(gateway: &Audited, request: ClusterRequest) -> Frame {
		hive_frame_at(gateway, gateway.gateway.config.issue_order(), request)
	}

	/// `request` in a frame of the hive at `order`.
	fn hive_frame_at(gateway: &Audited, order: IssuedOrder, request: ClusterRequest) -> Frame {
		let built = gateway.gateway.config.control_frame(b"hive-control", order, request).build();
		let hive = TestIdentity::of(&TestKey::insecure_fixed_signing());
		TestFrame::signed_by(built.expect("a hive control frame builds"), &hive)
	}

	/// The registration of the hive with no servlet, to `audience`.
	fn registration_to(audience: SignerIdentifier) -> ClusterRequest {
		let hive_addr = HIVE_ADDR.as_bytes().to_vec();
		let request = RegisterHiveRequest { hive_addr, servlet_addresses: vec![], metadata: None, gateway: audience };
		ClusterRequest::RegisterHive(request)
	}

	/// The address update of the hive that adds and removes nothing, to
	/// `audience`.
	fn update_to(audience: SignerIdentifier) -> ClusterRequest {
		let hive_id = ColonyNamespace::hive_fixture(HIVE_ADDR);
		let update = ServletAddressUpdate { hive_id, added: vec![], removed: vec![], gateway: audience };
		ClusterRequest::ServletAddressUpdate(update)
	}

	/// The status that `gateway` answers the registration `frame` with.
	async fn registration_status(gateway: &Audited, frame: Frame) -> Result<TransitStatus, TightBeamError> {
		let reply = gateway.gateway.clone().handle_request(frame, SessionContext::default()).await?;
		let reply = reply.ok_or(TightBeamError::MissingResponse)?;
		Ok(reply.decode_message::<RegisterHiveResponse>()?.status)
	}

	/// The status that `gateway` answers the address update `frame` with.
	async fn update_status(gateway: &Audited, frame: Frame) -> Result<TransitStatus, TightBeamError> {
		let reply = gateway.gateway.clone().handle_request(frame, SessionContext::default()).await?;
		let reply = reply.ok_or(TightBeamError::MissingResponse)?;
		Ok(reply.decode_message::<ServletAddressUpdateResponse>()?.status)
	}

	/// One registration that a hive signed applies at the gateway that it
	/// names, and a second gateway refuses it, so a holder of the frame
	/// cannot move the routes of the hive to a gateway that the hive never
	/// told of its slate.
	#[tokio::test]
	async fn a_registration_applies_at_the_gateway_it_names_alone() -> TestResult {
		let named = gateway_of(TestKey::fixed(0x02));
		let other = gateway_of(TestKey::fixed(0x03));
		let frame = hive_frame(&named, registration_to(audience_of(&named)));

		let at_named = registration_status(&named, frame.clone()).await?;
		let at_other = registration_status(&other, frame).await?;
		assert_eq!((at_named, at_other), (TransitStatus::Ok, TransitStatus::PermissionDenied));
		Ok(())
	}

	/// The gateway that an address update names, picked from the gateway that
	/// registered its hive and another gateway.
	type UpdateAudience = fn(&Audited, &Audited) -> SignerIdentifier;

	// An address update applies at the gateway that it names, and the gateway
	// that registered its hive refuses one that names another gateway.
	tb_cases! {
		async fn an_update_applies_at_the_gateway_it_names_alone(
			(audience, expected): (UpdateAudience, TransitStatus)
		) -> TestResult {
			let gateway = gateway_of(TestKey::fixed(0x02));
			let other = gateway_of(TestKey::fixed(0x03));
			let registration = hive_frame(&gateway, registration_to(audience_of(&gateway)));
			let registered = registration_status(&gateway, registration).await?;

			let frame = hive_frame(&gateway, update_to(audience(&gateway, &other)));
			let updated = update_status(&gateway, frame).await?;
			assert_eq!((registered, updated), (TransitStatus::Ok, expected));
			Ok(())
		}
		cases {
			this_gateway => (|gateway, _| audience_of(gateway), TransitStatus::Ok),
			another_gateway => (|_, other| audience_of(other), TransitStatus::PermissionDenied),
		}
	}

	/// A gateway refuses an update that names another gateway before the
	/// update spends a replay slot, so a party that sends it the copy of the
	/// hive for another gateway leaves the order to the update that the hive
	/// sends it.
	#[tokio::test]
	async fn a_misdirected_update_leaves_its_order_to_the_update_it_names() -> TestResult {
		let gateway = gateway_of(TestKey::fixed(0x02));
		let other = gateway_of(TestKey::fixed(0x03));
		let registration = hive_frame(&gateway, registration_to(audience_of(&gateway)));
		let registered = registration_status(&gateway, registration).await?;

		let order = gateway.gateway.config.issue_order();
		let misdirected = hive_frame_at(&gateway, order, update_to(audience_of(&other)));
		let named = hive_frame_at(&gateway, order, update_to(audience_of(&gateway)));
		let refused = update_status(&gateway, misdirected).await?;
		let applied = update_status(&gateway, named).await?;

		let expected = (TransitStatus::Ok, TransitStatus::PermissionDenied, TransitStatus::Ok);
		assert_eq!((registered, refused, applied), expected);
		Ok(())
	}

	/// The records of the refusals of these tests.
	#[cfg(feature = "instrument")]
	mod records {
		use super::*;
		use crate::testing::fixtures::TestTrace;

		/// A frame of the hive to the gateway `other`, which goes to the
		/// gateway beside it, and the event that records its refusal.
		type Misdirect = fn(&Audited, &Audited) -> (Frame, Urn<'static>);

		// The record of an audience refusal names the audience rule, so the
		// trail tells a misdirected frame from another refusal (CWE-778).
		tb_cases! {
			async fn an_audience_refusal_names_its_cause(misdirect: Misdirect) -> TestResult {
				let gateway = gateway_of(TestKey::fixed(0x02));
				let other = gateway_of(TestKey::fixed(0x03));
				let (frame, event) = misdirect(&gateway, &other);

				let reply = gateway.gateway.clone().handle_request(frame, SessionContext::default()).await?;
				let labels = TestTrace::labels(&gateway.trace, event);
				let cause = vec![Some(String::from("PermissionDenied/audience-mismatch"))];
				assert_eq!((reply.is_some(), labels), (true, cause));
				Ok(())
			}
			cases {
				registration => |gateway, other| {
					let frame = hive_frame(gateway, registration_to(audience_of(other)));
					(frame, CLUSTER_REGISTER_REFUSED)
				},
				update => |gateway, other| (hive_frame(gateway, update_to(audience_of(other))), CLUSTER_UPDATE_REFUSED),
			}
		}
	}
}
