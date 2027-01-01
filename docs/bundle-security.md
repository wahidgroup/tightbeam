# Signed and Encrypted Bundles

This page specifies the `tightbeam::bundle::security` module, which signs and encrypts bundles with Bundle Protocol Security (BPSec, [RFC 9172][rfc9172]). A node also uses it to say what a bundle must prove before the node takes it. The feature `bpsec` turns the module on, with or without `std`.

It drills down from [README §8.9](../README.md#89-delay-tolerant-bundles) and [The TightBeam Bundle](bundle.md) for engineers who decide which bundles a node trusts. The API docs of each call list its refusals.

## Contents

- [Contexts, calls, and decisions](#contexts-calls-and-decisions)
- [Encrypt from a station to the ground](#encrypt-from-a-station-to-the-ground)
- [One signature for a Frame and its bundle](#one-signature-for-a-frame-and-its-bundle)
- [Hand a Frame to a colony](#hand-a-frame-to-a-colony)
- [Protection](#protection)
- [Keys](#keys)
- [Admission and opening](#admission-and-opening)
- [Demands](#demands)
- [Refusals](#refusals)
- [Gateways](#gateways)
- [Change keys and certificates](#change-keys-and-certificates)
- [Other contexts and policies](#other-contexts-and-policies)
- [Security considerations](#security-considerations)
- [Interoperability](#interoperability)
- [Verification](#verification)
- [References](#references)

## Contexts, calls, and decisions

A security operation is one service, integrity or confidentiality, on one block of a bundle. A security context is the algorithm of an operation, with its parameters. The module implements the two contexts of [RFC 9173][rfc9173]:

- `BibHmacSha2` authenticates a block with HMAC-SHA2.
- `BcbAesGcm` encrypts and authenticates a block with AES-GCM.

Each node makes the call of its role. A call that uses a key is async, because the key can stay in a hardware module. For a source, that is the `build` that ends its calls:

| Node           | Call                                                                   | Result                                                   |
| -------------- | ---------------------------------------------------------------------- | -------------------------------------------------------- |
| Source         | `BundleBuilder::with_integrity`, `BundleBuilder::with_confidentiality` | A new bundle with a protected payload                    |
| Source         | `BundleBuilder::with_frame`                                            | A new bundle under the signature of its Frame            |
| Source         | `FrameBundleBuilder::with_confidentiality`                             | The same bundle, with its signed Frame encrypted         |
| Gateway        | `Bundle::with_integrity`, `Bundle::with_confidentiality`               | The bundle of another node with a protected payload      |
| Relay or store | `Bundle::admit`                                                        | A bundle that meets the policy, in the form that arrived |
| Destination    | `Bundle::open`                                                         | A decrypted bundle that meets the policy                 |

Three decisions say whether a node takes a bundle, and each one has its own place:

| Decision                          | Place                                                                                            |
| --------------------------------- | ------------------------------------------------------------------------------------------------ |
| Which node can hand over a bundle | The gate of the link, such as the [`PeerListGate`](transport.md#gates) of a TightBeam connection |
| Whose proof counts                | The `KeyRing`, which holds the keys of each node, and the certificate trust of the policy        |
| What a bundle must prove          | The `Demand`s of a `RulePolicy`                                                                  |

## Encrypt from a station to the ground

A station encrypts a payload, and the ground takes a bundle only when its source encrypted it:

```rust
# use core::time::Duration;
# use std::sync::Arc;
# use tightbeam::bundle::security::{
# 	Arrival, BcbAesGcm, ConfidentialityKey, Demand, Destinations, KeyRing, RulePolicy, SecurityRefusal,
# };
# use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, Lifetime, NodeId};
# let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
# tightbeam::runtime::rt::block_on(async {
let station: NodeId = "ipn:10.0".parse()?;

// Both nodes hold the key of the station.
let mut keys = KeyRing::default();
keys.add_confidentiality_key(station.clone(), Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;
let context = BcbAesGcm::new(Arc::new(keys));

// The station encrypts what it sends.
let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
	.with_source("ipn:10.1".parse()?)
	.with_confidentiality(&context)
	.build(Lifetime::from_millis(3_600_000), b"telemetry")
	.await?;
let link = bundle.departure(&station, Duration::ZERO)?.to_vec();

// The ground has the key of one source, and it takes no bundle in the clear.
let policy = RulePolicy::new()
	.with_demand(Demand::confidentiality())
	.with_confidentiality_context(context);
let opened = Bundle::decode(link, &BundleLimits::default())?.open(&policy, Arrival::Link).await?;
assert_eq!(opened.bundle().payload(), b"telemetry");
# Ok::<(), SecurityRefusal>(())
# })?;
# Ok::<(), SecurityRefusal>(())
```

A station that signs takes the same steps with `IntegrityKey`, `BibHmacSha2`, `BundleBuilder::with_integrity`, `RulePolicy::with_integrity_context`, and `Demand::integrity`.

## One signature for a Frame and its bundle

A source that signs a Frame can prove its bundle with the same signature. `BundleBuilder::with_frame` takes the Frame, and the build signs it together with the header of the bundle. A node checks it with the certificate of the source, so the two share no key:

```rust
# use core::time::Duration;
# use std::sync::Arc;
# use tightbeam::bundle::security::{Arrival, Demand, RulePolicy};
# use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, NodeId};
# use tightbeam::crypto::policy::Secp256k1Policy;
# use tightbeam::crypto::x509::store::{CertificateTrustBuilder, NoRevocation, TrustBuilder};
# use tightbeam::crypto::x509::KeyCurves;
# use tightbeam::der::Decode;
# use tightbeam::testing::{TestCertificate, TestIdentity, TestKey, TestMessage};
# use tightbeam::{Frame, Version};
# let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
# let key = TestKey::insecure_fixed_signing();
# let certificate = TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]);
# let identity = TestIdentity::presenting(certificate.clone(), &key);
# let reading = TestMessage::sample(None);
# tightbeam::runtime::rt::block_on(async {
let station: NodeId = "ipn:10.0".parse()?;

// The station signs once. Its certificate names the node ipn:10.0.
let frame = Version::V2
	.compose()
	.with_id("reading-7")
	.with_order(7)
	.with_lifetime(3_600)
	.with_message(reading);
let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
	.with_source("ipn:10.1".parse()?)
	.with_frame(frame)
	.build(&identity)
	.await?;
let link = bundle.departure(&station, Duration::ZERO)?.to_vec();

// The ground trusts that certificate, and it takes no bundle without a signature.
let trust = CertificateTrustBuilder::new(Secp256k1Policy::default(), KeyCurves::HOUSE, NoRevocation)
	.with_certificate(certificate)?
	.build();
let policy = RulePolicy::new()
	.with_demand(Demand::signature())
	.with_frame_trust(Arc::new(trust));
let opened = Bundle::decode(link, &BundleLimits::default())?.open(&policy, Arrival::Link).await?;

let frame = Frame::from_der(opened.bundle().payload())?;
assert_eq!(frame.metadata().id(), b"reading-7");
# Ok::<(), Box<dyn std::error::Error>>(())
# })?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

- The call needs the features `signature` and `builder`, and the check needs `signature`. `CertificateTrustBuilder` also needs `std`, so a node without it brings its own [`CertificateTrust`](#other-contexts-and-policies).
- `Demand::signature` takes a signed Frame alone. Behind another policy, an application reads [`Admitted::source_check`](#the-source-of-an-admitted-bundle) before it acts on a Frame.
- The bundle has the lifetime of the Frame and forbids fragments. A Frame with no lifetime is refused.
- A relay checks the signature with `Bundle::admit`, and copies no message for it.
- The Frame also passes `Frame::verify` after it left the bundle.

### Sign and encrypt

`FrameBundleBuilder::with_confidentiality` encrypts the signed Frame in the same build. The policy of the ground demands both:

```rust
# use core::time::Duration;
# use std::sync::Arc;
# use tightbeam::bundle::security::{
# 	Arrival, BcbAesGcm, ConfidentialityKey, Demand, Destinations, KeyRing, RulePolicy,
# };
# use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, NodeId};
# use tightbeam::crypto::policy::Secp256k1Policy;
# use tightbeam::crypto::x509::store::{CertificateTrustBuilder, NoRevocation, TrustBuilder};
# use tightbeam::crypto::x509::KeyCurves;
# use tightbeam::der::Decode;
# use tightbeam::testing::{TestCertificate, TestIdentity, TestKey, TestMessage};
# use tightbeam::{Frame, Version};
# let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
# let key = TestKey::insecure_fixed_signing();
# let certificate = TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]);
# let identity = TestIdentity::presenting(certificate.clone(), &key);
# let trust = CertificateTrustBuilder::new(Secp256k1Policy::default(), KeyCurves::HOUSE, NoRevocation)
# 	.with_certificate(certificate)?
# 	.build();
# let station: NodeId = "ipn:10.0".parse()?;
# let mut keys = KeyRing::default();
# keys.add_confidentiality_key(station.clone(), Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;
# let context = BcbAesGcm::new(Arc::new(keys));
# let frame = Version::V2.compose().with_id("reading-7").with_order(7).with_lifetime(3_600);
# let frame = frame.with_message(TestMessage::sample(None));
# tightbeam::runtime::rt::block_on(async {
let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
	.with_source("ipn:10.1".parse()?)
	.with_frame(frame)
	.with_confidentiality(&context)
	.build(&identity)
	.await?;
let link = bundle.departure(&station, Duration::ZERO)?.to_vec();

let policy = RulePolicy::new()
	.with_demand(Demand::confidentiality())
	.with_demand(Demand::signature())
	.with_confidentiality_context(context)
	.with_frame_trust(Arc::new(trust));
let opened = Bundle::decode(link, &BundleLimits::default())?.open(&policy, Arrival::Link).await?;

let frame = Frame::from_der(opened.bundle().payload())?;
assert_eq!(frame.metadata().id(), b"reading-7");
# Ok::<(), Box<dyn std::error::Error>>(())
# })?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

- **Why a signature.** The encryption alone meets `Demand::integrity`, and each node that holds the key of the station can encrypt in its name. The certificate is of the station alone.
- **On the way.** `Bundle::admit` reads no encrypted signature. A relay or a store therefore demands the encryption alone, or nothing.

### What the signature covers

The signature covers the Frame, and one more signed attribute under `1.3.6.1.4.1.64586.1.31`. Its value is the digest of two parts of the bundle, under the digest algorithm of the signature:

1. The primary block in its canonical form ([RFC 9172][rfc9172] § 4).
2. The type, the number, and the flags of the payload block, as an integrity operation covers them ([RFC 9173][rfc9173] § 3.7).

The signature therefore binds the payload to its source, its destination, its creation time, and its lifetime, as an operation on the payload does. Another implementation of the Bundle Protocol carries the Frame as data, and checks no source in it.

The check has stricter rules than the one of a Frame alone ([README §5.7.5](../README.md#575-nonrepudiation-coverage-and-binding)), so one bundle has one payload that verifies.

### The certificate of the source

A bundle carries the identifier of its signer, and no certificate. The [trust](security.md#trust-stores) of a node therefore holds the certificate of each source. The certificate of an issuer alone admits no source.

- **The key.** The source signs under a [`SigningIdentity`](security.md#signing-identities), whose certificate has `digitalSignature` in its `keyUsage`.
- **The node.** An other name in the `subjectAltName` gives the administrative endpoint of the node, such as `ipn:10.0` or `dtn://station/`. Its form is `id-on-bundleEID` (`1.3.6.1.5.5.7.8.11`), and its value is an `IA5String` ([RFC 9174][rfc9174] § 4.4.2.1). The characters of the name have to be the same as in the source, so `dtn://Station/` is another node. Each service of that node can then send.
- **The purpose.** A certificate with an `extendedKeyUsage` has to name the [signer purpose](handshake.md#certificate-use) of the trust, or `anyExtendedKeyUsage`. With another purpose alone, the node reports an unknown signer, and the source gets no error. For certificates with `id-kp-bundleSecurity` ([RFC 9174][rfc9174] § 4.4.2), the operator gives `1.3.6.1.5.5.7.3.35` as `KeyPurposes::signer` to `CertificateTrustBuilder::with_key_purposes`.
- **The validity.** A node reads the certificate when the bundle arrives, so the certificate has to outlive the bundle. For a bundle with a creation time, the source refuses a certificate that does not.

### A Frame of another bundle

A node compares the digest before it looks for a certificate. A relay that does not know the signer therefore refuses the Frame of another bundle too, with `SecurityRefusal::ForeignFrame`. Three cases differ:

- **The new bundle also has an operation of its source.** A source can send on the Frame of an earlier bundle in this way, and a node that verifies the operation takes it. Any node can write a false operation, so a node that cannot check it refuses to open the bundle. A relay with no demand still admits it for the next node. An integrity operation of a bundle with an [extent](bundle.md#fragments) does not count.
- **A block of the new bundle calls the payload encrypted.** A relay cannot read the Frame and admits the bundle, also when the block is false. An opening decrypts the payload first, and refuses the bundle when it cannot.
- **The node does not have the digest algorithm.** It cannot compare the two, and the result is an unknown signer.

## Hand a Frame to a colony

A Frame that arrives in a bundle is work for a [colony](colony.md#work-submission). The ground opens the bundle, and gives the payload to a gateway:

```rust
# use tightbeam::bundle::security::{Arrival, RulePolicy};
# use tightbeam::bundle::Bundle;
# use tightbeam::colony::work::{ClusterWorkRequest, ClusterWorkResponse};
# use tightbeam::transport::{GenericClient, TokioListener};
# use tightbeam::urn::Urn;
# use tightbeam::{Frame, TightBeamError};
/// Gives the Frame in `arrived` to `servlet`, and returns the answer.
async fn hand_over(
	arrived: Bundle,
	policy: &RulePolicy,
	servlet: Urn<'static>,
	gateway: &mut GenericClient<TokioListener>,
) -> Result<Frame, TightBeamError> {
	let opened = arrived.open(policy, Arrival::Link).await?;
	let work = ClusterWorkRequest::transport_frame_from_der(servlet, opened.bundle().payload())?;
	let reply = gateway.emit(work, None).await?;
	ClusterWorkResponse::served_reply(reply)
}
```

The servlet gets the octets that the station signed, and knows nothing of bundles:

- **The source.** The policy has `Demand::signature`, because the gateway sees the Frame and no bundle. A [gate of the servlet](transport.md#gates) can also check the station, with `Frame::verify`.
- **A second copy.** The ground refuses it [before the colony gets the Frame](#what-the-node-has-to-do), or the servlet runs twice.
- **A message for the servlet alone.** The station gives an encryptor to the builder of the Frame, and the servlet has the [decryptor](colony.md#servletconfig-builder). The ground then checks the source of a message that it cannot read. The gate of the servlet reads the signature before the decryption takes it out of the Frame.
- **One identity.** A certificate can name the colony in a URI, and the node in an other name. One `SigningIdentity` then serves both.
- **Two trusts.** The certificate of a station stays out of the [trust of the hives](colony.md#clustertlsconfig), whose signers can register a hive.
- **The answer.** The reply of a servlet is a finished Frame, and `with_frame` takes an unfinished one. The ground puts the message of the reply in a new Frame, and signs it for its own bundle.

Work and its answers can wait in a bundle. The handshakes, the heartbeats, and the gossip of a colony need a live link.

## Protection

Each call of `with_integrity` or `with_confidentiality` adds one operation on the payload. Its tag covers the payload, the primary block, and the headers of the payload block and the security block. The operation therefore binds the payload to its source, its destination, its creation time, and its lifetime.

- **One operation.** A payload that has an operation takes no second one. A source needs one alone, because AES-GCM also authenticates what it encrypts.
- **Whole bundles.** A fragment takes no operation ([RFC 9172][rfc9172] § 5.2), so a builder with an operation forbids fragments. `Bundle::may_fragment` says whether a node on the way can split a bundle, which then loses its proof.
- **One buffer.** Encryption runs in the buffer that holds the payload.

### A call that fails

A key provider or a random source can fail during a call:

- A build drops its payload or its Frame. A source keeps its message until the call returns.
- `Bundle::with_integrity` and `Bundle::with_confidentiality` give the bundle back, from `RefusedBundle::into_bundle`.

A source that needs its bundle back builds it with `BundleBuilder::without_fragments` and `BundleBuilder::build`, and then calls one of those two.

## Keys

The octets of each key come from a cryptographic random source, and their length selects the algorithm:

| Key                            | Length in octets | Algorithm                                        |
| ------------------------------ | ---------------- | ------------------------------------------------ |
| `IntegrityKey::shared`         | 32, 48, or 64    | HMAC-SHA-256, HMAC-SHA-384, or HMAC-SHA-512      |
| `IntegrityKey::wrapping`       | 16, 24, or 32    | HMAC-SHA-384 under a fresh key                   |
| `ConfidentialityKey::shared`   | 16 or 32         | AES-128-GCM or AES-256-GCM, for decryption alone |
| `ConfidentialityKey::wrapping` | 16 or 24         | AES-128-GCM under a fresh key                    |
| `ConfidentialityKey::wrapping` | 32               | AES-256-GCM under a fresh key                    |

A wrapping key wraps a fresh key for each operation, and the security block carries the wrapped key.

### One key for one node

The key is the proof of the node that added an operation, because no tag covers the name of that node. `KeyRing` therefore refuses one key for two nodes, for both contexts, or for two algorithms ([RFC 9173][rfc9173] § 6.2).

- **Owner.** A key belongs to the node that adds the operation. That node is the source of the bundle or a gateway.
- **Destinations.** For each context, the ring holds one key for each pair of an owner and a destination.
- **Trust between destinations.** Each node that holds a key for `Destinations::Each` can read and forge what its owner sends to the others. Destinations that do not trust each other need one key each, under `Destinations::One`. A source that [signs its Frames](#sign-and-encrypt) stops the forgery at each destination that demands the signature.

### Fresh keys for encryption

AES-GCM fails when one key and one initialization vector (IV) protect two payloads ([RFC 9173][rfc9173] § 4.6). `BcbAesGcm` draws both for each operation, so a node encrypts under a wrapping key alone:

- A shared key decrypts the bundles of a node that wraps no key.
- A node with no wrapping key for a destination gets `SecurityRefusal::UnknownKey`.

Another node chooses its own vectors. A security block that encrypts two targets under one vector is refused, and a vector that two blocks repeat stays unnoticed.

### Keys in a hardware module

`IntegrityKey::wrapping_with_provider` and `ConfidentialityKey::wrapping_with_provider` take an `EncryptingKeyProvider`, the trait that also wraps the content key of a Frame. The provider uses AES key wrap ([RFC 3394][rfc3394]), and the length of its key selects the algorithm as in the table above.

- The fresh key of an operation is in the memory of the node that runs the operation.
- The ring compares the keys of two providers by their identifiers. It cannot compare the key of a provider with a key in memory, so the operator keeps those two apart.
- A provider that gives no answer gets the refusal `SecurityRefusal::KeyProvider`, which says nothing about the bundle. A refused opening ends the bundle, so a node with such a key keeps the octets that arrived until the call returns.

## Admission and opening

`Bundle::admit` and `Bundle::open` both check each operation whose context and key the node has:

- **A failed check refuses the whole bundle**, also when the operation targets an extension block. This is stricter than [RFC 9172][rfc9172] § 5.1.1, which drops an encrypted extension block alone.
- **An operation that the node cannot check** stays in an admitted bundle for the next node.
- **A bundle with an extent** takes no check of its operations. It is refused when the policy has a demand, and an opening also refuses each encrypted one.
- **A bundle in the clear** passes both calls when it meets the policy, so a destination makes one call for each bundle.

Both calls take the `Arrival` of the bundle: `Arrival::Local` from an application of this node, or `Arrival::Link` from another node. A policy can read it, and a bundle from a link that names a [LocalNode ID](bundle.md#localnode-ids) is refused.

### Rules of an opening

- A bundle whose payload stays encrypted is refused. Another block that stays encrypted leaves the bundle ([RFC 9172][rfc9172] § 5.1.1).
- The policy decides once, on the decrypted bundle. A [signature that a gateway encrypted](#a-signature-that-a-gateway-encrypts) can therefore meet a demand.
- A refusal ends the bundle, because its payload can be plaintext by then.
- An opened bundle keeps its signatures, and [RFC 9172][rfc9172] § 5.1.2 has the destination remove them. The node therefore gives its application the payload alone.

### The source of an admitted bundle

`Admitted::source_check` says how the node checked that the source made the payload. Behind a policy without `Demand::signature`, an application that acts on the payload reads it, because a policy with no demand also admits a bundle that nobody signed:

| `SourceCheck`      | What the node found                                                                                         | Meets `Demand::integrity` | Meets `Demand::signature` |
| ------------------ | ----------------------------------------------------------------------------------------------------------- | ------------------------- | ------------------------- |
| `Frame(signature)` | The source signed the Frame for this bundle. The signature is the replay key of the Frame                   | Yes                       | Yes                       |
| `Block`            | A security operation of the source binds the payload to the bundle                                          | Yes                       | No                        |
| `UnknownSigner`    | The bundle states a proof of its source, and the node has no certificate, algorithm, context, or key for it | No                        | No                        |
| `Unsigned`         | No proof of the source that the node can read. A Frame that is signed for no bundle counts as none          | No                        | No                        |

A certificate that is expired or revoked counts as none. A check that fails refuses the bundle under each policy.

### Admit first, and open later

`Admitted::open` opens a bundle that this node admitted before. A node takes the two steps in these cases:

- It stores the bundle first.
- It [changes a key or a certificate](#change-keys-and-certificates).
- It reports a refusal. The node makes the `StatusReport` from `Admitted::bundle` before the opening, with `ReasonCode::NoInformation`, and copies `Bundle::report_to`. It sends the report when the opening fails.

A relay sends the bundle on with `Admitted::bundle` and `Bundle::departure`.

## Demands

A `Demand` names an operation that a bundle needs. Only an operation that this node verified, and that binds its target to this bundle, meets one. A [Frame signed for its bundle](#one-signature-for-a-frame-and-its-bundle) counts as an integrity operation of the source on the payload, and it alone meets `Demand::signature`. Each operation of this module binds its target. `Coverage` says how far the operation of another implementation does.

| The bundle needs                               | Policy                                                         |
| ---------------------------------------------- | -------------------------------------------------------------- |
| A proof of its source, of any kind             | `RulePolicy::new()`                                            |
| A Frame that its source signed for the bundle  | `.with_demand(Demand::signature())`                            |
| An encryption of its source                    | `.with_demand(Demand::confidentiality())`                      |
| An encryption of a gateway                     | `.with_demand(Demand::confidentiality().with_source(gateway))` |
| An operation on another block than the payload | `Demand::with_target` on the demand                            |
| Each of two operations                         | `.with_demand(..)` once for each                               |
| Something else from one source                 | `.with_source_demand(node, demand)`                            |
| Nothing, at a relay that has no key            | `.without_demand()`                                            |

- A new policy demands `Demand::integrity()`. The first `with_demand` replaces that demand, and each later one adds a demand. The bundle must meet each of them.
- Encryption meets `Demand::integrity`, because AES-GCM authenticates what it encrypts.
- An anonymous bundle has no source node, so it meets a demand only when `Demand::with_source` names a node.
- The operations of this module cover the primary block too, so `Demand::integrity()` is the demand for them. `Demand::integrity().with_target(0)` is for a source of another implementation that signs the primary block itself.

## Refusals

`SecurityRefusal` names each reason. `Bundle::admit` gives a refused bundle back, and an opening ends it. These four refusals need an action of the node:

| Refusal              | Meaning                                                                                                      | What to do                                                                                                                                                                                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MissingOperation`   | No operation of the bundle meets the demand. An operation under a shared key meets no demand for a signature | Drop the bundle. For a signature that [its source](#sign-and-encrypt) or [a gateway](#a-signature-that-a-gateway-encrypts) encrypts, demand the encryption alone at `Bundle::admit`, and both at the opening                                                   |
| `UncheckedOperation` | The node lacks the context or the key of the operation, or the certificate or the algorithm of the signer    | Give the policy that context over a ring that has the key, or a trust that has the certificate. During a [certificate change](#replace-a-certificate), admit the bundle under the old policy. Drop the bundle of a node that this node barred or does not know |
| `FailedCheck`        | The tag or the signature does not match under the key of the node                                            | During a [key change](#replace-a-key), admit the bundle under the old policy. In each other case, drop it                                                                                                                                                      |
| `KeyProvider`        | The provider of the key gave no answer                                                                       | Try the bundle that `Bundle::admit` gave back, or the octets that the node kept, again later                                                                                                                                                                   |

Three more refusals are about a [Frame signed for its bundle](#one-signature-for-a-frame-and-its-bundle), and the node drops the bundle:

- `ForeignFrame`: the Frame is signed for another bundle, and no operation of the source binds the payload to this one. An opening gives it too when the node [cannot check that operation](#a-frame-of-another-bundle).
- `ForeignSigner`: the certificate of the signer does not name the node of the source. A source gets it too, for a certificate of another node.
- `FrameLifetime`: the Frame states another lifetime than its bundle.

`SecurityRefusal::reason` gives the reason code of [RFC 9172][rfc9172] § 7.1 for a status report on a bundle that `Bundle::admit` refused. A report on a refused opening is [made before it](#admit-first-and-open-later).

The report-to endpoint of a refused bundle is a claim, so a report can go to an endpoint that an attacker chose.

A handler of a TightBeam connection can return a refusal with `?`:

- On a multiplexed connection, the peer reads the `TransitStatus` of the refusal, such as `Unauthenticated` for a bundle with no proof.
- On each other connection, and from a server with an error channel, the peer reads `Internal`.

## Gateways

A gateway encrypts the bundles of other nodes. The second argument of `Bundle::with_confidentiality` names the gateway, and each ring holds the key under that name:

```rust
# use core::time::Duration;
# use std::sync::Arc;
# use tightbeam::bundle::security::{
# 	Arrival, BcbAesGcm, ConfidentialityKey, Demand, Destinations, KeyRing, RulePolicy, SecurityRefusal,
# };
# use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, Lifetime, NodeId};
# let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
# let builder = BundleBuilder::new("ipn:20.1".parse()?, birth).with_source("ipn:10.1".parse()?);
# let arrived = builder.without_fragments().build(Lifetime::from_millis(3_600_000), b"telemetry")?;
# tightbeam::runtime::rt::block_on(async {
let gateway: NodeId = "ipn:15.0".parse()?;

// The gateway and the ground hold the key of the gateway.
let mut keys = KeyRing::default();
keys.add_confidentiality_key(gateway.clone(), Destinations::Each, ConfidentialityKey::wrapping([0x43; 32])?)?;
let context = BcbAesGcm::new(Arc::new(keys));

// A bundle of the station has no proof, and the gateway encrypts it.
let admitted = arrived.admit(&RulePolicy::new().without_demand(), Arrival::Link).await?;
let sealed = admitted.into_bundle().with_confidentiality(&context, &gateway, None).await?;
let link = sealed.departure(&gateway, Duration::ZERO)?.to_vec();

// The ground demands the encryption of the gateway.
let policy = RulePolicy::new()
	.with_demand(Demand::confidentiality().with_source(gateway))
	.with_confidentiality_context(context);
let opened = Bundle::decode(link, &BundleLimits::default())?.open(&policy, Arrival::Link).await?;
assert_eq!(opened.bundle().payload(), b"telemetry");
# Ok::<(), SecurityRefusal>(())
# })?;
# Ok::<(), SecurityRefusal>(())
```

The operation proves that the gateway encrypted the payload. The source of the bundle is then the word of the gateway, so each side has duties:

- Each station makes its bundles with `BundleBuilder::without_fragments`, because the ground checks no operation of a fragment.
- The gateway lists its stations at the gate of the link.
- A gateway that vouches for the source compares `Bundle::source` with the peer of the link.

### A signature that a gateway encrypts

A gateway of another implementation can encrypt a signed payload together with its signature. It has to add one confidentiality block for each of the two, because `BcbAesGcm` refuses a block with two targets. One policy demands both operations:

```rust
# use tightbeam::bundle::security::{Admitted, Arrival, BcbAesGcm, BibHmacSha2, Demand, RulePolicy, SecurityRefusal};
# use tightbeam::bundle::{Bundle, NodeId};
/// Opens what the source signed and `gateway` encrypted.
async fn receive(
	arrived: Bundle,
	gateway: NodeId,
	(gcm, hmac): (BcbAesGcm, BibHmacSha2),
) -> Result<Admitted, SecurityRefusal> {
	let policy = RulePolicy::new()
		.with_demand(Demand::confidentiality().with_source(gateway))
		.with_demand(Demand::integrity())
		.with_confidentiality_context(gcm)
		.with_integrity_context(hmac);
	arrived.open(&policy, Arrival::Link).await
}
```

## Change keys and certificates

A ring in use does not change. A node changes a clone of it, and replaces what it made over the earlier ring:

- `BibHmacSha2::new` and `BcbAesGcm::new` make the contexts over the new ring.
- `RulePolicy::with_integrity_context` and `RulePolicy::with_confidentiality_context` give both to a clone of the policy. A context that keeps the earlier ring still takes the proofs of its keys.
- A node that also protects bundles makes the contexts for that over the new ring too.

### Replace a key

Each node that checks a key changes it first, and the node that sends under the key changes it last. A node that checks the key takes these steps:

1. Add the new key to a clone of the ring, for the same node and the same `Destinations`. Make the new policy over it.
2. Call `Bundle::admit` under the new policy for each bundle that arrives, and then `Admitted::open`. `Bundle::open` alone would end a bundle that is still under the old key.
3. When the admission gives `SecurityRefusal::FailedCheck`, take the bundle back with `RefusedBundle::into_bundle`, and admit and open it under the old policy.
4. Open each stored bundle under the policy that admitted it.
5. Drop the old policy when the last bundle under the old key is opened or expired.

`Bundle::admit` cannot check a [signature that a gateway encrypted](#a-signature-that-a-gateway-encrypts), so such a bundle under the old key fails at its opening. A node that takes such bundles keeps their octets until the opening returns.

### Replace a leaked key

A key that leaked proves nothing ([RFC 9173][rfc9173] § 6.2), so no policy keeps it:

1. Replace the key in a clone of the ring of each policy in use, a policy for old keys included.
2. Make the new policies and contexts, and drop each one over an earlier ring.
3. Admit each stored bundle again under its policy with the new ring, from `Admitted::into_bundle` and a clone of `Admitted::arrival`. An `Admitted` bundle keeps the proof that it has, so the first admission says nothing any more.

An honest bundle under the leaked key is refused too, and its source has to send it again.

### Bar a node

1. Clone the ring of each policy in use, a policy for old keys included, and call `KeyRing::remove_source` on each clone.
2. Replace each other key that the barred node holds, in each clone. An example is a key for `Destinations::Each` that a third node or this node sends under. The barred node can forge what the owner of that key sends, so the key counts as leaked.
3. Give each policy a trust without the certificate of the node, through `RulePolicy::with_frame_trust`. A trust whose [revocation checker](security.md#revocation) names the certificate does the same.
4. Make the new policies and contexts, and drop each earlier one.
5. Admit each stored bundle again, as for a leaked key.

A policy then refuses a bundle of the barred node when it demands a proof of that node. A policy with no demand still admits one, with an unknown signer.

### Replace a certificate

`RulePolicy::with_frame_trust` gives a clone of the policy another trust. The nodes that check a certificate change it first, and the node that signs under it changes it last.

A trust in use does not change, so each node builds a new one with the certificate of each source. It holds one certificate for each key, so the change decides what it holds for this source:

| Change                                                   | The new trust holds for this source  | A bundle under the old certificate                                  |
| -------------------------------------------------------- | ------------------------------------ | ------------------------------------------------------------------- |
| A new key                                                | Both certificates                    | Opens under the new policy                                          |
| The same key and the same `subjectKeyIdentifier`         | The new certificate alone            | Opens under the new policy                                          |
| The same key, and another `subjectKeyIdentifier` or none | The new certificate alone            | Has an unknown signer, and opens under the old policy               |
| A leaked key                                             | The certificate of the new key alone | Proves nothing, as in [Replace a leaked key](#replace-a-leaked-key) |

- **A new key.** The node builds the trust again without the old certificate when the last bundle under it is opened or expired.
- **An unknown signer.** A bundle names its certificate by the `subjectKeyIdentifier`, or by the issuer and the serial number when the certificate has none. The node keeps the old policy for the bundles on their way:
  - Under a demand, the new policy refuses such a bundle with `UncheckedOperation`. The node then admits and opens it under the old policy. For a [Frame that is encrypted too](#sign-and-encrypt), the opening gives that refusal and ends the bundle, so the node keeps the octets until the opening returns.
  - With no demand, the new policy admits it with `SourceCheck::UnknownSigner`. The node then calls `Admitted::open` under the old policy.

## Other contexts and policies

An application implements one of five open traits, and `Bundle::admit` and `Bundle::open` run the same checks with it:

| Trait                    | What the application adds                                                            |
| ------------------------ | ------------------------------------------------------------------------------------ |
| `IntegrityContext`       | A signature or a tag of another algorithm                                            |
| `ConfidentialityContext` | An encryption of another algorithm                                                   |
| `ContextKeys`            | A key store of its own                                                               |
| `SecurityPolicy`         | Demands that depend on the bundle and its `Arrival`, and the trust for signed Frames |
| `CertificateTrust`       | A certificate store of its own                                                       |

Another signature algorithm is a `VerificationPolicy` of the trust. Its method `digest_parts` joins the parts of a Frame by default, so an algorithm that digests them in place overrides it.

A context that returns a `Coverage` says that the named source made the operation, so its key or its tag MUST prove that name. A policy can demand less of an application of this node, or more of an old bundle.

## Security considerations

### What stays open in an admitted bundle

- **Extension blocks.** The operations of this module cover no extension block, so any node on the way can add one, change it, or remove it. `Admitted::meets` with `Demand::integrity().with_target(number)` says whether an operation of the source covers the block.
- **The hop count, the age, and the previous node.** Each node on the way changes them, so they stay claims. A hop count or an age that is encrypted leaves out each hop after its encryption.
- **The primary block.** Encryption hides the payload, and each node on the way sees the addresses, the times, and the size.
- **The signer, for a third party.** The keys are symmetric, so a node that can check a tag can also make one. A signed Frame in the payload proves its signer to anyone, with `Frame::verify`.

### What the node has to do

- **Refuse a second copy.** A copy passes the same checks. The application refuses an expired bundle, keeps each `Bundle::id` until the bundle expires, and drops a second one.
- **Keep an identity longer when the expiry is unsure.** The expiry is sure for a bundle with a creation time, at a node with an accurate clock. In each other case an attacker can lower the age, so the application keeps the identity for as long as it accepts the key of the source.
- **Expect copies of an anonymous bundle.** It has no identity, so nothing tells its copy apart.
- **Count the false tags.** Each one can be a guess at a tag. A node counts the bundles that each policy in use refuses with `SecurityRefusal::FailedCheck`, and changes the key at its limit ([RFC 9173][rfc9173] § 4.6).
- **Check the names in a certificate before it is trusted.** The holder of a certificate sends as each node that the certificate names. A trust therefore holds a certificate only when its holder runs each of those nodes.
- **Demand a proof from each source.** `RulePolicy::without_demand` admits a bundle that nobody signed. `RulePolicy::with_source_demand` reads the source of the bundle, which is a claim, so the demand that it gives must refuse an attacker who names that source.

## Interoperability

[`bp7-rs`][bp7-rs] 0.12.2 verifies the signatures of this module and decrypts its payloads. This module does the same with those of `bp7-rs`, for each hash, AES variant, kind of key, set of scope flags, and length of IV that [RFC 9173][rfc9173] permits.

This module refuses these security blocks, and `bp7-rs` accepts them:

- A block with no target list, or with an empty one ([RFC 9172][rfc9172] § 3.6).
- A block with one set of results for two targets ([RFC 9172][rfc9172] § 3.6).
- A confidentiality block on the payload with no flag that copies it into each fragment ([RFC 9172][rfc9172] § 3.8).
- A confidentiality block that encrypts two targets under one IV, when this node has the key ([RFC 9173][rfc9173] § 4.6).
- A confidentiality block on the age of a bundle with no creation time, by a rule of this module.

### The examples of RFC 9173

This module gives the tags and the ciphertexts of all four examples in [RFC 9173][rfc9173] Appendix A. Only the third example is a bundle that a node accepts:

- [RFC 9171][rfc9171] demands a CRC or an integrity block for the primary block, and an age when the bundle has no creation time. The other three examples have none of these.
- The fourth also encrypts two targets under one key and one IV.

## Verification

- **Protocol model.** [A Tamarin model](../tightbeam/tests/tamarin/bpsec.spthy) proves the admission against an attacker who owns the network and holds no key of the source. A bundle that meets a demand for an operation of its source has the payload and the destination that the source gave it. A payload that the source encrypts stays secret. The header of the model says what it leaves out.
- **Model of the Frame signature.** [The Tamarin model of a Frame](../tightbeam/tests/tamarin/frame.spthy) proves that a bundle which a node admits by its Frame has the header and the whole Frame that the source signed together, while the signing key of the source is secret.
- **Proofs.** Kani proves for a bundle of six blocks when a security operation joins it, and for each lifetime of a Frame that the bundle has the same one. `make proofs` runs the proofs.
- **Published values.** The unit tests hold the tags and the ciphertexts of the four examples of [RFC 9173][rfc9173].
- **Fuzzing.** `fuzz_bundle` protects, admits, and opens arbitrary bundles. [Its header](../tightbeam/fuzz/bundle.rs) lists the properties that it checks.

## References

- [RFC 3394][rfc3394]: Advanced Encryption Standard (AES) Key Wrap Algorithm
- [RFC 9171][rfc9171]: Bundle Protocol Version 7
- [RFC 9172][rfc9172]: Bundle Protocol Security (BPSec)
- [RFC 9173][rfc9173]: Default Security Contexts for Bundle Protocol Security (BPSec)
- [RFC 9174][rfc9174]: Delay-Tolerant Networking TCP Convergence-Layer Protocol Version 4
- [`bp7-rs`][bp7-rs]: Rust implementation of the Bundle Protocol, version 7

[bp7-rs]: https://github.com/dtn7/bp7-rs
[rfc3394]: https://datatracker.ietf.org/doc/html/rfc3394
[rfc9171]: https://datatracker.ietf.org/doc/html/rfc9171
[rfc9172]: https://datatracker.ietf.org/doc/html/rfc9172
[rfc9173]: https://datatracker.ietf.org/doc/html/rfc9173
[rfc9174]: https://datatracker.ietf.org/doc/html/rfc9174
