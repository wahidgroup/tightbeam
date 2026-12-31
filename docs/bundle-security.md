# Signed and Encrypted Bundles

This page specifies the `tightbeam::bundle::security` module, which signs and encrypts bundles with Bundle Protocol Security (BPSec, [RFC 9172][rfc9172]). A node also uses it to say what a bundle must prove before the node takes it. The feature `bpsec` turns the module on, with or without `std`.

It drills down from [README §8.9](../README.md#89-delay-tolerant-bundles) and [The TightBeam Bundle](bundle.md) for engineers who decide which bundles a node trusts. The API docs of each call list its refusals.

## Contents

- [Contexts, calls, and decisions](#contexts-calls-and-decisions)
- [Encrypt from a station to the ground](#encrypt-from-a-station-to-the-ground)
- [Protection](#protection)
- [Keys](#keys)
- [Admission and opening](#admission-and-opening)
- [Demands](#demands)
- [Refusals](#refusals)
- [Gateways](#gateways)
- [Change a key or bar a node](#change-a-key-or-bar-a-node)
- [Other contexts and policies](#other-contexts-and-policies)
- [Security considerations](#security-considerations)
- [Interoperability](#interoperability)
- [Verification](#verification)
- [References](#references)

## Contexts, calls, and decisions

A security operation is one service, integrity or confidentiality, on one block of a bundle. A security context is the algorithm of an operation, with its parameters. The module implements the two contexts of [RFC 9173][rfc9173]:

- `BibHmacSha2` authenticates a block with HMAC-SHA2.
- `BcbAesGcm` encrypts and authenticates a block with AES-GCM.

Each node makes the call of its role. The calls are async, because a key can stay in a hardware module:

| Node           | Call                                                                               | Result                                                   |
| -------------- | ---------------------------------------------------------------------------------- | -------------------------------------------------------- |
| Source         | `BundleBuilder::build_with_integrity`, `BundleBuilder::build_with_confidentiality` | A new bundle with a protected payload                    |
| Gateway        | `Bundle::with_integrity`, `Bundle::with_confidentiality`                           | The bundle of another node with a protected payload      |
| Relay or store | `Bundle::admit`                                                                    | A bundle that meets the policy, in the form that arrived |
| Destination    | `Bundle::open`                                                                     | A decrypted bundle that meets the policy                 |

Three decisions say whether a node takes a bundle, and each one has its own place:

| Decision                          | Place                                                                                            |
| --------------------------------- | ------------------------------------------------------------------------------------------------ |
| Which node can hand over a bundle | The gate of the link, such as the [`PeerListGate`](transport.md#gates) of a TightBeam connection |
| Whose proof counts                | The `KeyRing`, which holds the keys of each node                                                 |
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
	.build_with_confidentiality(Lifetime::from_millis(3_600_000), b"telemetry", &context)
	.await?;
let link = bundle.departure(&station, Duration::ZERO)?.to_vec();

// The ground has the key of one source, and it takes no bundle in the clear.
let policy = RulePolicy::new(Demand::confidentiality()).with_confidentiality_context(context);
let opened = Bundle::decode(link, &BundleLimits::default())?.open(&policy, Arrival::Link).await?;
assert_eq!(opened.bundle().payload(), b"telemetry");
# Ok::<(), SecurityRefusal>(())
# })?;
# Ok::<(), SecurityRefusal>(())
```

A station that signs takes the same steps with `IntegrityKey`, `BibHmacSha2`, `BundleBuilder::build_with_integrity`, `RulePolicy::with_integrity_context`, and `Demand::integrity`.

## Protection

Each of the four calls that protect a bundle adds one operation on the payload. Its tag covers the payload, the primary block, and the headers of the payload block and the security block. The operation therefore binds the payload to its source, its destination, its creation time, and its lifetime.

- **One operation.** A payload that has an operation takes no second one. A source needs one alone, because AES-GCM also authenticates what it encrypts.
- **Whole bundles.** A fragment takes no operation ([RFC 9172][rfc9172] § 5.2), so the two calls of the builder forbid fragments. `Bundle::may_fragment` says whether a node on the way can split a bundle, which then loses its proof.
- **One buffer.** Encryption runs in the buffer that holds the payload.

### A call that fails

A key provider or a random source can fail during a call. The two calls of the builder then drop the payload. `Bundle::with_integrity` and `Bundle::with_confidentiality` give the bundle back, from `RefusedBundle::into_bundle`.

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
- **Trust between destinations.** Each node that holds a key for `Destinations::Each` can read and forge what its owner sends to the others. Destinations that do not trust each other need one key each, under `Destinations::One`.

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
- **A bundle with an extent** takes no check. It is refused when the policy has a demand, and an opening also refuses each encrypted one.
- **A bundle in the clear** passes both calls when it meets the policy, so a destination makes one call for each bundle.

Both calls take the `Arrival` of the bundle: `Arrival::Local` from an application of this node, or `Arrival::Link` from another node. A policy can read it, and a bundle from a link that names a [LocalNode ID](bundle.md#localnode-ids) is refused.

### Rules of an opening

- A bundle whose payload stays encrypted is refused. Another block that stays encrypted leaves the bundle ([RFC 9172][rfc9172] § 5.1.1).
- The policy decides once, on the decrypted bundle. A [signature that a gateway encrypted](#a-signature-that-a-gateway-encrypts) can therefore meet a demand.
- A refusal ends the bundle, because its payload can be plaintext by then.
- An opened bundle keeps its signatures, and [RFC 9172][rfc9172] § 5.1.2 has the destination remove them. The node therefore gives its application the payload alone.

### Admit first, and open later

`Admitted::open` opens a bundle that this node admitted before. A node takes the two steps in these cases:

- It stores the bundle first.
- It [changes a key](#change-a-key-or-bar-a-node).
- It reports a refusal. The node makes the `StatusReport` from `Admitted::bundle` before the opening, with `ReasonCode::NoInformation`, and copies `Bundle::report_to`. It sends the report when the opening fails.

A relay sends the bundle on with `Admitted::bundle` and `Bundle::departure`.

## Demands

A `Demand` names an operation that a bundle needs. Only an operation that this node verified, and that binds its target to this bundle, meets one. Each operation of this module binds its target. `Coverage` says how far the operation of another implementation does.

| The bundle needs                               | Policy                                                   |
| ---------------------------------------------- | -------------------------------------------------------- |
| A signature or an encryption of its source     | `RulePolicy::new(Demand::integrity())`                   |
| An encryption of its source                    | `RulePolicy::new(Demand::confidentiality())`             |
| An encryption of a gateway                     | `RulePolicy::new(Demand::confidentiality().by(gateway))` |
| An operation on another block than the payload | `Demand::of_block` on the demand                         |
| A second operation                             | `RulePolicy::demanding` on the policy                    |
| Something else from one source                 | `RulePolicy::for_source` on the policy                   |
| Nothing, at a relay that has no key            | `RulePolicy::without_demand()`                           |

- Encryption meets `Demand::integrity`, because AES-GCM authenticates what it encrypts.
- An anonymous bundle has no source node, so it meets a demand only when `Demand::by` names a node.
- The operations of this module cover the primary block too, so `Demand::integrity()` is the demand for them. `Demand::integrity().of_block(0)` is for a source of another implementation that signs the primary block itself.

## Refusals

`SecurityRefusal` names each reason. `Bundle::admit` gives a refused bundle back, and an opening ends it. These four refusals need an action of the node:

| Refusal              | Meaning                                                | What to do                                                                                                                                                                |
| -------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MissingOperation`   | No operation of the bundle meets the demand            | Drop the bundle. For a [signature that a gateway encrypts](#a-signature-that-a-gateway-encrypts), demand the encryption alone at `Bundle::admit`, and both at the opening |
| `UncheckedOperation` | The node lacks the context or the key of the operation | Drop the bundle of a node that this node barred or does not know. For each other node, give the policy that context, over a ring that has the key                         |
| `FailedCheck`        | The tag does not match under the key of the node       | During a [key change](#replace-a-key), admit the bundle under the old policy. In each other case, drop it                                                                 |
| `KeyProvider`        | The provider of the key gave no answer                 | Try the bundle that `Bundle::admit` gave back, or the octets that the node kept, again later                                                                              |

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
let admitted = arrived.admit(&RulePolicy::without_demand(), Arrival::Link).await?;
let sealed = admitted.into_bundle().with_confidentiality(&context, &gateway, None).await?;
let link = sealed.departure(&gateway, Duration::ZERO)?.to_vec();

// The ground demands the encryption of the gateway.
let policy = RulePolicy::new(Demand::confidentiality().by(gateway)).with_confidentiality_context(context);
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
	let policy = RulePolicy::new(Demand::confidentiality().by(gateway))
		.demanding(Demand::integrity())
		.with_confidentiality_context(gcm)
		.with_integrity_context(hmac);
	arrived.open(&policy, Arrival::Link).await
}
```

## Change a key or bar a node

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
3. Make the new policies and contexts, and drop each one over an earlier ring.
4. Admit each stored bundle again, as for a leaked key.

A policy then refuses a bundle of the barred node when it demands an operation of that node.

## Other contexts and policies

An application implements one of four open traits, and `Bundle::admit` and `Bundle::open` run the same checks with it:

| Trait                    | What the application adds                           |
| ------------------------ | --------------------------------------------------- |
| `IntegrityContext`       | A signature or a tag of another algorithm           |
| `ConfidentialityContext` | An encryption of another algorithm                  |
| `ContextKeys`            | A key store of its own                              |
| `SecurityPolicy`         | Demands that depend on the bundle and its `Arrival` |

A context that returns a `Coverage` says that the named source made the operation, so its key or its tag MUST prove that name. A policy can demand less of an application of this node, or more of an old bundle.

## Security considerations

### What stays open in an admitted bundle

- **Extension blocks.** The operations of this module cover no extension block, so any node on the way can add one, change it, or remove it. `Admitted::meets` with `Demand::integrity().of_block(number)` says whether an operation of the source covers the block.
- **The hop count, the age, and the previous node.** Each node on the way changes them, so they stay claims. A hop count or an age that is encrypted leaves out each hop after its encryption.
- **The primary block.** Encryption hides the payload, and each node on the way sees the addresses, the times, and the size.
- **The signer, for a third party.** The keys are symmetric, so a node that can check a tag can also make one. A signed Frame in the payload proves its signer to anyone, with `Frame::verify`.

### What the node has to do

- **Refuse a second copy.** A copy passes the same checks. The application refuses an expired bundle, keeps each `Bundle::id` until the bundle expires, and drops a second one.
- **Keep an identity longer when the expiry is unsure.** The expiry is sure for a bundle with a creation time, at a node with an accurate clock. In each other case an attacker can lower the age, so the application keeps the identity for as long as it accepts the key of the source.
- **Expect copies of an anonymous bundle.** It has no identity, so nothing tells its copy apart.
- **Count the false tags.** Each one can be a guess at a tag. A node counts the bundles that each policy in use refuses with `SecurityRefusal::FailedCheck`, and changes the key at its limit ([RFC 9173][rfc9173] § 4.6).
- **Demand a proof from each source.** `RulePolicy::without_demand` admits a bundle that nobody signed. `RulePolicy::for_source` reads the source of the bundle, which is a claim, so the demand that it gives must refuse an attacker who names that source.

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
- **Proofs.** Kani proves for a bundle of six blocks when a security operation joins it. `make proofs` runs the proofs.
- **Published values.** The unit tests hold the tags and the ciphertexts of the four examples of [RFC 9173][rfc9173].
- **Fuzzing.** `fuzz_bundle` protects, admits, and opens arbitrary bundles. [Its header](../tightbeam/fuzz/bundle.rs) lists the properties that it checks.

## References

- [RFC 3394][rfc3394]: Advanced Encryption Standard (AES) Key Wrap Algorithm
- [RFC 9171][rfc9171]: Bundle Protocol Version 7
- [RFC 9172][rfc9172]: Bundle Protocol Security (BPSec)
- [RFC 9173][rfc9173]: Default Security Contexts for Bundle Protocol Security (BPSec)
- [`bp7-rs`][bp7-rs]: Rust implementation of the Bundle Protocol, version 7

[bp7-rs]: https://github.com/dtn7/bp7-rs
[rfc3394]: https://datatracker.ietf.org/doc/html/rfc3394
[rfc9171]: https://datatracker.ietf.org/doc/html/rfc9171
[rfc9172]: https://datatracker.ietf.org/doc/html/rfc9172
[rfc9173]: https://datatracker.ietf.org/doc/html/rfc9173
