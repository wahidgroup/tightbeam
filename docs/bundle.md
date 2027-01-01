# The TightBeam Bundle

This page specifies the `tightbeam::bundle` module, the codec of the Bundle Protocol, version 7 ([RFC 9171][rfc9171]). A node uses it to make a bundle, to read one, and to write the form that goes to the next node.

- The feature `bundle` turns the module on, with or without `std`.
- The feature `bpsec` adds signatures and encryption, which [Signed and Encrypted Bundles](bundle-security.md) specifies.

It drills down from [README §8.9](../README.md#89-delay-tolerant-bundles) for engineers who carry Frames over links that are not always up. The API docs of each call list its refusals.

## Contents

- [Blocks and types](#blocks-and-types)
- [Send a Frame in a bundle](#send-a-frame-in-a-bundle)
- [What a node accepts](#what-a-node-accepts)
- [Endpoint IDs](#endpoint-ids)
- [Time, age, and lifetime](#time-age-and-lifetime)
- [The next hop](#the-next-hop)
- [Fragments](#fragments)
- [Status reports](#status-reports)
- [Trust in a bundle](#trust-in-a-bundle)
- [Interoperability](#interoperability)
- [Verification](#verification)
- [References](#references)

## Blocks and types

A bundle is a sequence of blocks: one primary block with the addresses and the lifetime, any extension blocks, and one payload block. A node stores a bundle until the link to the next node is up. The application owns the store, the routes, and the links.

| Type            | Role                                                                               |
| --------------- | ---------------------------------------------------------------------------------- |
| `Bundle`        | A bundle that meets the format rules, from octets that arrived or from the builder |
| `BundleBuilder` | Makes a bundle from its fields and a payload                                       |
| `BundleLimits`  | The most octets and extension blocks that `Bundle::decode` accepts                 |
| `BundleOctets`  | An encoded bundle in three parts, which borrows the payload                        |
| `StatusReport`  | What a node reports of one bundle                                                  |
| `BundleRefusal` | Each reason for a refusal                                                          |

The module reads these extension blocks:

- The Previous Node Block names the node that sent the bundle.
- The Bundle Age Block holds the time since the bundle was made.
- The Hop Count Block holds the hop limit and the hops so far.
- A Block Integrity Block signs or authenticates other blocks.
- A Block Confidentiality Block encrypts other blocks.

## Send a Frame in a bundle

A Frame is the payload of a bundle, in its DER encoding. The Frame keeps its metadata, its signature, and its encryption. The bundle adds what a store-and-forward network needs: addresses, a lifetime, and a hop limit.

```rust
# use core::time::Duration;
# use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, DtnTime, Lifetime};
# use tightbeam::clock::UnixMillis;
# use tightbeam::der::{Decode, Encode};
# use tightbeam::testing::TestFrame;
# use tightbeam::Frame;
# let frame = TestFrame::v0(None, None);
# let now = DtnTime::try_from(UnixMillis::new(1_767_225_600_000))?;
let day = Lifetime::try_from(Duration::from_secs(86_400))?;
let birth = Birth::Clocked { at: now, sequence: 0, age: Some(Duration::ZERO) };

// Node 10 makes a bundle for service 1 of node 20, and sends it at once.
let source = "ipn:10.0".parse()?;
let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
	.with_source("ipn:10.1".parse()?)
	.without_fragments()
	.build(day, frame.to_der()?)?;
let first_link = bundle.departure(&source, Duration::ZERO)?.to_vec();

// Node 15 holds the bundle for 90 seconds, and sends it on.
let relay = "ipn:15.0".parse()?;
let held = Bundle::decode(first_link, &BundleLimits::default())?;
let second_link = held.departure(&relay, Duration::from_secs(90))?.to_vec();

// Node 20 reads the Frame.
let arrived = Bundle::decode(second_link, &BundleLimits::default())?;
assert_eq!(arrived.birth().age(), Some(Duration::from_secs(90)));
assert_eq!(Frame::from_der(arrived.payload())?, frame);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The payload stays in one place from decode to departure. `Bundle::decode` takes a `Vec` with no copy, and `BundleOctets::parts` gives a link the three slices to write.

With the feature `bpsec`, a source can sign the Frame and the bundle with [one signature](bundle-security.md#one-signature-for-a-frame-and-its-bundle).

## What a node accepts

`Bundle::decode` accepts octets that meet the format rules of [RFC 9171][rfc9171] § 4 and [RFC 9172][rfc9172] § 3, and refuses others with the `BundleRefusal` that names the broken rule. The builder holds its bundles to the same rules.

The codec leaves three fields unread: the payload, the data of an encrypted block, and the data of a block of an unknown type.

### Format rules

These rules of [RFC 9171][rfc9171] decide the cases where implementations differ:

| Part of a bundle                | What the module accepts                                                     | Clause           |
| ------------------------------- | --------------------------------------------------------------------------- | ---------------- |
| Integer or length               | The shortest form alone                                                     | § 4.1            |
| Array or text string in a block | A definite or an indefinite length                                          | § 4.1            |
| CRC                             | The CRC of the octets that arrived                                          | § 4.2.2          |
| Unknown flag                    | Any value, with no effect                                                   | § 4.2.3, § 4.2.4 |
| Primary block with no CRC       | One that a readable integrity block targets                                 | § 4.3.1          |
| Bundle with no creation time    | One with a readable Bundle Age Block                                        | § 4.4.2          |
| Fragment                        | One octet or more, inside its data unit, in a bundle that permits fragments | § 4.3.1, § 5.8   |

- `Bundle::decode` checks that the integrity block of a primary block is there. `Bundle::admit` and `Bundle::open` check its tag when the node has the key.
- The clause on the Bundle Age Block permits an encrypted one. The module refuses it, because a node with no key could not tell when the bundle expires.

### Security blocks

These rules of [RFC 9172][rfc9172] hold with and without `bpsec`:

- A security block names one target or more, each a block of the bundle, and holds one set of results for each target (§ 3.6).
- An integrity block targets no security block (§ 3.7).
- A confidentiality block targets neither the primary block nor another confidentiality block (§ 3.8).
- A confidentiality block never has the flag that discards it. One that encrypts the payload has the flag that copies it into each fragment (§ 3.8).
- A service applies once to a block (§ 3.2), and the signature on an encrypted block is itself encrypted (§ 3.9).

### Unknown blocks

A block of an unknown type stays in the bundle and in its departure. The node reads what the block demands, and acts on it ([RFC 9171][rfc9171] § 5.6):

- `BlockFlags::when_unprocessable` says whether to keep the block, remove it, or delete the bundle. The module has no method that removes a block.
- `BlockFlags::reports_unprocessable` says whether the block requests a status report.

The same rule covers a security block that the node cannot process.

### Size limits

`BundleLimits` bounds the octets and the extension blocks of one bundle. `Bundle::decode` compares the octets with the limit before it reads them. They are in memory by then, so a link bounds its own read. The builder applies no limit, so a receiver can refuse a large bundle.

## Endpoint IDs

`EndpointId` holds an address of the `dtn` or the `ipn` scheme, and converts to and from its URI. `NodeId` holds the one node that an endpoint names.

| Form                      | Names                                                                                     |
| ------------------------- | ----------------------------------------------------------------------------------------- |
| `ipn:20.1`                | Service 1 of node 20                                                                      |
| `ipn:977000.100.1`        | Service 1 of node 100 of the allocator 977000 ([RFC 9758][rfc9758])                       |
| `dtn://station/telemetry` | The endpoint `telemetry` of the node `station`. The part after the node name is the demux |
| `dtn://station/~all`      | A group of nodes, which cannot be a source                                                |
| `dtn:none` and `ipn:0.0`  | The null endpoint, which is the source of an anonymous bundle                             |

### LocalNode IDs

A LocalNode ID such as `ipn:!.1` has a meaning on its own node alone ([RFC 9758][rfc9758] § 5.4). A bundle that names one therefore stays on its node:

| Call                               | A bundle that names a LocalNode ID                             |
| ---------------------------------- | -------------------------------------------------------------- |
| `Bundle::decode`                   | Accepted, because a node can send itself one                   |
| `Bundle::departure`                | Refused                                                        |
| `Bundle::admit` and `Bundle::open` | Refused when it came over a link                               |
| `Bundle::with_confidentiality`     | Refused, because encryption can hide the ID from the departure |

Each check covers the addresses of the primary block, the source of each security operation, and the source of the bundle that a status report names. The checks of a bundle from a link also cover the Previous Node Block. A node without `bpsec` checks what arrives with `EndpointId::is_local_node`.

## Time, age, and lifetime

`Birth` states when the source made the bundle:

- `Birth::Clocked` is for a source with an accurate clock. It holds a `DtnTime`, which counts milliseconds from the start of the year 2000 in UTC. It can also hold an age.
- `Birth::Unclocked` is for a source with no accurate clock. It holds the age, which each node on the way raises.

### Expiry

A bundle expires when its age passes `Bundle::lifetime` ([RFC 9171][rfc9171] § 5.5). The application makes that comparison:

- With a creation time and an accurate clock, the age is the time since the creation.
- In each other case, the age is the one that arrived plus the time that the node held the bundle.

A node with no accurate clock needs the age to tell when a bundle expires. A source therefore states one when such a node can be on the way.

`Lifetime::try_from(frame.metadata())` gives a bundle the lifetime that its Frame states in seconds. A Frame with no lifetime, or with a lifetime of zero, gives none.

### Identity

`Bundle::id` is the identity of the bundle across the network. It joins the source, the creation time, the sequence number, and the part that a fragment carries. An anonymous bundle has none.

The sequence number tells apart the bundles of one source that have one creation time. A source with no clock uses each number once, because all its bundles have the same creation time.

## The next hop

Each node that sends a bundle writes it with `Bundle::departure`, the source included ([RFC 9171][rfc9171] § 5.4). The method takes the `NodeId` of the sender, and the time that this node held the bundle. For a store, `Bundle::encoding` gives the octets as the node holds them.

| Block                                   | In the departure                                           |
| --------------------------------------- | ---------------------------------------------------------- |
| Hop Count                               | One higher. A bundle at its hop limit is refused           |
| Bundle Age                              | Higher by the time held                                    |
| Previous Node                           | Names the sender. A bundle that leaves its source has none |
| A hop count or an age that is encrypted | The octets that arrived                                    |
| Each other block                        | The octets that arrived                                    |

A departure removes each readable security operation on a block that it changes or replaces, because the tag covers the block that arrived.

The bundle leaves its source when the sender is the node that the source names. A node with two IDs therefore sends its own bundle under the ID that the source of the bundle has.

### Anonymous bundles

A new Previous Node Block in an anonymous bundle could name its source. A departure therefore names the sender only in place of a Previous Node Block that arrived. A hop count of 1 still tells the next node that the bundle comes straight from its source.

## Fragments

A node on the way can split a bundle into fragments, and each one carries a part of the payload. The application joins the parts before it decodes the Frame.

- `Bundle::extent` gives the part, and is `None` for a whole bundle.
- A bundle that a node on the way joined has an extent too, which covers the whole data unit.
- `BundleBuilder::without_fragments` keeps a bundle whole. A builder that signs or encrypts does the same, because a node checks no security operation of a bundle with an extent.

## Status reports

A report tells the report-to endpoint what became of a bundle:

1. The source requests reports with `BundleBuilder::with_report_of`.
2. The node that acts on the bundle reads the request with `Bundle::requests_report_of`, and makes a `StatusReport`.
3. That node makes a `BundleBuilder` whose destination is `Bundle::report_to`, and gives the report to `BundleBuilder::build` as the payload.
4. The report-to endpoint reads the report with `StatusReport::try_from`.

Reports can multiply the traffic of a network, so a node MUST make no report by default ([RFC 9171][rfc9171] § 5.1). The module makes one only when the application calls for it.

## Trust in a bundle

Each field of a bundle is a claim of the nodes that it came through. A CRC finds accidental damage alone, and any node can write a matching one. Two things turn a claim into a proof:

- A signed Frame in the payload proves its content and its signer, whatever nodes the bundle came through. `Frame::verify` checks it. With a Frame that is signed for its bundle, `Bundle::admit` and `Bundle::open` also prove the source of the bundle.
- A security operation proves which node protected the payload, and for which destination. [Signed and Encrypted Bundles](bundle-security.md) says how a node demands one.

## Interoperability

The test suite reads bundles that [`bp7-rs`][bp7-rs] 0.12.2 writes, and `bp7-rs` parses a bundle of this module that carries a Frame. [The security page](bundle-security.md#interoperability) covers signed and encrypted bundles.

The comparison is with `bp7-rs` and its feature `bpsec`. Without that feature, `bp7-rs` accepts a primary block with no CRC and no integrity block, and refuses an encrypted age whose ciphertext is no CBOR integer.

### Bundles that `bp7-rs` alone refuses

`bp7-rs` checks a CRC over its own encoding of a block, and not over the octets that arrived. It therefore refuses a block with a CRC when an item in it has another form than `bp7-rs` writes.

| Input                                                                                       | Refused by `bp7-rs`       | Clause                                  |
| ------------------------------------------------------------------------------------------- | ------------------------- | --------------------------------------- |
| An array or a text string of indefinite length                                              | In a block that has a CRC | [RFC 9171][rfc9171] § 4.1               |
| Block flags or a hop count above 255                                                        | Always                    | [RFC 9171][rfc9171] § 4.2.4 and § 4.4.3 |
| An `ipn` ID of three items, which this module writes for an address that names an allocator | Always                    | [RFC 9758][rfc9758] § 6.1.2             |
| An `ipn` ID of node 0 with a service above 0, which this module reads as the null endpoint  | In a block that has a CRC | [RFC 9758][rfc9758] § 3.4.1             |
| A `dtn` ID with an empty node name                                                          | Always                    | [RFC 9171][rfc9171] § 4.2.5.1.1         |

### Malformed bundles that `bp7-rs` accepts

This module refuses each of these:

| Part              | Accepted by `bp7-rs`                                                                           | [RFC 9171][rfc9171]   |
| ----------------- | ---------------------------------------------------------------------------------------------- | --------------------- |
| Bundle            | A bundle array of definite length, or a CBOR tag ahead of the bundle                           | § 4.1                 |
| Block with no CRC | A longer form of an integer, block data of indefinite length, or a CBOR tag ahead of an item   | § 4.1, § 4.3, § 4.3.2 |
| Endpoint ID       | A `dtn` ID that starts with `//` and breaks the URI syntax                                     | § 4.2.5.1.1           |
| Node              | A group as the source, or a group or the null endpoint as the previous node                    | § 4.2.5.2, § 4.4.1    |
| Anonymous bundle  | One that can be fragmented, or that requests a report                                          | § 4.2.3               |
| Fragment          | One that is empty, that ends past its data unit, or whose bundle forbids fragments             | § 4.3.1, § 5.8        |
| Hop count         | A hop limit of 0                                                                               | § 4.4.3               |
| Status report     | A time on a status that it does not assert, three status items, or a subject that cannot exist | § 6.1.1               |

## Verification

- **Proofs.** Kani proves that a CBOR head has one accepted encoding, and that each head survives encode and decode. `make proofs` runs the proofs.
- **Published values.** The unit tests hold the check values of both CRCs and the endpoint encodings of [RFC 9758][rfc9758].
- **Fuzzing.** `fuzz_bundle` decodes arbitrary octets. [Its header](../tightbeam/fuzz/bundle.rs) lists the properties that it checks, and [its seeds](../tightbeam/fuzz/bundle/seeds/README.md) come from more than one codec.

## References

- [RFC 9171][rfc9171]: Bundle Protocol Version 7
- [RFC 9172][rfc9172]: Bundle Protocol Security (BPSec)
- [RFC 9758][rfc9758]: Updates to the 'ipn' URI Scheme
- [`bp7-rs`][bp7-rs]: Rust implementation of the Bundle Protocol, version 7

[bp7-rs]: https://github.com/dtn7/bp7-rs
[rfc9171]: https://datatracker.ietf.org/doc/html/rfc9171
[rfc9172]: https://datatracker.ietf.org/doc/html/rfc9172
[rfc9758]: https://datatracker.ietf.org/doc/html/rfc9758
