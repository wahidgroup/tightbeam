# The TightBeam Bundle

This page specifies the `tightbeam::bundle` module, which reads and makes bundles of the Bundle Protocol, version 7 ([RFC 9171][rfc9171]), and writes the form that a node sends on. The feature `bundle` turns it on, with or without `std`.

It drills down from [README §8.9](../README.md#89-delay-tolerant-bundles) for engineers who carry Frames over links that are not always up. The README states why a Frame travels in a bundle. This page names the types and the rules that they enforce.

## Contents

- [What the module does](#what-the-module-does)
- [A Frame in a bundle](#a-frame-in-a-bundle)
- [What a node accepts](#what-a-node-accepts)
- [Endpoint IDs](#endpoint-ids)
- [Time, age, and lifetime](#time-age-and-lifetime)
- [The next hop](#the-next-hop)
- [Fragments](#fragments)
- [Status reports](#status-reports)
- [Security considerations](#security-considerations)
- [Interoperability](#interoperability)
- [Verification](#verification)
- [References](#references)

## What the module does

A bundle is a sequence of blocks: one primary block with the addresses and the lifetime, any extension blocks, and one payload block. A node stores a bundle until the link to the next node is up.

The module reads three extension blocks: the Previous Node Block, the Bundle Age Block, and the Hop Count Block. BPSec ([RFC 9172][rfc9172]) adds two security blocks. A Block Integrity Block signs or authenticates its target blocks, and a Block Confidentiality Block encrypts them.

| Type            | Role                                                                               |
| --------------- | ---------------------------------------------------------------------------------- |
| `Bundle`        | A bundle that meets the format rules, from octets that arrived or from the builder |
| `BundleBuilder` | Makes a bundle from its fields and a payload                                       |
| `BundleLimits`  | The most octets and extension blocks that `Bundle::decode` accepts                 |
| `BundleOctets`  | An encoded bundle in three parts, which borrows the payload                        |
| `StatusReport`  | What a node reports of one bundle                                                  |
| `BundleRefusal` | Each reason for a refusal                                                          |

The module is a codec. The application owns the store, the routes, and the links.

## A Frame in a bundle

A Frame is the payload of a bundle, in its DER encoding. The Frame keeps its metadata, its signature, and its encryption, and the bundle adds what a store-and-forward network needs: addresses, a lifetime, and a hop limit.

```rust
# use core::time::Duration;
# use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, BundleRefusal, DtnTime, EndpointId, Lifetime};
# use tightbeam::clock::UnixMillis;
# use tightbeam::der::{Decode, Encode};
# use tightbeam::testing::TestFrame;
# use tightbeam::Frame;
# let frame = TestFrame::v0(None, None);
# let now = DtnTime::try_from(UnixMillis::new(1_767_225_600_000))?;
let day = Lifetime::try_from(Duration::from_secs(86_400))?;
let birth = Birth::Clocked { at: now, sequence: 0, age: Some(Duration::ZERO) };

// Node 10 makes a bundle for service 1 of node 20, and sends it at once.
let source = "ipn:10.0".parse::<EndpointId>()?.node().ok_or(BundleRefusal::NotANode)?;
let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
	.with_source("ipn:10.1".parse()?)
	.without_fragments()
	.build(day, frame.to_der()?)?;
let first_link = bundle.departure(&source, Duration::ZERO)?.to_vec();

// Node 15 holds the bundle for 90 seconds, and sends it on.
let relay = "ipn:15.0".parse::<EndpointId>()?.node().ok_or(BundleRefusal::NotANode)?;
let held = Bundle::decode(first_link, &BundleLimits::default())?;
let second_link = held.departure(&relay, Duration::from_secs(90))?.to_vec();

// Node 20 reads the Frame.
let arrived = Bundle::decode(second_link, &BundleLimits::default())?;
assert_eq!(arrived.birth().age(), Some(Duration::from_secs(90)));
assert_eq!(Frame::from_der(arrived.payload())?, frame);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The payload stays in one place from decode to departure. `Bundle::decode` takes a `Vec` with no copy, and `BundleOctets::parts` gives a link the three slices to write.

## What a node accepts

`Bundle::decode` accepts octets that meet the format rules of [RFC 9171][rfc9171] § 4 in the fields that the module reads, and refuses others with a `BundleRefusal`. It leaves four fields unread: the body of a security block after its list of targets, the data of a block that BPSec encrypts, the data of a block of an unknown type, and the payload. `StatusReport::try_from` reads the status report in a payload. The builder holds its bundles to the same format rules. It applies no `BundleLimits`, so a receiver can refuse a large bundle.

The module decides these cases as follows:

- **Shortest form.** Each integer and each length that the module reads is in its shortest form ([RFC 9171][rfc9171] § 4.1). An array or a text string can have an indefinite length, which the same clause permits.
- **The octets that arrived.** A CRC covers the octets of the block as they arrived, and not a second encoding of its fields.
- **A protected primary block.** A primary block with no CRC needs a Block Integrity Block that targets it ([RFC 9171][rfc9171] § 4.3.1). The module reads the targets alone, so the application checks the rest of that block. An encrypted integrity block does not count, because it never targets the primary block ([RFC 9172][rfc9172] § 3.8 and § 3.9).
- **A readable age.** A bundle with no creation time needs a Bundle Age Block ([RFC 9171][rfc9171] § 4.4.2). By a rule of its own, the module also refuses such a bundle when that block is encrypted, because a node with no key could not tell when the bundle expires.
- **Fragments.** A fragment holds one octet or more, ends inside its data unit, and does not have the flag that forbids fragments ([RFC 9171][rfc9171] § 5.8).
- **Security targets.** A security block starts with its list of targets ([RFC 9172][rfc9172] § 3.6).
- **Unknown blocks and flags.** A block of an unknown type stays in the bundle, and in its departure. `BlockFlags::when_unprocessable` gives what [RFC 9171][rfc9171] § 5.6 demands of the node: keep the block, remove it, or delete the bundle. `BlockFlags::reports_unprocessable` says whether the block also requests a status report of that. The module has no method that removes a block. The same rule covers a security block, when the application has no BPSec. An unknown flag has no effect.
- **Bounds.** `BundleLimits` bounds the octets and the extension blocks of one bundle. `Bundle::decode` compares the octets with the limit before it copies or reads them. They are in memory by then, so a link bounds its own read.

## Endpoint IDs

`EndpointId` holds an address of the `dtn` or the `ipn` scheme, and converts to and from its URI.

| Form                      | Names                                                                                     |
| ------------------------- | ----------------------------------------------------------------------------------------- |
| `ipn:20.1`                | Service 1 of node 20                                                                      |
| `ipn:977000.100.1`        | Service 1 of node 100 of the allocator 977000 ([RFC 9758][rfc9758])                       |
| `dtn://station/telemetry` | The endpoint `telemetry` of the node `station`. The part after the node name is the demux |
| `dtn://station/~all`      | A group of nodes, which cannot be a source                                                |
| `dtn:none` and `ipn:0.0`  | The null endpoint, which is the source of an anonymous bundle                             |

`NodeId` holds the one node that an endpoint names.

A LocalNode ID such as `ipn:!.1` has a meaning on its own node alone ([RFC 9758][rfc9758] § 5.4). `Bundle::departure` refuses a bundle whose destination, source, or report-to endpoint is one, and a sender that is one. `Bundle::decode` accepts it, because a node can send itself such a bundle. The same clause makes a node discard a bundle from another node that has one as its source or its destination, and the application makes that check with `EndpointId::is_local_node`. `Bundle::departure` does not read the security source of a security block or the subject of a status report, so the application checks those IDs itself.

## Time, age, and lifetime

`Birth` states when the source made the bundle:

- `Birth::Clocked` holds a `DtnTime`, which counts milliseconds from the start of the year 2000 in UTC. It can also hold an age, for nodes on the way with no accurate clock.
- `Birth::Unclocked` is for a source with no accurate clock. It holds the age, which each node on the way raises.

A bundle expires when its age passes `Bundle::lifetime` ([RFC 9171][rfc9171] § 5.5), and the application makes that comparison. With a creation time and an accurate clock, the age is the time since the creation. Without them, it is the age that arrived plus the time that the node held the bundle. A node with no accurate clock cannot tell when a bundle with no age expires, so a source states the age when such a node can be on the way.

Each form holds a sequence number, which tells apart the bundles of one source that have one creation time. A source with no clock uses each number once, because all its bundles have the same creation time.

`Bundle::id` is the identity of the bundle across the network. It joins the source, the creation time, the sequence number, and the part that a fragment carries. An anonymous bundle has none.

## The next hop

Each node that sends a bundle writes it with `Bundle::departure`, the source included ([RFC 9171][rfc9171] § 5.4). The method takes the `NodeId` of the sender, and the time that this node held the bundle.

- The hop count, when the bundle has one, is one higher. A bundle at its hop limit is refused.
- The age, when the bundle has one, is higher by the time held.
- The Previous Node Block names the sender, and is the first extension block. It has the number of the block that it replaces. A bundle that leaves its source has none.
- An anonymous bundle names the sender only in place of a Previous Node Block that it arrived with. Such a bundle does not say whether the sender is its source, so a departure that added the block could name the source. A hop count still shows the next node a bundle that comes straight from its source, because the bundle leaves there with a count of 1.
- Each other block keeps its octets, and so does a hop count or an age that BPSec encrypts.

The bundle leaves its source when the sender is the node that the source names. A node with two IDs therefore sends its own bundle under the ID that the source of the bundle has.

A security block that targets one of the blocks that a departure writes fails its check at the next node. When a confidentiality block targets the Previous Node Block that arrived, the next node takes the new one for ciphertext, and cannot read it.

`Bundle::encoding` gives the octets as this node holds them, which is the form for a store.

## Fragments

A node on the way can split a bundle into fragments. Each one carries a part of the payload of the original bundle, which [RFC 9171][rfc9171] calls the application data unit. `Bundle::extent` gives that part, and it is `None` for a whole bundle. When a node on the way joined the parts, the extent covers the whole data unit. The application joins the parts before it decodes the Frame. A source that calls `BundleBuilder::without_fragments` keeps the bundle whole.

## Status reports

A source requests reports with `BundleBuilder::with_report_of`. The node that acts on the bundle reads the request with `Bundle::requests_report_of` and makes a `StatusReport`. The application makes a `BundleBuilder` whose destination is `Bundle::report_to`, and `BundleBuilder::build_report` puts the report in that bundle. The report-to endpoint reads it with `StatusReport::try_from`.

Reports can multiply the traffic of a network, so a node MUST make no report by default ([RFC 9171][rfc9171] § 5.1). The module makes a report only when the application calls for one.

## Security considerations

A CRC finds accidental damage alone, and any node can write a matching one. The addresses, the hop count, the age, and the status reports of a bundle are therefore claims of the nodes that it came through. A signed Frame in the payload carries its own proof: `Frame::verify` checks its content against its signer, whatever nodes the bundle came through. The signature covers the Frame alone, so the source of the bundle stays a claim, and a copy of an old bundle passes the same check.

BPSec ([RFC 9172][rfc9172]) protects the blocks of a bundle. This module reads which blocks a security block targets, for the rule on the primary block and to leave each encrypted block unread. It leaves the other rules of BPSec, the integrity check, and the decryption to the application.

## Interoperability

The test suite reads bundles that [`bp7-rs`][bp7-rs] 0.12.2 writes, and `bp7-rs` parses a bundle of this module that carries a Frame. `bp7-rs` refuses an address that names an allocator, because this module writes it in the three-item form that [RFC 9758][rfc9758] § 6.1.2 recommends.

`bp7-rs` checks a CRC over its own encoding of the parsed block, and not over the octets that arrived. It therefore refuses a block with a CRC when an item in it has another form than `bp7-rs` writes. It keeps the data of a security block as octets, so this check does not see the form of an item there. The table compares this module with `bp7-rs` and its feature `bpsec`:

| Input                                                                                                                      | This module                   | `bp7-rs` 0.12.2                   | Clause                                    |
| -------------------------------------------------------------------------------------------------------------------------- | ----------------------------- | --------------------------------- | ----------------------------------------- |
| An array or a text string of indefinite length in a block that has a CRC                                                   | Accepts                       | Refuses                           | [RFC 9171][rfc9171] § 4.1                 |
| Block flags or a hop count above 255                                                                                       | Accepts                       | Refuses                           | [RFC 9171][rfc9171] § 4.2.4 and § 4.4.3   |
| An `ipn` ID of three items                                                                                                 | Accepts                       | Refuses                           | [RFC 9758][rfc9758] § 6.1.2               |
| An `ipn` ID of node 0 with a service above 0                                                                               | Accepts, as the null endpoint | Refuses in a block that has a CRC | [RFC 9758][rfc9758] § 3.4.1               |
| A `dtn` ID with an empty node name                                                                                         | Accepts                       | Refuses                           | [RFC 9171][rfc9171] § 4.2.5.1.1           |
| A bundle array of definite length                                                                                          | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 4.1                 |
| An integer longer than its shortest form                                                                                   | Refuses                       | Accepts in a block with no CRC    | [RFC 9171][rfc9171] § 4.1                 |
| A payload or block data of indefinite length                                                                               | Refuses                       | Accepts in a block with no CRC    | [RFC 9171][rfc9171] § 4.3.2               |
| A CBOR tag before the bundle                                                                                               | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 4.1                 |
| A CBOR tag before an item of a block                                                                                       | Refuses                       | Accepts in a block with no CRC    | [RFC 9171][rfc9171] § 4.3                 |
| A `dtn` ID that starts with `//` and breaks the URI syntax                                                                 | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 4.2.5.1.1           |
| A group as the source, or a group or the null endpoint as the previous node                                                | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 4.2.5.2 and § 4.4.1 |
| An anonymous bundle that can be fragmented or requests a report                                                            | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 4.2.3               |
| A fragment that is empty, or ends past its data unit                                                                       | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 4.3.1 and § 5.8     |
| A fragment that must not be fragmented                                                                                     | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 5.8                 |
| A hop limit of 0                                                                                                           | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 4.4.3               |
| A security block that starts with no target list                                                                           | Refuses                       | Accepts                           | [RFC 9172][rfc9172] § 3.6                 |
| A status report with a time on a status that it does not assert, with three status items, or on a bundle that cannot exist | Refuses                       | Accepts                           | [RFC 9171][rfc9171] § 6.1.1               |
| No creation time, and an encrypted age                                                                                     | Refuses                       | Accepts                           | None: a rule of this module               |

With `bpsec`, `bp7-rs` also checks the targets of each security block that it can decode, and refuses a confidentiality block that has the discard flag. This module leaves both checks to the application. `bp7-rs` takes no targets from a security block that it cannot decode, so it reads a block that such a block encrypts as clear text. Without `bpsec`, it reads no security block. It then accepts a primary block with no CRC and no integrity block, and refuses each encrypted age.

Of the four examples in [RFC 9173][rfc9173] Appendix A, only the third meets [RFC 9171][rfc9171]. In each of the others, the primary block has no CRC and no integrity block that targets it, and the bundle has neither a creation time nor a Bundle Age Block.

## Verification

- **Proofs.** Kani proves the two rules of the CBOR heads over their whole domain: an accepted head is in its one encoding, and each head survives encode and decode. Each proof has a control that must fail. `make proofs` runs them.
- **Published values.** The unit tests hold the published check values of both CRCs, the endpoint encodings of [RFC 9758][rfc9758], and the examples of [RFC 9173][rfc9173].
- **Fuzzing.** `fuzz_bundle` checks on each accepted input that the encoding is the input. It also checks that a departure decodes to a bundle with the same identity and payload, or is refused for the hop limit or a LocalNode ID. [Its seeds](../tightbeam/fuzz/bundle/seeds/README.md) come from both codecs and from [RFC 9173][rfc9173].

## References

- [RFC 9171][rfc9171]: Bundle Protocol Version 7
- [RFC 9172][rfc9172]: Bundle Protocol Security (BPSec)
- [RFC 9173][rfc9173]: Default Security Contexts for Bundle Protocol Security (BPSec)
- [RFC 9758][rfc9758]: Updates to the 'ipn' URI Scheme
- [`bp7-rs`][bp7-rs]: Rust implementation of the Bundle Protocol, version 7

[bp7-rs]: https://github.com/dtn7/bp7-rs
[rfc9171]: https://datatracker.ietf.org/doc/html/rfc9171
[rfc9172]: https://datatracker.ietf.org/doc/html/rfc9172
[rfc9173]: https://datatracker.ietf.org/doc/html/rfc9173
[rfc9758]: https://datatracker.ietf.org/doc/html/rfc9758
