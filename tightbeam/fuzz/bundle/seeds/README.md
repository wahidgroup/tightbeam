# Bundle Fuzz Seeds

Binary corpus for `fuzz_bundle`. Each file is one bundle of RFC 9171. The test suite reads each file but `rfc9173_example_3.bin`, whose octets a unit test holds.

`bp7-rs` 0.12.2 writes each file named `bp7_*`, and it reads `frame_payload.bin`. An encoder that shares no code with this crate writes each file named `bpsec_*`. In the files of both, the key of each signature is 48 octets of 0x42, and the key that wraps each encryption key is 32 octets of 0x42. The fixed key of `TestKey::insecure_fixed_signing` signs the Frame of each file named `frame_signed_*`.

| File                                   | Bundle                                                                              |
| -------------------------------------- | ----------------------------------------------------------------------------------- |
| `bp7_payload_crc32c.bin`               | A payload block alone, under CRC-32C                                                |
| `bp7_blocks_crc16.bin`                 | A Previous Node, a Bundle Age, and a Hop Count Block, under CRC-16/X-25             |
| `bp7_anonymous.bin`                    | The null source and an empty payload                                                |
| `bp7_fragment.bin`                     | A fragment of nine octets, from offset 9 of a data unit of 100                      |
| `bp7_status_report.bin`                | A status report that says that `bp7_payload_crc32c.bin` was delivered               |
| `bp7_signed_and_encrypted.bin`         | The payload `01020304`, which its source signs and a gateway encrypts               |
| `rfc9173_example_3.bin`                | The third example of RFC 9173 Appendix A, whose blocks have no CRC                  |
| `bpsec_signed.bin`                     | The payload `01020304`, which its source signs with BIB-HMAC-SHA2                   |
| `bpsec_encrypted.bin`                  | The same payload, which its source encrypts with BCB-AES-GCM                        |
| `bpsec_signed_and_encrypted.bin`       | The signed payload, whose signature and payload a gateway encrypts                  |
| `bpsec_local_node.bin`                 | A bundle to the LocalNode, which takes no encryption and never leaves its node      |
| `frame_payload.bin`                    | The Frame of `fuzz/frame_der/seeds/frame_v0.bin`, in a bundle that this crate makes |
| `frame_signed_for_its_bundle.bin`      | A Frame that its source signs for the bundle of this crate that carries it          |
| `frame_signed_without_payload_crc.bin` | The same bundle, whose payload block has no CRC                                     |
| `frame_signed_for_another_bundle.bin`  | The same Frame in the next bundle of its source, whose payload block has no CRC     |
| `frame_signed_by_another_source.bin`   | The same Frame in a bundle of the relay of the target, whose payload has no CRC     |
