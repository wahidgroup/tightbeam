# Bundle Fuzz Seeds

Binary corpus for `fuzz_bundle`. Each file is one bundle of RFC 9171. The test suite reads each file but `rfc9173_example_3.bin`, whose octets a unit test holds.

`bp7-rs` 0.12.2 writes each file named `bp7_*`, and it reads `frame_payload.bin`.

| File                     | Bundle                                                                              |
| ------------------------ | ----------------------------------------------------------------------------------- |
| `bp7_payload_crc32c.bin` | A payload block alone, under CRC-32C                                                |
| `bp7_blocks_crc16.bin`   | A Previous Node, a Bundle Age, and a Hop Count Block, under CRC-16/X-25             |
| `bp7_anonymous.bin`      | The null source and an empty payload                                                |
| `bp7_fragment.bin`       | A fragment of nine octets, from offset 9 of a data unit of 100                      |
| `bp7_status_report.bin`  | A status report that says that `bp7_payload_crc32c.bin` was delivered               |
| `rfc9173_example_3.bin`  | The third example of RFC 9173 Appendix A, whose blocks have no CRC                  |
| `frame_payload.bin`      | The Frame of `fuzz/frame_der/seeds/frame_v0.bin`, in a bundle that this crate makes |
