# Envelope Fuzz Seeds

Binary corpus for `fuzz_envelope_der`. Each file is the DER of one `TransportEnvelope` over the V0 frame of `TestFrame`.

| File                    | Envelope                                                            |
| ----------------------- | ------------------------------------------------------------------- |
| `envelope_request.bin`  | A `Request` that carries the frame                                  |
| `envelope_response.bin` | A `Response` that carries the frame                                 |
| `envelope_refusal.bin`  | A `Response` of `Unauthenticated`, frameless                        |
| `envelope_mux_open.bin` | A `Mux` open that carries the frame, a route, and a hop budget of 3 |
