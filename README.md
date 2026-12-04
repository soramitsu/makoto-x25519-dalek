# X25519 for Makoto

This Apache-2.0 Kamotsu package implements the X25519 operations used by Iroha’s SoraNet handshake. `public_key` derives the public u-coordinate from a 32-byte secret. `agree` writes the 32-byte shared secret into a caller buffer and returns whether it is contributory. For a low-order peer the buffer contains zeros and the result is false.

The underlying [curve25519_dalek](https://github.com/soramitsu/makoto-curve25519-dalek) package performs the Montgomery ladder over its field arithmetic. It clamps the scalar, masks the high coordinate bit, accepts noncanonical field representatives and uses a fixed sequence of 255 steps with masked swaps. The caller owns key generation and erasure. The implementation has no independent side-channel review or release certificate.

With the two library checkouts in sibling directories, run:

```sh
kamotsu --package . test --native
python3 conformance/compare.py --kamotsu /absolute/path/to/kamotsu
```

The native comparison checks both public keys from the RFC 7748 exchange, the shared secret, scalar clamping and noncanonical coordinates. It also compares deterministic arbitrary encodings and contributory status byte for byte with Rust x25519-dalek 3.0.0. [Rust comparison](conformance/reference.rs)
