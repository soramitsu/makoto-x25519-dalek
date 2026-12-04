"""Compare every byte and the contributory check with Rust x25519-dalek 3.0.0."""
import argparse
from hashlib import sha512
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
P = 2**255 - 19
ALICE = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
BOB = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
ALICE_PUBLIC = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
BOB_PUBLIC = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
SHARED = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")


def inputs():
    yield ALICE + BOB_PUBLIC
    yield BOB + ALICE_PUBLIC
    for coordinate in [0, 1, 2, 9, P - 1, *range(P, P + 19)]:
        for high_bit in [0, 2**255]:
            yield ALICE + (coordinate + high_bit).to_bytes(32, "little")
    for first in range(8):
        for last in [0, 64, 128, 192]:
            scalar = bytearray(ALICE)
            scalar[0] = (scalar[0] & 248) | first
            scalar[31] = (scalar[31] & 63) | last
            yield bytes(scalar) + BOB_PUBLIC
    for index in range(80):
        yield sha512(b"Makoto X25519" + index.to_bytes(2, "little")).digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    pairs = list(inputs())
    data = b"".join(pairs)
    rust = subprocess.check_output(["cargo", "run", "--locked", "--quiet"], cwd=HERE, input=data)
    actual = subprocess.check_output([HERE / "target/debug/exchange_vectors"], input=data)
    def decode(raw):
        return [bytes(map(int, line.split())) for line in raw.splitlines()]
    native, expected = decode(actual), decode(rust)
    assert len(native) == len(expected) == len(pairs)
    for i, (value, reference) in enumerate(zip(native, expected)):
        assert len(value) == 65 and value == reference, f"Rust mismatch at input {i}"
    assert native[0] == ALICE_PUBLIC + SHARED + bytes([1])
    assert native[1] == BOB_PUBLIC + SHARED + bytes([1])
    assert native[2][32:] == bytes(33)
    print(f"{len(pairs)} exchanges matched public keys, shared secrets and contributory status.")


if __name__ == "__main__":
    main()
