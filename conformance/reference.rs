//! Public key derivation, the DH result and contributory status from Rust Dalek.
use std::io::{self, Read};
use x25519_dalek::{PublicKey, StaticSecret};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 64, 0);
    for pair in data.chunks_exact(64) {
        let secret = StaticSecret::from(<[u8; 32]>::try_from(&pair[..32]).unwrap());
        let peer = PublicKey::from(<[u8; 32]>::try_from(&pair[32..]).unwrap());
        let public = PublicKey::from(&secret);
        let shared = secret.diffie_hellman(&peer);
        for byte in public.as_bytes().iter().chain(shared.as_bytes()) {
            print!("{byte} ");
        }
        println!("{}", u8::from(shared.was_contributory()));
    }
}
