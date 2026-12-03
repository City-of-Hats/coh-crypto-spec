//! Creates a new issuer secret key file (E01-c1), or with `--permit` an ownership permit key file
//! (E01-f). Run on the server that will hold it; refuses to overwrite. Prints only the public key
//! (hex) and its SHA-256, which the app build pins.
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use coh_groups_credential::{Issuer, PermitIssuer};
use sha2::{Digest, Sha256};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (permit, path) = match args.as_slice() {
        [_, flag, p] if flag == "--permit" => (true, p.clone()),
        [_, p] => (false, p.clone()),
        _ => panic!("usage: coh-groups-credential-keygen [--permit] <new key file>"),
    };
    let (secret, public) = if permit {
        let k = PermitIssuer::generate(&mut rand::rng());
        (k.export_secret(), k.pubkey_bytes())
    } else {
        let k = Issuer::generate(&mut rand::rng());
        (k.export_secret(), k.pubkey_bytes())
    };
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).expect("create key file (must not exist)");
    f.write_all(&secret).expect("write key");
    f.sync_all().expect("sync key");
    println!("public {}", hex::encode(&public));
    println!("public_sha256 {}", hex::encode(Sha256::digest(&public)));
}
