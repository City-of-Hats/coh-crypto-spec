//! Deployment probe (E01-c2): run on the server as root with the issuer key. Issues a credential to
//! a throwaway local client (no account), then prints one anonymous request envelope for the given
//! path and payload, exactly as the app builds it. Sending it through the public URL checks that
//! the proxy keeps the path the presentation is bound to. Grants nothing beyond one request.
//! Usage: coh-groups-credential-probe <key file> <path> <payload json>
use coh_groups_credential::{Client, Issuer};
use sha2::{Digest, Sha256};

fn framed(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = label.to_vec();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: coh-groups-credential-probe <key file> <path> <payload json>");
        std::process::exit(2);
    }
    let issuer = Issuer::from_secret(&std::fs::read(&args[1]).expect("read key")).expect("key");
    let mut rng = rand::rng();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 60;
    let mut c = Client::from_pubkey_bytes(&issuer.pubkey_bytes()).unwrap();
    let (req, pending) = c.request_first(&mut rng).unwrap();
    c.finish_first(pending, &issuer.issue_first(&mut rng, &req, now, 0).unwrap()).unwrap();
    let rid: [u8; 16] = rand::random();
    let payload = args[3].as_bytes();
    let digest = Sha256::digest(payload);
    let ctx = framed(b"coh-gv2-anon/v1", &[b"POST", args[2].as_bytes(), &rid, &digest]);
    let pres = c.present(&mut rng, &ctx, now).unwrap();
    let esc = args[3].replace('\\', "\\\\").replace('"', "\\\"");
    println!("{{\"payload\":\"{}\",\"eligibility\":{{\"request\":\"{}\",\"presentation\":\"{}\"}}}}", esc, hex::encode(rid), hex::encode(pres));
}
