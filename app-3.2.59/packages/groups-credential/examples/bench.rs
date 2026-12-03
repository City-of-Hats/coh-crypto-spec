//! Average time per operation (N runs) and sizes, as one JSON line. Client and issuer run in the
//! same process here; on a device only the client side matters (request_first/renew, present).
use coh_groups_credential::*;
use std::time::Instant;

fn main() {
    let n: u32 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(50);
    let now = 29_400_000u64;
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let mut c = Client::new(issuer.pubkey().clone());
    let us = |d: std::time::Duration| d.as_secs_f64() * 1e6 / n as f64;

    let (mut t_req1, mut t_iss1, mut t_fin1) = (0.0, 0.0, 0.0);
    for _ in 0..n {
        let mut x = Client::new(issuer.pubkey().clone());
        let t = Instant::now(); let (req, p) = x.request_first(&mut rng).unwrap(); t_req1 += us(t.elapsed());
        let t = Instant::now(); let rep = issuer.issue_first(&mut rng, &req, now, 0).unwrap(); t_iss1 += us(t.elapsed());
        let t = Instant::now(); x.finish_first(p, &rep).unwrap(); t_fin1 += us(t.elapsed());
        c = x;
    }
    let (mut t_reqr, mut t_issr, mut t_finr, mut renew_req_len) = (0.0, 0.0, 0.0, 0);
    for _ in 0..n {
        let t = Instant::now(); let (req, p) = c.request_renew(&mut rng).unwrap(); t_reqr += us(t.elapsed());
        renew_req_len = req.len();
        let t = Instant::now(); let rep = issuer.renew(&mut rng, &req, now, 0).unwrap(); t_issr += us(t.elapsed());
        let t = Instant::now(); c.finish_renew(p, &rep).unwrap(); t_finr += us(t.elapsed());
    }
    let (mut t_p, mut t_v, mut p_len) = (0.0, 0.0, 0);
    for _ in 0..n {
        let t = Instant::now(); let p = c.present(&mut rng, b"ctx", now).unwrap(); t_p += us(t.elapsed());
        p_len = p.len();
        let t = Instant::now(); issuer.verify(&mut rng, b"ctx", now, &p).unwrap(); t_v += us(t.elapsed());
    }
    let (mut t_pn, mut t_vn, mut pn_len) = (0.0, 0.0, 0);
    for _ in 0..n {
        let t = Instant::now(); let p = c.present_with_nym(&mut rng, b"ctx", b"group", now).unwrap(); t_pn += us(t.elapsed());
        pn_len = p.len();
        let t = Instant::now(); issuer.verify_with_nym(&mut rng, b"ctx", b"group", now, &p).unwrap(); t_vn += us(t.elapsed());
    }
    println!("{{\"runs\":{n},\"us\":{{\"client_request_first\":{t_req1:.0},\"issuer_issue_first\":{t_iss1:.0},\"client_finish_first\":{t_fin1:.0},\"client_request_renew\":{t_reqr:.0},\"issuer_renew\":{t_issr:.0},\"client_finish_renew\":{t_finr:.0},\"client_present\":{t_p:.0},\"issuer_verify\":{t_v:.0},\"client_present_nym\":{t_pn:.0},\"issuer_verify_nym\":{t_vn:.0}}},\"bytes\":{{\"renew_request\":{renew_req_len},\"presentation\":{p_len},\"presentation_nym\":{pn_len}}}}}");
}
