//! E05 scale measurements (ignored by default): a group grown to N members by self-joins (each
//! join heals its path, as a real group's members do), with the service checks run on every commit.
//! Run: cargo test --release --test scale -- --ignored --nocapture

use std::time::Instant;

use coh_groups_mls::{server, Client, MODE_OPEN};

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn measure(n: usize) {
    let gid = format!("scale-{n}").into_bytes();
    let owner = Client::new(b"m0000").unwrap();
    owner.create_group(&gid, MODE_OPEN).unwrap();
    let mut info = owner.group_info(&gid).unwrap();
    // A second member who stays at every epoch (the "reader" on a phone).
    let reader = Client::new(b"m0001").unwrap();
    let (_, out) = reader.join_external(&info).unwrap();
    owner.receive(&gid, &out.commit).unwrap();
    info = out.group_info.unwrap();
    let (mut join_check, mut join_apply, mut join_make) = (0.0f64, 0.0f64, 0.0f64);
    for i in 2..n {
        let c = Client::new(format!("m{i:04}").as_bytes()).unwrap();
        let t = Instant::now();
        let (_, out) = c.join_external(&info).unwrap();
        join_make = join_make.max(ms(t));
        let next = out.group_info.unwrap();
        let t = Instant::now();
        server::check_commit(&info, &[], &out.commit, &next).unwrap();
        join_check = join_check.max(ms(t));
        let t = Instant::now();
        reader.receive(&gid, &out.commit).unwrap();
        join_apply = join_apply.max(ms(t));
        owner.receive(&gid, &out.commit).unwrap();
        info = next;
    }
    // A key update by the reader (healed tree), checked by the service and applied by the owner.
    let t = Instant::now();
    let up = reader.update(&gid).unwrap();
    let update_make = ms(t);
    let next = up.group_info.clone().unwrap();
    let t = Instant::now();
    server::check_commit(&info, &[], &up.commit, &next).unwrap();
    let update_check = ms(t);
    reader.confirm(&gid).unwrap();
    let t = Instant::now();
    owner.receive(&gid, &up.commit).unwrap();
    let update_apply = ms(t);
    // A message.
    let m = owner.send(&gid, &[b'x'; 200]).unwrap();
    let t = Instant::now();
    reader.receive(&gid, &m).unwrap();
    let open = ms(t);
    let state = reader.export_state().len();
    eprintln!(
        "{{\"members\":{n},\"group_info_bytes\":{},\"join_commit_make_ms_max\":{join_make:.1},\"join_check_ms_max\":{join_check:.1},\
\"join_apply_ms_max\":{join_apply:.1},\"update_commit_bytes\":{},\"update_make_ms\":{update_make:.1},\"update_check_ms\":{update_check:.1},\
\"update_apply_ms\":{update_apply:.1},\"message_bytes\":{},\"message_open_ms\":{open:.2},\"member_state_bytes\":{state}}}",
        next.len(),
        up.commit.len(),
        m.len()
    );
}

#[test]
#[ignore]
fn e05_scale_100_and_1000() {
    for n in [100, 1000] {
        measure(n);
    }
}
