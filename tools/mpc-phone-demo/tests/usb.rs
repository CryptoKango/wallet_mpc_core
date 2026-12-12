//! Both endpoints use separate directories; the network path carries both SDK phases.
#![cfg(unix)]

use mpc_phone_demo::usb;
use std::{
    fs,
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn root() -> Scratch {
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cndt-usb-test-{}-{at}-{id}", std::process::id()));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    Scratch(path)
}
fn bounded(s: TcpStream) -> TcpStream {
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
    s
}
#[test]
fn six_profiles_have_matching_public_results_over_usb_stream() {
    for id in 1..=6 {
        let a = root();
        let b = root();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::scope(|t| {
            let hw =
                t.spawn(|| usb::hardware(&bounded(listener.accept().unwrap().0), &a.0, 12345678));
            let phone = usb::phone(
                &bounded(TcpStream::connect(addr).unwrap()),
                &b.0,
                usb::profile(id).unwrap(),
                12345678,
            );
            let h = hw.join().unwrap();
            assert_eq!(h.unwrap(), phone.unwrap());
        });
        assert!(a.0.join("hardware/group.v1").exists() && !a.0.join("phone").exists());
        assert!(b.0.join("phone/group.v1").exists() && !b.0.join("hardware").exists());
    }
}
#[test]
fn wrong_code_stops_before_creating_either_share() {
    let a = root();
    let b = root();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::scope(|t| {
        let hw = t.spawn(|| usb::hardware(&bounded(listener.accept().unwrap().0), &a.0, 11111111));
        assert!(
            usb::phone(
                &bounded(TcpStream::connect(addr).unwrap()),
                &b.0,
                usb::profile(5).unwrap(),
                22222222
            )
            .is_err()
        );
        assert!(hw.join().unwrap().is_err());
    });
    assert!(
        fs::read_dir(&a.0).unwrap().next().is_none()
            && fs::read_dir(&b.0).unwrap().next().is_none()
    );
}

#[test]
fn one_pairing_activates_all_six_isolated_groups_on_both_endpoints() {
    let a = root();
    let b = root();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::scope(|t| {
        let hw = t.spawn(|| usb::hardware(&bounded(listener.accept().unwrap().0), &a.0, 12345678));
        let phone = usb::phone_request(
            &bounded(TcpStream::connect(addr).unwrap()),
            &b.0,
            0,
            12345678,
        )
        .unwrap();
        assert_eq!(hw.join().unwrap().unwrap(), phone);
        let rows = phone.as_array().unwrap();
        assert_eq!(rows.len(), 6);
        let mut keys = std::collections::HashSet::new();
        for (i, row) in rows.iter().enumerate() {
            let id = i + 1;
            assert_eq!(row["profile"].as_u64(), Some(id as u64));
            assert!(keys.insert(row["publicKey"].as_str().unwrap()));
            assert!(
                a.0.join(format!("profile-{id}/hardware/group.v1"))
                    .is_file()
            );
            assert!(b.0.join(format!("profile-{id}/phone/group.v1")).is_file());
        }
    });
}
