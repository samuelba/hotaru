//! The binary started as its own ping helper speaks the line protocol of `hotaru_scan::icmp`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn the_ping_helper_answers_pings_and_ends_with_its_input() {
    let mut helper = Command::new(env!("CARGO_BIN_EXE_hotaru"))
        .arg("__ping-helper")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = helper.stdin.take().unwrap();
    let output = helper.stdout.take().unwrap();
    let (lines, received) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            let _ = lines.send(line);
        }
    });
    let next = || received.recv_timeout(Duration::from_secs(10)).unwrap();

    let ready = next();
    assert!(ready.starts_with("ready "), "{ready}");
    let pings_ipv4 = ready.starts_with("ready 1");
    // The middle one is out of place: IPv4 has no scope. It gets no answer.
    input.write_all(b"7 127.0.0.1 0 1000\n").unwrap();
    input.write_all(b"8 127.0.0.1 5 1000\n").unwrap();
    input.write_all(b"9 127.0.0.1 0 1000\n").unwrap();
    let answers: BTreeMap<String, String> = [next(), next()]
        .into_iter()
        .map(|answer| {
            let (id, rest) = answer.split_once(' ').unwrap();
            (id.to_owned(), rest.to_owned())
        })
        .collect();
    assert_eq!(answers.keys().collect::<Vec<_>>(), ["7", "9"]);
    for rest in answers.values() {
        let (rtt, _ttl) = rest.split_once(' ').unwrap();
        assert_eq!(rtt != "-", pings_ipv4, "{rest}");
    }

    drop(input);
    assert!(helper.wait().unwrap().success());
}
