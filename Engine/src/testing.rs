//! Makes packets for tests, and runs those that cannot be run among others.

use std::net::IpAddr;

/// Runs an ignored test in a process of its own, as there is no way out of the sandbox.
#[cfg(test)]
pub fn alone(name: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", name, "--ignored", "--nocapture"]).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && text.contains("1 passed"), "{text}");
}

#[allow(dead_code)]
pub const ACK: u8 = 0x10;
#[allow(dead_code)]
pub const PUSH: u8 = 0x18;
#[allow(dead_code)]
pub const RESET: u8 = 0x14;
#[allow(dead_code)]
pub const FINISH: u8 = 0x11;

const A4: [u8; 4] = [10, 0, 0, 2];
const B4: [u8; 4] = [9, 9, 9, 9];

pub fn ip(v6: bool, protocol: u8, body: &[u8], back: bool) -> Vec<u8> {
    if v6 {
        let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
        (a[0], a[15], b[0], b[1], b[15]) = (0xfd, 2, 0x2a, 0, 9);
        let mut h = vec![0x60, 0, 0, 0];
        h.extend((body.len() as u16).to_be_bytes());
        h.extend([protocol, 64]);
        return [h, a.to_vec(), b.to_vec(), body.to_vec()].concat();
    }
    let mut h = vec![0x45, 0];
    h.extend((20 + body.len() as u16).to_be_bytes());
    h.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
    let (from, to) = if back { (B4, A4) } else { (A4, B4) };
    [h, from.to_vec(), to.to_vec(), body.to_vec()].concat()
}

fn tcp_body(from: u16, to: u16, sequence: u32, flags: u8, content: &[u8]) -> Vec<u8> {
    let mut b = [from.to_be_bytes(), to.to_be_bytes()].concat();
    b.extend(sequence.to_be_bytes());
    // With options, as real ones have.
    b.extend([0, 0, 0, 0, 0x80, flags, 255, 255, 0, 0, 0, 0, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 1]);
    b.extend(content);
    b
}

pub fn tcp(v6: bool, from: u16, to: u16, sequence: u32, flags: u8, content: &[u8]) -> Vec<u8> {
    ip(v6, 6, &tcp_body(from, to, sequence, flags, content), false)
}

/// A packet in the other direction of what `tcp` makes with the same ports.
pub fn tcp_back(local: u16, remote: u16, flags: u8) -> Vec<u8> {
    ip(false, 6, &tcp_body(remote, local, 1, flags, b""), true)
}

fn udp_body(from: u16, to: u16, content: &[u8]) -> Vec<u8> {
    let mut b = [from.to_be_bytes(), to.to_be_bytes(), (8 + content.len() as u16).to_be_bytes(), [0, 0]].concat();
    b.extend(content);
    b
}

pub fn udp(v6: bool, from: u16, to: u16, content: &[u8]) -> Vec<u8> {
    ip(v6, 17, &udp_body(from, to, content), false)
}

/// An answer to what `udp` sends with the same ports.
pub fn udp_back(local: u16, remote: u16, content: &[u8]) -> Vec<u8> {
    ip(false, 17, &udp_body(remote, local, content), true)
}

/// A ClientHello with `padding` bytes of other extensions before the name.
pub fn client_hello(name: &str, padding: usize) -> Vec<u8> {
    let mut e = vec![];
    if padding > 0 {
        e.extend([0, 51]);
        e.extend((padding as u16).to_be_bytes());
        e.extend(vec![7; padding]);
    }
    let n = name.len() as u16;
    e.extend([0, 0]);
    e.extend((n + 5).to_be_bytes());
    e.extend((n + 3).to_be_bytes());
    e.push(0);
    e.extend(n.to_be_bytes());
    e.extend(name.as_bytes());
    e.extend([0, 43, 0, 3, 2, 3, 4]);
    let mut m = vec![3, 3];
    m.extend([9; 32]);
    m.push(32);
    m.extend([8; 32]);
    m.extend([0, 4, 0x13, 1, 0x13, 2, 1, 0]);
    m.extend((e.len() as u16).to_be_bytes());
    m.extend(e);
    let mut r = vec![0x16, 3, 1];
    r.extend((m.len() as u16 + 4).to_be_bytes());
    r.extend([1, 0]);
    r.extend((m.len() as u16).to_be_bytes());
    r.extend(m);
    r
}

/// A ServerHello with these extensions.
pub fn server_hello(cipher: u16, random: &[u8], extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let e: Vec<u8> = extensions.iter().flat_map(|(kind, body)| [&kind.to_be_bytes()[..], &(body.len() as u16).to_be_bytes(), body].concat()).collect();
    let m = [&[3, 3][..], random, &[0], &cipher.to_be_bytes(), &[0], &(e.len() as u16).to_be_bytes(), &e].concat();
    let length = (m.len() as u16).to_be_bytes();
    [&[0x16, 3, 3][..], &(m.len() as u16 + 4).to_be_bytes(), &[2, 0], &length, &m].concat()
}

/// An answer where the name is an alias for another, as is usual.
pub fn dns_answer(id: u16, name: &str, code: u8, addresses: &[IpAddr]) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    b.extend([0x81, 0x80 | code, 0, 1]);
    b.extend((addresses.len() as u16 + if addresses.is_empty() { 0 } else { 1 }).to_be_bytes());
    b.extend([0, 0, 0, 0]);
    for part in name.split('.') {
        b.push(part.len() as u8);
        b.extend(part.as_bytes());
    }
    b.extend([0, 0, 1, 0, 1]);
    if !addresses.is_empty() {
        b.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, b'x', 0xc0, 12]);
    }
    for address in addresses {
        let (kind, bytes) = match address {
            IpAddr::V4(a) => (1, a.octets().to_vec()),
            IpAddr::V6(a) => (28, a.octets().to_vec()),
        };
        b.extend([0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 60, 0, bytes.len() as u8]);
        b.extend(bytes);
    }
    b
}
