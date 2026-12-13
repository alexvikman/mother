//! Questions about names, and their answers.

use crate::{packet::{be16, be32}, tls::clean};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, PartialEq)]
pub struct Message {
    pub id: u16,
    pub is_answer: bool,
    pub code: u8,
    pub kind: u16,
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

/// Reads a name and moves past it. Follows references, but not forever.
fn name(b: &[u8], at: &mut usize) -> Option<String> {
    let (mut parts, mut position, mut jumps) = (vec![], *at, 0);
    loop {
        let length = usize::from(*b.get(position)?);
        if length & 0xc0 == 0xc0 {
            if jumps == 0 {
                *at = position + 2;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            position = usize::from(be16(b, position)? & 0x3fff);
            continue;
        }
        if length == 0 {
            if jumps == 0 {
                *at = position + 1;
            }
            return Some(parts.join("."));
        }
        if length > 63 || parts.len() > 127 {
            return None;
        }
        parts.push(String::from_utf8_lossy(b.get(position + 1..position + 1 + length)?).into_owned());
        position += 1 + length;
    }
}

/// Moves past a name without reading it.
fn skip(b: &[u8], at: &mut usize) -> Option<()> {
    loop {
        let length = usize::from(*b.get(*at)?);
        match length {
            0 => *at += 1,
            1..=63 => {
                *at += 1 + length;
                continue;
            }
            0xc0.. => *at += 2,
            _ => return None,
        }
        return Some(());
    }
}

/// The number of a message, and whether it is an answer. Enough to tell if anyone asked, before reading the rest.
pub fn number(b: &[u8]) -> Option<(u16, bool)> {
    Some((be16(b, 0)?, be16(b, 2)? & 0x8000 != 0))
}

pub fn parse(b: &[u8]) -> Option<Message> {
    let flags = be16(b, 2)?;
    if be16(b, 4)? != 1 {
        return None;
    }
    let mut at = 12;
    let question = clean(&name(b, &mut at)?)?;
    let kind = be16(b, at)?;
    at += 4;
    let mut addresses = vec![];
    // An answer may be cut short. What came is still good.
    let mut read = || -> Option<()> {
        skip(b, &mut at)?;
        let (kind, length) = (be16(b, at)?, usize::from(be16(b, at + 8)?));
        be32(b, at + 4)?;
        let body = b.get(at + 10..at + 10 + length)?;
        match kind {
            1 => addresses.push(Ipv4Addr::from(<[u8; 4]>::try_from(body).ok()?).into()),
            28 => addresses.push(Ipv6Addr::from(<[u8; 16]>::try_from(body).ok()?).into()),
            _ => {}
        }
        at += 10 + length;
        Some(())
    };
    for _ in 0..be16(b, 6)?.min(64) {
        if read().is_none() {
            break;
        }
    }
    Some(Message { id: be16(b, 0)?, is_answer: flags & 0x8000 != 0, code: (flags & 15) as u8, kind, name: question, addresses })
}

/// What devices on the local network say that they are called, and the addresses that go with it.
pub fn announced(b: &[u8]) -> Vec<(String, IpAddr)> {
    let mut found = vec![];
    let mut read = || -> Option<()> {
        if be16(b, 2)? & 0x8000 == 0 {
            return None;
        }
        let mut at = 12;
        for _ in 0..be16(b, 4)?.min(64) {
            skip(b, &mut at)?;
            at += 4;
        }
        let count = u32::from(be16(b, 6)?) + u32::from(be16(b, 8)?) + u32::from(be16(b, 10)?);
        for _ in 0..count.min(64) {
            let mut start = at;
            skip(b, &mut at)?;
            let (kind, length) = (be16(b, at)?, usize::from(be16(b, at + 8)?));
            let body = b.get(at + 10..at + 10 + length)?;
            let address: Option<IpAddr> = match kind {
                1 => <[u8; 4]>::try_from(body).ok().map(|a| Ipv4Addr::from(a).into()),
                28 => <[u8; 16]>::try_from(body).ok().map(|a| Ipv6Addr::from(a).into()),
                _ => None,
            };
            if let Some(address) = address
                && let Some(name) = clean(&name(b, &mut start)?).filter(|n| n.ends_with(".local"))
            {
                found.push((name, address));
            }
            at += 10 + length;
        }
        Some(())
    };
    // What came before something odd is still good.
    let _ = read();
    found
}

/// What the kind of question is called.
pub fn kind_name(kind: u16) -> String {
    match kind {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        other => format!("TYPE{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::dns_answer;

    #[test]
    fn reads_an_answer_through_an_alias() {
        let b = dns_answer(7, "www.svt.se", 0, &["1.2.3.4".parse().unwrap(), "2a00::1".parse().unwrap()]);
        let m = parse(&b).unwrap();
        assert_eq!((m.id, m.is_answer, m.code, m.name.as_str()), (7, true, 0, "www.svt.se"));
        assert_eq!(m.addresses, ["1.2.3.4".parse::<IpAddr>().unwrap(), "2a00::1".parse().unwrap()]);
        for end in 0..b.len() {
            parse(&b[..end]);
        }
    }

    #[test]
    fn hears_what_devices_are_called() {
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 2];
        let mut add = |name: &[u8], kind: u8, body: &[u8]| {
            b.extend(name);
            b.extend([0, kind, 0x80, 1, 0, 0, 0, 120, 0, body.len() as u8]);
            b.extend(body);
        };
        add(b"\x07My-Mac2\x05local\0", 1, &[10, 0, 0, 7]);
        add(&[0xc0, 12], 16, b"whatever");
        add(&[0xc0, 12], 28, &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        add(b"\x04bank\x02se\0", 1, &[10, 0, 0, 7]);
        let name = "my-mac2.local".to_owned();
        assert_eq!(announced(&b), [(name.clone(), "10.0.0.7".parse().unwrap()), (name, "fe80::7".parse().unwrap())]);
        for end in 0..b.len() {
            announced(&b[..end]);
        }
        b[2] = 0; // A question
        assert!(announced(&b).is_empty());
    }

    #[test]
    fn survives_names_that_refer_to_themselves() {
        let mut b = vec![0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        b.extend([0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse(&b), None);
    }
}
