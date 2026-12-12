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
        name(b, &mut at)?;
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
    fn survives_names_that_refer_to_themselves() {
        let mut b = vec![0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        b.extend([0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse(&b), None);
    }
}
