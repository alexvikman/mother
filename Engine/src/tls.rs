//! The readable beginning of an encrypted connection.

use crate::packet::{be16, be32};
use sha2::{Digest, Sha256};

/// Where encryption begins with the first byte: web, mail, names, push notifications and what runs servers.
/// Only here is the end of a hello that did not fit in one packet looked for, as it looks like anything else.
pub const PORTS: [u16; 10] = [443, 465, 636, 853, 993, 995, 5223, 6443, 8443, 9443];

/// What the app asked for.
#[derive(Debug, PartialEq)]
pub enum Hello {
    /// The rest is in a later packet.
    Partial,
    Server(Option<String>),
    Other,
}

/// Reads handshake messages out of TLS records.
fn handshake(b: &[u8]) -> Option<(Vec<u8>, bool)> {
    let (mut message, mut at) = (vec![], 0);
    loop {
        if b.get(at) != Some(&0x16) {
            return Some((message, at >= b.len()));
        }
        let length = usize::from(be16(b, at + 3)?);
        let body = &b[(at + 5).min(b.len())..(at + 5 + length).min(b.len())];
        message.extend_from_slice(body);
        if body.len() < length {
            return Some((message, true));
        }
        at += 5 + length;
    }
}

/// Finds the name in a ClientHello sent over TCP.
pub fn client_hello(records: &[u8]) -> Hello {
    match handshake(records) {
        Some((message, true)) => client_hello_message(&message),
        Some((message, false)) if !message.is_empty() => client_hello_message(&message),
        None => Hello::Partial,
        _ => Hello::Other,
    }
}

/// Finds the name in the message itself, as QUIC sends it.
pub fn client_hello_message(m: &[u8]) -> Hello {
    match m.first() {
        None => return Hello::Partial,
        Some(1) => {}
        _ => return Hello::Other,
    }
    let Some(head) = be32(m, 0) else { return Hello::Partial };
    let length = (head & 0xff_ffff) as usize;
    if length > 64 * 1024 {
        return Hello::Other;
    }
    let is_whole = m.len() >= 4 + length;
    let m = &m[4..m.len().min(4 + length)];
    match name(m) {
        Some(found) => Hello::Server(found),
        None if is_whole => Hello::Server(None),
        None => Hello::Partial,
    }
}

/// `None` when the message ends before the name could be found.
fn name(m: &[u8]) -> Option<Option<String>> {
    let at = 2 + 32;
    let at = at + 1 + usize::from(*m.get(at)?);
    let at = at + 2 + usize::from(be16(m, at)?);
    let at = at + 1 + usize::from(*m.get(at)?);
    let mut found = None;
    extensions(m, at, |kind, body| {
        if kind == 0 && body.get(2) == Some(&0) {
            let length = usize::from(be16(body, 3)?);
            found = Some(std::str::from_utf8(body.get(5..5 + length)?).ok().and_then(clean));
        }
        Some(())
    })
    .or(found.is_some().then_some(()))?;
    Some(found.flatten())
}

/// Calls `each` for every extension that is complete. `None` when the list is cut short.
fn extensions(m: &[u8], at: usize, mut each: impl FnMut(u16, &[u8]) -> Option<()>) -> Option<()> {
    let end = at + 2 + usize::from(be16(m, at)?);
    let mut at = at + 2;
    while at + 4 <= end {
        let length = usize::from(be16(m, at + 2)?);
        each(be16(m, at)?, m.get(at + 4..at + 4 + length)?);
        at += 4 + length;
    }
    Some(())
}

/// Whether the app can do TLS 1.3. Its ciphers have numbers of their own, and come early in the message.
pub fn offers_newest(message: &[u8]) -> Option<bool> {
    let m = message.get(4..)?;
    let at = 35 + usize::from(*m.get(34)?);
    let ciphers = m.get(at + 2..at + 2 + usize::from(be16(m, at)?))?;
    Some(ciphers.as_chunks::<2>().0.iter().any(|c| c[0] == 0x13))
}

/// The same, from TCP.
pub fn offers_newest_in(records: &[u8]) -> Option<bool> {
    offers_newest(&handshake(records)?.0)
}

/// Computes a JA4 client fingerprint (`t13d1516h2_..._...`) from a complete ClientHello message.
pub fn ja4_message(m: &[u8], is_quic: bool) -> Option<String> {
    if m.first() != Some(&1) {
        return None;
    }
    let length = (be32(m, 0)? & 0xff_ffff) as usize;
    if length > 64 * 1024 || m.len() < 4 + length {
        return None;
    }
    let m = &m[4..4 + length];
    let mut version = be16(m, 0)?;
    let at = 34 + 1 + usize::from(*m.get(34)?);
    let cipher_len = usize::from(be16(m, at)?);
    let cipher_bytes = m.get(at + 2..at + 2 + cipher_len)?;
    let mut ciphers: Vec<u16> = cipher_bytes.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).filter(|c| !is_grease(*c)).collect();
    let at = at + 2 + cipher_len;
    let at = at + 1 + usize::from(*m.get(at)?);

    let mut has_sni = false;
    let mut alpn = String::from("00");
    let mut exts: Vec<u16> = vec![];
    let mut sigs: Vec<u16> = vec![];
    let mut total_exts = 0usize;
    let _ = extensions(m, at, |kind, body| {
        if is_grease(kind) {
            return Some(());
        }
        total_exts += 1;
        match kind {
            0 => {
                if body.get(2) == Some(&0)
                    && let Some(len) = be16(body, 3).map(usize::from)
                    && let Some(sni) = body.get(5..5 + len).and_then(|s| std::str::from_utf8(s).ok()).and_then(clean)
                    && sni.parse::<std::net::IpAddr>().is_err()
                {
                    has_sni = true;
                }
            }
            16 => {
                if let Some(len) = body.get(2).copied().map(usize::from)
                    && let Some(first) = body.get(3..3 + len)
                    && !first.is_empty()
                {
                    alpn = ja4_alpn(first);
                }
            }
            43 => {
                // Supported versions extension: highest non-GREASE version wins.
                if let Some(len) = body.first().copied().map(usize::from)
                    && let Some(list) = body.get(1..1 + len)
                    && let Some(best) = list.as_chunks::<2>().0.iter().map(|v| u16::from_be_bytes(*v)).filter(|v| !is_grease(*v)).max()
                {
                    version = best;
                }
                exts.push(kind);
            }
            13 => {
                if let Some(len) = be16(body, 0).map(usize::from)
                    && let Some(list) = body.get(2..2 + len)
                {
                    sigs.extend(list.as_chunks::<2>().0.iter().map(|v| u16::from_be_bytes(*v)).filter(|v| !is_grease(*v)));
                }
                exts.push(kind);
            }
            _ => exts.push(kind),
        }
        Some(())
    });

    let ver = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let part_a = format!("{}{}{}{:02}{:02}{}", if is_quic { 'q' } else { 't' }, ver, if has_sni { 'd' } else { 'i' }, ciphers.len().min(99), total_exts.min(99), alpn);
    ciphers.sort_unstable();
    let part_b = if ciphers.is_empty() { "000000000000".into() } else { ja4_hash(&hex_list(&ciphers)) };
    exts.sort_unstable();
    let part_c = if exts.is_empty() && sigs.is_empty() {
        "000000000000".into()
    } else if sigs.is_empty() {
        ja4_hash(&hex_list(&exts))
    } else {
        ja4_hash(&format!("{}_{}", hex_list(&exts), hex_list(&sigs)))
    };
    Some(format!("{part_a}_{part_b}_{part_c}"))
}

/// The same, from TCP TLS records.
pub fn ja4_in(records: &[u8]) -> Option<String> {
    ja4_message(&handshake(records)?.0, false)
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn ja4_alpn(first: &[u8]) -> String {
    let (a, b) = (first[0], first[first.len() - 1]);
    if a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric() {
        format!("{}{}", a as char, b as char)
    } else {
        format!("{:x}{:x}", a >> 4, b & 0x0f)
    }
}

fn hex_list(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",")
}

fn ja4_hash(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// What the server chose.
#[derive(Debug, Default, PartialEq)]
pub struct Choice {
    pub version: u16,
    pub cipher: u16,
    /// How the keys are agreed on. 0 when it does not say, as before TLS 1.3.
    pub group: u16,
    /// The server can do better, and says so in a way that cannot be changed along the way without being noticed.
    pub could_be_newer: bool,
    pub is_compressed: bool,
}

pub fn server_hello(records: &[u8]) -> Option<Choice> {
    server_hello_message(&handshake(records)?.0)
}

/// The message itself, as QUIC sends it. May be cut short, as only the beginning matters.
pub fn server_hello_message(m: &[u8]) -> Option<Choice> {
    if m.first() != Some(&2) {
        return None;
    }
    let m = m.get(4..)?;
    let at = 34 + 1 + usize::from(*m.get(34)?);
    let mut c = Choice { version: be16(m, 0)?, cipher: be16(m, at)?, is_compressed: m.get(at + 2).is_some_and(|how| *how != 0), ..Default::default() };
    c.could_be_newer = matches!(m.get(26..34), Some([b'D', b'O', b'W', b'N', b'G', b'R', b'D', 0 | 1]));
    let mut at = at + 5;
    while let (Some(kind), Some(length)) = (be16(m, at), be16(m, at + 2)) {
        match (kind, be16(m, at + 4)) {
            // Newer versions call themselves 1.2 and tell the truth here.
            (43, Some(version)) if length == 2 => c.version = version,
            (51, Some(group)) if length >= 2 => c.group = group,
            _ => {}
        }
        at += 4 + usize::from(length);
    }
    // A long key can have pushed the version into a later packet. These ciphers have only one.
    if c.cipher >> 8 == 0x13 && c.version == 0x0303 {
        c.version = 0x0304;
    }
    Some(c)
}

/// Why one side gave up, when that is said without encryption. Saying goodbye is not giving up.
pub fn alert(b: &[u8]) -> Option<u8> {
    match b {
        [0x15, 3, 0..=4, 0, 2, 2, code, ..] if !matches!(code, 0 | 90 | 100) => Some(*code),
        _ => None,
    }
}

/// A name fit to show: lower case, and only characters that names are made of.
pub fn clean(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let fits = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    (!name.is_empty() && name.len() <= 253 && name.chars().all(fits)).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{client_hello as make, server_hello as make_answer};

    #[test]
    fn finds_the_name() {
        assert_eq!(client_hello(&make("Www.Example.com", 0)), Hello::Server(Some("www.example.com".into())));
        assert_eq!(client_hello(&make("a.se", 1800)), Hello::Server(Some("a.se".into())));
    }

    #[test]
    fn waits_for_the_rest() {
        let whole = make("example.com", 1800);
        assert_eq!(client_hello(&whole[..1400]), Hello::Partial);
        for end in 0..whole.len() {
            // Never panics, and never invents anything.
            match client_hello(&whole[..end]) {
                Hello::Server(Some(name)) => assert_eq!(name, "example.com"),
                Hello::Server(None) => panic!("gave up at {end}"),
                _ => {}
            }
        }
    }

    #[test]
    fn refuses_strange_names() {
        assert_eq!(client_hello(&make("a\tb", 0)), Hello::Server(None));
        assert_eq!(clean("xn--rksmrgs-5wao1o.se."), Some("xn--rksmrgs-5wao1o.se".into()));
        assert_eq!(clean("."), None);
    }

    #[test]
    fn reads_the_servers_choice() {
        let mut m = vec![3, 3];
        m.extend([7; 32]);
        m.push(0);
        m.extend([0x13, 0x02, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let mut r = vec![0x16, 3, 3, 0, (m.len() + 4) as u8, 2, 0, 0, m.len() as u8];
        r.extend(&m);
        assert_eq!(server_hello(&r), Some(Choice { version: 0x0304, cipher: 0x1302, ..Default::default() }));
        for end in 0..r.len() {
            server_hello(&r[..end]);
        }
    }

    #[test]
    fn reads_how_keys_are_agreed_on() {
        // A key safe from quantum computers is long, and comes before the version here.
        let whole = make_answer(0x1301, &[7; 32], &[(51, &[&[0x11, 0xec, 4, 0x60][..], &[9; 1120]].concat()), (43, &[3, 4])]);
        let expected = Some(Choice { version: 0x0304, cipher: 0x1301, group: 0x11ec, ..Default::default() });
        assert_eq!(server_hello(&whole), expected);
        assert_eq!(server_hello(&whole[..600]), expected);
        for end in 0..whole.len() {
            server_hello(&whole[..end]);
        }
    }

    #[test]
    fn notices_a_server_that_can_do_better() {
        let random = [&[7; 24][..], b"DOWNGRD\x01"].concat();
        let c = server_hello(&make_answer(0xc02f, &random, &[])).unwrap();
        assert!(c.could_be_newer && !c.is_compressed && c.version == 0x0303 && c.group == 0);
        assert!(!server_hello(&make_answer(0xc02f, &[7; 32], &[])).unwrap().could_be_newer);
    }

    #[test]
    fn knows_what_the_app_can_do() {
        let mut hello = make("a.se", 0);
        assert_eq!(offers_newest_in(&hello), Some(true));
        assert_eq!(offers_newest_in(&hello[..60]), None);
        let at = hello.windows(6).position(|w| w == [0, 4, 0x13, 1, 0x13, 2]).unwrap();
        (hello[at + 2], hello[at + 4]) = (0xc0, 0xc0);
        assert_eq!(offers_newest_in(&hello), Some(false));
        for end in 0..hello.len() {
            offers_newest(&hello[..end]);
        }
    }

    #[test]
    fn reads_why_it_failed() {
        assert_eq!(alert(&[0x15, 3, 3, 0, 2, 2, 48]), Some(48));
        // Goodbye, something to think about, and one that is encrypted
        for other in [&[0x15, 3, 3, 0, 2, 2, 0][..], &[0x15, 3, 3, 0, 2, 1, 112], &[0x15, 3, 3, 0, 26, 2, 48], &[0x15, 3, 3, 0, 2, 2], &[]] {
            assert_eq!(alert(other), None);
        }
    }

    #[test]
    fn fingerprints_client_hello() {
        let fp = ja4_in(&make("example.com", 0)).unwrap();
        let parts: Vec<_> = fp.split('_').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts[0].starts_with("t13d02"));
        assert_eq!(parts[1].len(), 12);
        assert_eq!(parts[2].len(), 12);
        // Same ciphers and extensions for another domain produce the exact same fingerprint.
        assert_eq!(ja4_in(&make("other.org", 0)).as_deref(), Some(fp.as_str()));
        // An IP literal in SNI marks the fingerprint with 'i' instead of 'd'.
        assert!(ja4_in(&make("1.2.3.4", 0)).unwrap().starts_with("t13i"));
        // Partial hello returns None and never panics.
        let whole = make("example.com", 0);
        for end in 0..whole.len() {
            assert_eq!(ja4_in(&whole[..end]), None);
        }
    }
}
