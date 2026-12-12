//! The readable beginning of an encrypted connection.

use crate::packet::{be16, be32};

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

/// Version and cipher that the server chose.
pub fn server_hello(records: &[u8]) -> Option<(u16, u16)> {
    let m = handshake(records)?.0;
    if m.first() != Some(&2) {
        return None;
    }
    let m = m.get(4..)?;
    let mut version = be16(m, 0)?;
    let at = 34 + 1 + usize::from(*m.get(34)?);
    let cipher = be16(m, at)?;
    // Newer versions call themselves 1.2 and tell the truth in an extension.
    let _ = extensions(m, at + 3, |kind, body| {
        if kind == 43 {
            version = be16(body, 0)?;
        }
        Some(())
    });
    Some((version, cipher))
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
    use crate::testing::client_hello as make;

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
        assert_eq!(server_hello(&r), Some((0x0304, 0x1302)));
        for end in 0..r.len() {
            server_hello(&r[..end]);
        }
    }
}
