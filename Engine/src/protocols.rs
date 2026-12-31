//! Tells protocols apart by what is said, not by port. Says whether there was a password, never which.

use crate::packet::{Transport, be16, be32};
use std::net::{IpAddr, SocketAddr};

/// The algorithms one end of an SSH connection offers, best first.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Offer {
    exchange: Vec<String>,
    key: Vec<String>,
    cipher: Vec<String>,
    mac: Vec<String>,
}

/// What an SSH connection ended up with.
#[derive(Debug, PartialEq)]
pub struct Agreement {
    pub cipher: String,
    /// Those that should not be used any more.
    pub weak: Vec<String>,
}

/// The version in a greeting such as `SSH-2.0-OpenSSH_9.9`, and what comes after the greeting.
pub fn ssh_greeting(b: &[u8]) -> Option<(&str, &[u8])> {
    let rest = b.strip_prefix(b"SSH-")?;
    let version = std::str::from_utf8(rest.split(|&c| c == b'-').next()?).ok()?;
    let fits = !version.is_empty() && version.len() <= 5 && version.bytes().all(|c| c.is_ascii_digit() || c == b'.');
    let end = b.iter().position(|&c| c == b'\n').map_or(b.len(), |i| i + 1);
    fits.then_some((version, &b[end..]))
}

/// Reads the message that begins the key exchange. The lists wanted are in its beginning, so it may be cut short.
pub fn ssh_offer(b: &[u8]) -> Option<Offer> {
    let length = be32(b, 0)?;
    if !(40..=35_000).contains(&length) || b.get(5) != Some(&20) {
        return None;
    }
    let mut at = 6 + 16;
    let mut list = || -> Option<Vec<String>> {
        let length = be32(b, at)? as usize;
        let text = std::str::from_utf8(b.get(at + 4..at.checked_add(4)?.checked_add(length)?)?).ok()?;
        at += 4 + length;
        let fits = |name: &&str| name.len() <= 64 && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.@".contains(&c));
        Some(text.split(',').filter(|n| !n.is_empty()).filter(fits).take(64).map(str::to_owned).collect())
    };
    let (exchange, key, cipher, _) = (list()?, list()?, list()?, list());
    Some(Offer { exchange, key, cipher, mac: list().unwrap_or_default() })
}

/// The first that the client wants and the server has.
pub fn ssh_agreement(client: &Offer, server: &Offer) -> Option<Agreement> {
    let pick = |a: &[String], b: &[String]| a.iter().find(|n| b.contains(n)).cloned();
    let cipher = pick(&client.cipher, &server.cipher)?;
    let mut weak = vec![];
    if let Some(name) = pick(&client.exchange, &server.exchange).filter(|n| n.ends_with("-sha1")) {
        weak.push(name);
    }
    // ssh-rsa is the old kind with SHA-1. RSA keys are fine with the newer ones.
    if let Some(name) = pick(&client.key, &server.key).filter(|n| n == "ssh-rsa" || n == "ssh-dss") {
        weak.push(name);
    }
    if cipher.contains("-cbc") || cipher.starts_with("arcfour") || cipher == "none" {
        weak.push(cipher.clone());
    }
    // These ciphers protect against changes by themselves.
    if !cipher.contains("gcm") && !cipher.contains("poly1305") {
        weak.extend(pick(&client.mac, &server.mac).filter(|n| n.contains("md5") || n.contains("sha1-96") || n == "none"));
    }
    // Terrapin: someone in between can remove the first messages, unless both ends have the remedy.
    let has = |offer: &Offer, name: &str| offer.exchange.iter().any(|n| n == name);
    let is_strict = has(client, "kex-strict-c-v00@openssh.com") && has(server, "kex-strict-s-v00@openssh.com");
    let is_separate = cipher.contains("-cbc") && pick(&client.mac, &server.mac).is_some_and(|n| n.contains("-etm"));
    if !is_strict && (cipher.starts_with("chacha20-poly1305") || is_separate) {
        weak.push("terrapin".into());
    }
    Some(Agreement { cipher, weak })
}

pub fn is_mysql_greeting(b: &[u8]) -> bool {
    // Length from the lowest byte, number 0, version 10 and then the version of the server.
    let length = usize::from(b.first().copied().unwrap_or(0)) | usize::from(b.get(1).copied().unwrap_or(0)) << 8;
    let version = b.get(5..).map(|v| &v[..v.iter().position(|&c| c == 0).unwrap_or(0)]);
    b.get(2..5) == Some(&[0, 0, 10]) && length + 4 == b.len()
        && version.is_some_and(|v| v.first().is_some_and(u8::is_ascii_digit) && v.iter().all(u8::is_ascii_graphic))
}

/// An app that says hello to PostgreSQL, or asks for encryption first.
pub fn is_postgres_start(b: &[u8]) -> bool {
    let Some(length) = be32(b, 0) else { return false };
    match be32(b, 4) {
        Some(0x0003_0000) => length as usize == b.len() && (b[8..].starts_with(b"user\0") || b[8..].windows(6).any(|w| w == b"\0user\0")),
        Some(0x04d2_162f) => length == 8 && b.len() == 8,
        _ => false,
    }
}

/// PostgreSQL asks for the password as it is.
pub fn postgres_wants_password(b: &[u8]) -> bool {
    b.starts_with(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3])
}

/// Whether a command to Redis has a password in it. `None` if it is something else.
pub fn redis_command(b: &[u8]) -> Option<bool> {
    let mut lines = b.split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let number = |l: &[u8]| std::str::from_utf8(l).ok()?.parse::<usize>().ok();
    let count = number(lines.next()?.strip_prefix(b"*")?)?;
    let mut words = vec![];
    for _ in 0..count.min(4) {
        let Some(length) = lines.next().and_then(|l| number(l.strip_prefix(b"$")?)) else { break };
        let Some(word) = lines.next().filter(|w| w.len() == length) else { break };
        words.push(word.to_ascii_uppercase());
    }
    match words.first()?.as_slice() {
        b"AUTH" => Some(count >= 2),
        b"HELLO" => Some(words.get(2).is_some_and(|w| w == b"AUTH")),
        b"CLIENT" | b"PING" | b"SELECT" => Some(false),
        _ => None,
    }
}

/// Whether the first message to an MQTT server has a password in it. `None` if it is something else.
pub fn mqtt_connect(b: &[u8]) -> Option<bool> {
    if b.first() != Some(&0x10) {
        return None;
    }
    let start = 2 + b.iter().skip(1).take(3).take_while(|&&c| c & 0x80 != 0).count();
    let length = usize::from(be16(b, start)?);
    let name = b.get(start + 2..start + 2 + length)?;
    let flags = b.get(start + 2 + length + 1)?;
    (name == b"MQTT" || name == b"MQIsdp").then_some(flags & 0x40 != 0)
}

pub const HTTP_METHODS: [&[u8; 4]; 8] = [b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"PATC", b"OPTI", b"CONN"];

/// Whether a TCP payload begins with a valid HTTP request line method.
pub fn is_http_request(b: &[u8]) -> bool {
    const FULL: [&[u8]; 8] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"PATCH ", b"OPTIONS ", b"CONNECT "];
    FULL.iter().any(|m| b.starts_with(m))
}

fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Whether an HTTP request body (form-encoded or JSON) contains a plaintext password field.
pub fn body_has_password(raw_body: &[u8]) -> bool {
    if raw_body.is_empty() {
        return false;
    }
    let body = raw_body[..raw_body.len().min(4096)].to_ascii_lowercase();
    const FIELDS: [&[u8]; 4] = [b"password", b"passwd", b"pwd", b"pass"];
    let form = body.split(|&c| c == b'&').any(|part| FIELDS.iter().any(|f| part.strip_prefix(*f).is_some_and(|v| v.len() > 1 && v[0] == b'=')));
    let json = [b"\"password\"".as_slice(), b"\"passwd\"", b"\"pwd\""].iter().any(|key| {
        body.windows(key.len()).enumerate().any(|(i, w)| {
            w == *key && body[i + key.len()..].iter().find(|&&c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n')) == Some(&b':')
        })
    });
    form || json
}

/// Whether a web request has a password in it: in the header made for that, or in a form.
pub fn http_has_password(b: &[u8]) -> bool {
    let end = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(b.len());
    if b[..end].split(|&c| c == b'\n').any(|line| {
        starts_with_ignore_ascii_case(line, b"authorization: basic ")
            || starts_with_ignore_ascii_case(line, b"proxy-authorization: basic ")
    }) {
        return true;
    }
    let Some(raw_body) = b.get(end + 4..) else { return false };
    body_has_password(raw_body)
}

/// The number of a web answer that tells of something wrong.
pub fn http_error(b: &[u8]) -> Option<u16> {
    let code = b.strip_prefix(b"HTTP/1.")?.get(1..5)?;
    let number = std::str::from_utf8(code.strip_prefix(b" ")?).ok()?.parse().ok()?;
    (400..600).contains(&number).then_some(number)
}

#[derive(Debug, PartialEq)]
pub enum Line {
    Password(&'static str),
    /// A stranger's way of saying hello, where the password that follows is no secret.
    Anonymous,
    Other,
}

/// What an app says to a server for files or mail. Nothing can be read once the connection is encrypted.
pub fn text_line(port: u16, b: &[u8]) -> Line {
    if b.is_empty() {
        return Line::Other;
    }
    let text = b[..b.len().min(64)].to_ascii_uppercase();
    let second = text.split(|&c| c == b' ').nth(1).unwrap_or(&[]);
    match port {
        21 if text.starts_with(b"USER ANONYMOUS") || text.starts_with(b"USER FTP\r") => Line::Anonymous,
        21 if text.starts_with(b"PASS ") => Line::Password("FTP"),
        110 if text.starts_with(b"PASS ") || text.starts_with(b"AUTH PLAIN") => Line::Password("POP3"),
        143 if second == b"LOGIN" || second == b"AUTHENTICATE" && text.windows(6).any(|w| w == b" PLAIN") => Line::Password("IMAP"),
        25 | 587 if text.starts_with(b"AUTH PLAIN") || text.starts_with(b"AUTH LOGIN") => Line::Password("SMTP"),
        // On non-standard ports (e.g. FTP on 2121 or SMTP on 2525), require a line terminator to avoid binary false matches.
        _ if b[..b.len().min(256)].contains(&b'\n') => {
            if text.starts_with(b"USER ANONYMOUS") || text.starts_with(b"USER FTP\r") {
                Line::Anonymous
            } else if text.starts_with(b"PASS ") && b.len() > 6 {
                Line::Password("FTP")
            } else if text.starts_with(b"AUTH PLAIN") || text.starts_with(b"AUTH LOGIN") {
                Line::Password("SMTP")
            } else {
                Line::Other
            }
        }
        _ => Line::Other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Vpn {
    WireGuard,
    OpenVpn,
}

impl Vpn {
    pub fn name(self) -> &'static str {
        match self {
            Vpn::WireGuard => "wireguard",
            Vpn::OpenVpn => "openvpn",
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Step {
    Asks(Vpn),
    Answers(Vpn),
}

/// The first packets of a tunnel. `known` says that the port is the usual one for OpenVPN, as some of its packets look like any other.
pub fn tunnel(b: &[u8], known: bool) -> Option<Step> {
    match (b.get(..4)?, b.len()) {
        ([1, 0, 0, 0], 148) => return Some(Step::Asks(Vpn::WireGuard)),
        ([2, 0, 0, 0], 92) => return Some(Step::Answers(Vpn::WireGuard)),
        _ => {}
    }
    match b[0] {
        // It can be signed in different ways, and ends with zeros unless it is encrypted too.
        0x38 if matches!(b.len(), 14 | 42 | 54 | 86) && (known || b.ends_with(&[0; 5])) => Some(Step::Asks(Vpn::OpenVpn)),
        0x40 if (26..=160).contains(&b.len()) => Some(Step::Answers(Vpn::OpenVpn)),
        _ => None,
    }
}

/// Why something that was sent did not arrive, and from and to where it was sent.
#[derive(Debug, PartialEq)]
pub struct Undelivered {
    pub reason: &'static str,
    pub transport: Transport,
    pub from: SocketAddr,
    pub to: SocketAddr,
}

/// Reads an ICMP message. It has the beginning of the packet it is about in it, which is enough for addresses and ports.
pub fn undelivered(b: &[u8]) -> Option<Undelivered> {
    let is_v6 = match (b.first()? >> 4, b.get(9)?, b[6]) {
        (4, 1, _) => false,
        (6, _, 58) => true,
        _ => return None,
    };
    let message = if is_v6 {
        b.get(40..)?
    } else {
        let header = usize::from(b[0] & 15) * 4;
        if header < 20 {
            return None;
        }
        b.get(header..)?
    };
    let reason = match (is_v6, message.first()?, message.get(1)?) {
        (false, 3, 0 | 6) | (true, 1, 0) => "network",
        (false, 3, 1 | 7) | (true, 1, 3) => "host",
        (false, 3, 3) | (true, 1, 4) => "port",
        (false, 3, 9 | 10 | 13) | (true, 1, 1 | 5 | 6) => "refused",
        (false, 11, 0) | (true, 3, 0) => "lost",
        // Such as that a packet was too large, which is part of finding the right size.
        _ => return None,
    };
    let sent = message.get(8..)?;
    let (protocol, from, to, ports): (u8, IpAddr, IpAddr, &[u8]) = if is_v6 {
        let ip = |at: usize| Some(IpAddr::from(<[u8; 16]>::try_from(sent.get(at..at + 16)?).ok()?));
        (*sent.get(6)?, ip(8)?, ip(24)?, sent.get(40..)?)
    } else {
        let header = usize::from(*sent.first()? & 15) * 4;
        if header < 20 {
            return None;
        }
        let ip = |at: usize| Some(IpAddr::from(<[u8; 4]>::try_from(sent.get(at..at + 4)?).ok()?));
        (*sent.get(9)?, ip(12)?, ip(16)?, sent.get(header..)?)
    };
    let transport = match protocol {
        6 => Transport::Tcp,
        17 => Transport::Udp,
        _ => return None,
    };
    Some(Undelivered { reason, transport, from: SocketAddr::new(from, be16(ports, 0)?), to: SocketAddr::new(to, be16(ports, 2)?) })
}

/// The device that an ARP packet says has an address.
pub fn arp(b: &[u8]) -> Option<([u8; 4], [u8; 6])> {
    // For Ethernet and IPv4
    if b.get(..6)? != [0, 1, 8, 0, 6, 4] {
        return None;
    }
    let (device, address): ([u8; 6], [u8; 4]) = (b.get(8..14)?.try_into().ok()?, b.get(14..18)?.try_into().ok()?);
    // Without an address it only asks whether one is free.
    (address != [0; 4] && device != [0; 6] && device[0] & 1 == 0).then_some((address, device))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn ssh_packet(lists: [&str; 6]) -> Vec<u8> {
        let mut body = vec![4, 20];
        body.extend([9; 16]);
        for list in lists.iter().chain(&["none", "none", "", ""]) {
            body.extend((list.len() as u32).to_be_bytes());
            body.extend(list.as_bytes());
        }
        body.extend([0; 9]);
        [(body.len() as u32).to_be_bytes().to_vec(), body].concat()
    }

    fn offer(exchange: &str, key: &str, cipher: &str, mac: &str) -> Offer {
        ssh_offer(&ssh_packet([exchange, key, cipher, cipher, mac, mac])).unwrap()
    }

    #[test]
    fn finds_old_ssh() {
        let modern = offer("curve25519-sha256,diffie-hellman-group14-sha1", "ssh-ed25519,ssh-rsa", "chacha20-poly1305@openssh.com,aes128-cbc", "hmac-sha2-256,hmac-md5");
        let old = offer("diffie-hellman-group14-sha1", "ssh-rsa", "aes128-cbc,3des-cbc", "hmac-md5");
        assert_eq!(ssh_agreement(&modern, &modern), Some(Agreement { cipher: "chacha20-poly1305@openssh.com".into(), weak: vec!["terrapin".into()] }));
        let with = |name: &str, cipher: &str, mac: &str| offer(&format!("curve25519-sha256,{name}"), "ssh-ed25519", cipher, mac);
        let weak = |client: &str, server: &str, cipher: &str, mac: &str| ssh_agreement(&with(client, cipher, mac), &with(server, cipher, mac)).unwrap().weak;
        let (c, s, chacha) = ("kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com", "chacha20-poly1305@openssh.com");
        assert!(weak(c, s, chacha, "hmac-sha2-256").is_empty() && weak("x", "x", "aes128-ctr", "hmac-sha2-256-etm@openssh.com").is_empty());
        assert_eq!(weak(c, "x", chacha, "hmac-sha2-256"), ["terrapin"]);
        assert_eq!(weak("x", s, "aes128-cbc", "hmac-sha2-256-etm@openssh.com"), ["aes128-cbc", "terrapin"]);
        assert_eq!(ssh_agreement(&modern, &old).unwrap().weak, ["diffie-hellman-group14-sha1", "ssh-rsa", "aes128-cbc", "hmac-md5"]);
        assert_eq!(ssh_agreement(&offer("a", "b", "c", "d"), &old), None);
        assert_eq!(ssh_greeting(b"SSH-2.0-OpenSSH_9.9\r\nrest"), Some(("2.0", b"rest".as_slice())));
        assert_eq!(ssh_greeting(b"SSH-2.0-cut"), Some(("2.0", b"".as_slice())));
        assert_eq!(ssh_greeting(b"SSH-\xff\xff-"), None);
        // The end of the message is not needed.
        let whole = ssh_packet(["a", "b", "c", "c", "d", "d"]);
        assert_eq!(ssh_offer(&whole[..40]).unwrap().cipher, ["c"]);
    }

    #[test]
    fn knows_databases_and_brokers() {
        let greeting = [&[0x0f, 0, 0, 0, 10][..], b"8.4.0\0", &[1; 8]].concat();
        assert!(is_mysql_greeting(&greeting) && !is_mysql_greeting(&greeting[..12]) && !is_mysql_greeting(&[]));
        assert!(is_postgres_start(&[0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f]));
        let start = [&[0, 0, 0, 16, 0, 3, 0, 0][..], b"user\0me\0"].concat();
        assert!(is_postgres_start(&start) && !is_postgres_start(&start[..8]) && !is_postgres_start(&[]));
        assert!(postgres_wants_password(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3]) && !postgres_wants_password(&[b'R', 0, 0, 0, 8, 0, 0, 0, 10]));

        assert_eq!(redis_command(b"*2\r\n$4\r\nauth\r\n$6\r\nsecret\r\n"), Some(true));
        assert_eq!(redis_command(b"*5\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$4\r\nAUTH\r\n$1\r\na\r\n$1\r\nb\r\n"), Some(true));
        assert_eq!(redis_command(b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n"), Some(false));
        assert_eq!(redis_command(b"*1\r\n$4\r\nPING\r\n"), Some(false));
        assert_eq!(redis_command(b"*1\r\nwhatever"), None);

        let connect = |flags: u8| [&[0x10, 20, 0, 4][..], b"MQTT", &[4, flags, 0, 60, 0, 0]].concat();
        assert_eq!((mqtt_connect(&connect(0xc2)), mqtt_connect(&connect(2))), (Some(true), Some(false)));
        assert_eq!(mqtt_connect(&[&[0x10, 0x80, 1, 0, 4][..], b"MQTT", &[4, 2]].concat()), Some(false));
        assert_eq!(mqtt_connect(&[0x10, 0xff, 0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn notices_passwords() {
        assert!(http_has_password(b"GET / HTTP/1.1\r\nHost: a\r\nauthorization: Basic YTpi\r\n\r\n"));
        assert!(http_has_password(b"POST /login HTTP/1.1\r\nHost: a\r\n\r\nuser=a&password=b"));
        assert!(http_has_password(b"POST / HTTP/1.1\r\n\r\n{\"password\": \"b\"}"));
        for innocent in ["GET /?password=b HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nAuthorization: Bearer x\r\n\r\n", "POST / HTTP/1.1\r\n\r\npassword=&a=b", "POST / HTTP/1.1\r\n\r\nforgot_password=1", "GET / HT"] {
            assert!(!http_has_password(innocent.as_bytes()), "{innocent}");
        }
        assert_eq!(text_line(21, b"PASS secret\r\n"), Line::Password("FTP"));
        assert_eq!(text_line(21, b"USER anonymous\r\n"), Line::Anonymous);
        assert_eq!(text_line(143, b"a1 login me secret\r\n"), Line::Password("IMAP"));
        assert_eq!(text_line(143, b"a1 AUTHENTICATE GSSAPI\r\n"), Line::Other);
        assert_eq!(text_line(587, b"AUTH PLAIN AGE=\r\n"), Line::Password("SMTP"));
        assert_eq!(text_line(587, b"STARTTLS\r\n"), Line::Other);
        assert_eq!(text_line(587, b""), Line::Other);
    }

    #[test]
    fn reads_web_errors() {
        assert_eq!(http_error(b"HTTP/1.1 404 Not Found\r\n"), Some(404));
        assert_eq!(http_error(b"HTTP/1.0 503"), Some(503));
        for other in [b"HTTP/1.1 200 OK".as_slice(), b"HTTP/1.1 4x4", b"HTTP/1.1 ", b"HTTP"] {
            assert_eq!(http_error(other), None);
        }
    }

    #[test]
    fn knows_tunnels() {
        let sized = |start: &[u8], length: usize, fill: u8| [start, &vec![fill; length - start.len()]].concat();
        assert_eq!(tunnel(&sized(&[1, 0, 0, 0], 148, 7), false), Some(Step::Asks(Vpn::WireGuard)));
        assert_eq!(tunnel(&sized(&[2, 0, 0, 0], 92, 7), false), Some(Step::Answers(Vpn::WireGuard)));
        assert_eq!(tunnel(&sized(&[1, 0, 0, 0], 147, 7), false), None);
        assert_eq!(tunnel(&sized(&[0x38], 14, 0), false), Some(Step::Asks(Vpn::OpenVpn)));
        assert_eq!(tunnel(&sized(&[0x38], 54, 7), false), None);
        assert_eq!(tunnel(&sized(&[0x38], 54, 7), true), Some(Step::Asks(Vpn::OpenVpn)));
        assert_eq!(tunnel(&[], true), None);
    }

    #[test]
    fn reads_what_could_not_be_delivered() {
        use crate::testing::{ip, udp};
        for (v6, protocol, kind, code, reason) in [(false, 1, 3, 1, "host"), (false, 1, 3, 13, "refused"), (false, 1, 11, 0, "lost"), (true, 58, 1, 0, "network"), (true, 58, 1, 4, "port")] {
            let sent = udp(v6, 50000, 9999, b"hello");
            let whole = ip(v6, protocol, &[&[kind, code, 0, 0, 0, 0, 0, 0][..], &sent[..if v6 { 48 } else { 28 }]].concat(), true);
            let u = undelivered(&whole).unwrap();
            assert_eq!((u.reason, u.transport, u.from.port(), u.to.port()), (reason, Transport::Udp, 50000, 9999));
            for end in 0..whole.len() {
                assert_eq!(undelivered(&whole[..end]).is_some(), end + 4 >= whole.len(), "{end}");
            }
        }
        // Too large to be sent on, which is not an error
        assert_eq!(undelivered(&ip(false, 1, &[&[3, 4, 0, 0, 0, 0, 0, 0][..], &udp(false, 1, 2, b"")].concat(), true)), None);
    }

    #[test]
    fn reads_who_has_an_address() {
        let packet = |address: [u8; 4]| [&[0, 1, 8, 0, 6, 4, 0, 2][..], &[2, 0, 0, 0, 0, 1], &address, &[0; 10]].concat();
        assert_eq!(arp(&packet([10, 0, 0, 1])), Some(([10, 0, 0, 1], [2, 0, 0, 0, 0, 1])));
        assert_eq!(arp(&packet([0; 4])), None);
        assert_eq!(arp(&packet([10, 0, 0, 1])[..12]), None);
    }
}
