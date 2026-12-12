//! Turns packets into lines of text for the app, one event per line with tabs in between.

use crate::{dns, packet::{Packet, Transport, parse}, quic, tls};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

type Pair = (Transport, SocketAddr, SocketAddr);
type Asked = (SocketAddr, SocketAddr, u16);

struct Waiting {
    since: f64,
    /// TCP: what has come so far, and where it starts.
    sequence: u32,
    bytes: Vec<u8>,
    /// QUIC
    pieces: quic::Assembly,
}

struct Question {
    since: f64,
    name: String,
    kind: u16,
}

#[derive(Default)]
pub struct Analysis {
    hellos: HashMap<Pair, Waiting>,
    questions: HashMap<Asked, Question>,
    /// Ends that have said they are done, from and to, and when.
    done: HashMap<(SocketAddr, SocketAddr), f64>,
    /// Who is at the other end of open UDP ports, and when it was last said.
    peers: HashMap<(SocketAddr, SocketAddr), f64>,
    /// Addresses of this computer.
    pub own: HashSet<IpAddr>,
    pub lines: Vec<String>,
}

/// How long to wait for an answer, or for the rest of a hello, in seconds.
const DNS_PATIENCE: f64 = 5.0;
const HELLO_PATIENCE: f64 = 5.0;
const MOST_WAITING: usize = 2048;
/// How often to repeat who is at the other end, as the app may not have known the port the first time.
const PEER_INTERVAL: f64 = 5.0;
const LONGEST_HELLO: usize = 32 * 1024;

impl Analysis {
    /// `time` is in seconds and only compared with itself.
    pub fn take(&mut self, bytes: &[u8], time: f64) {
        let Some(p) = parse(bytes) else { return };
        match p.transport {
            Transport::Udp => {
                self.peer(&p, time);
                if p.from.port() == 53 || p.to.port() == 53 {
                    self.dns(&p, time);
                } else {
                    self.quic(&p, time);
                }
            }
            Transport::Tcp if p.is_reset => {
                // Being cut off after hanging up is how many servers say goodbye.
                if !self.done.contains_key(&(p.to, p.from)) {
                    self.line("reset", p.transport, p.to, p.from, &[]);
                }
            }
            Transport::Tcp => {
                if p.is_last {
                    if self.done.len() >= MOST_WAITING {
                        self.done.clear();
                    }
                    self.done.insert((p.from, p.to), time);
                }
                self.tcp(&p, time);
            }
        }
    }

    /// Forgets what has waited too long. Called now and then.
    pub fn clean_up(&mut self, time: f64) {
        self.hellos.retain(|_, w| time - w.since < HELLO_PATIENCE);
        self.done.retain(|_, since| time - *since < 30.0);
        self.peers.retain(|_, said| time - *said < PEER_INTERVAL);
        let late: Vec<_> = self.questions.iter().filter(|(_, q)| time - q.since >= DNS_PATIENCE).map(|(k, _)| *k).collect();
        for key in late {
            let q = self.questions.remove(&key).expect("just found");
            self.answer(key.1, "timeout", DNS_PATIENCE, &q, "");
        }
    }

    /// `local` is the end that is this computer, as far as the packet can tell.
    fn line(&mut self, event: &str, transport: Transport, local: SocketAddr, remote: SocketAddr, more: &[&str]) {
        let transport = if transport == Transport::Tcp { "tcp" } else { "udp" };
        let mut line = format!("{event}\t{transport}\t{}\t{}\t{}\t{}", local.ip(), local.port(), remote.ip(), remote.port());
        for part in more {
            line.push('\t');
            line.push_str(part);
        }
        self.lines.push(line);
    }

    fn peer(&mut self, p: &Packet, time: f64) {
        let (local, remote) = if self.own.contains(&p.from.ip()) {
            (p.from, p.to)
        } else if self.own.contains(&p.to.ip()) {
            (p.to, p.from)
        } else {
            return;
        };
        if self.peers.get(&(local, remote)).is_some_and(|said| time - said < PEER_INTERVAL) || self.peers.len() >= MOST_WAITING {
            return;
        }
        self.peers.insert((local, remote), time);
        self.line("peer", p.transport, local, remote, &[]);
    }

    fn tcp(&mut self, p: &Packet, time: f64) {
        let key = (p.transport, p.from, p.to);
        if p.content.starts_with(&[0x16]) && p.content.get(5) == Some(&2) {
            if let Some((version, cipher)) = tls::server_hello(p.content) {
                self.line("secure", p.transport, p.to, p.from, &[&format!("{version:04x}"), &format!("{cipher:04x}")]);
            }
            return;
        }
        if p.to.port() == 80 && !p.content.starts_with(&[0x16]) {
            if let Some(host) = http_host(p.content) {
                self.line("name", p.transport, p.from, p.to, &[&host, "http"]);
            }
            return;
        }
        if p.content.starts_with(&[0x16]) && p.content.get(5) == Some(&1) {
            self.make_room();
            self.hellos.insert(key, Waiting { since: time, sequence: p.sequence, bytes: p.content.to_vec(), pieces: Default::default() });
        } else if let Some(w) = self.hellos.get_mut(&key) {
            // Only what follows directly. Anything else is sent again or out of order.
            if p.sequence != w.sequence.wrapping_add(w.bytes.len() as u32) || w.bytes.len() > LONGEST_HELLO {
                return;
            }
            w.bytes.extend_from_slice(p.content);
        } else {
            return;
        }
        let hello = tls::client_hello(&self.hellos[&key].bytes);
        self.finish(key, hello, "tls");
    }

    fn quic(&mut self, p: &Packet, time: f64) {
        // Only the app's own packets can be opened. The other direction has other keys and fails.
        let Some(pieces) = quic::crypto_frames(p.content) else { return };
        let key = (p.transport, p.from, p.to);
        if !self.hellos.contains_key(&key) {
            self.make_room();
        }
        let w = self.hellos.entry(key).or_insert_with(|| Waiting { since: time, sequence: 0, bytes: vec![], pieces: Default::default() });
        w.pieces.add(pieces);
        let hello = tls::client_hello_message(&w.pieces.start());
        self.finish(key, hello, "quic");
    }

    fn finish(&mut self, key: Pair, hello: tls::Hello, how: &str) {
        match hello {
            tls::Hello::Partial => return,
            // Stands in for the real name, which is encrypted.
            tls::Hello::Server(Some(name)) if name != "cloudflare-ech.com" => self.line("name", key.0, key.1, key.2, &[&name, how]),
            _ => {}
        }
        self.hellos.remove(&key);
    }

    fn make_room(&mut self) {
        if self.hellos.len() >= MOST_WAITING {
            self.hellos.clear();
        }
    }

    fn dns(&mut self, p: &Packet, time: f64) {
        let Some(m) = dns::parse(p.content) else { return };
        if !m.is_answer {
            if self.questions.len() >= MOST_WAITING {
                self.questions.clear();
            }
            // Asked again: the time counts from the first.
            self.questions.entry((p.from, p.to, m.id)).or_insert(Question { since: time, name: m.name, kind: m.kind });
            return;
        }
        let Some(q) = self.questions.remove(&(p.to, p.from, m.id)) else { return };
        if q.name != m.name {
            return;
        }
        let outcome = match m.code {
            0 => "ok",
            3 => "missing",
            _ => "failed",
        };
        let addresses: Vec<_> = m.addresses.iter().map(ToString::to_string).collect();
        self.answer(p.from, outcome, time - q.since, &q, &addresses.join(","));
    }

    fn answer(&mut self, server: SocketAddr, outcome: &str, seconds: f64, q: &Question, addresses: &str) {
        let kind = dns::kind_name(q.kind);
        self.lines.push(format!("dns\t{}\t{outcome}\t{:.2}\t{kind}\t{}\t{addresses}", server.ip(), seconds * 1000.0, q.name));
    }
}

fn http_host(b: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&b[..b.len().min(4096)]);
    let host = text.split("\r\n").skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case("host").then(|| value.trim().to_owned())
    })?;
    let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host.as_str(), |h| h.0);
    // An address is no news.
    if name.parse::<std::net::IpAddr>().is_ok() { None } else { tls::clean(name) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{quic::tests::{crypto, seal}, testing::*};

    fn lines(packets: &[Vec<u8>]) -> Vec<String> {
        let mut a = Analysis::default();
        for (i, p) in packets.iter().enumerate() {
            a.take(p, i as f64 * 0.01);
        }
        a.lines
    }

    #[test]
    fn names_a_connection() {
        let hello = client_hello("example.com", 1800);
        let split = [tcp(false, 50000, 443, 100, ACK, &hello[..1400]), tcp(false, 50000, 443, 1500, PUSH, &hello[1400..])];
        assert_eq!(lines(&split), ["name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t443\texample.com\ttls"]);
        // The end of something else must not be joined on.
        let wrong = [split[0].clone(), tcp(false, 50000, 443, 9999, PUSH, &hello[1400..])];
        assert!(lines(&wrong).is_empty());
        assert_eq!(lines(&[tcp(true, 5, 443, 1, PUSH, &client_hello("a.se", 0))]), ["name\ttcp\tfd00::2\t5\t2a00::9\t443\ta.se\ttls"]);
        assert!(lines(&[tcp(false, 5, 443, 1, PUSH, &client_hello("cloudflare-ech.com", 0))]).is_empty());
    }

    #[test]
    fn names_a_quic_connection() {
        let hello = &client_hello("www.youtube.com", 1700)[5..];
        let packets = [
            udp(false, 6000, 443, &seal(&[1; 8], 0, &crypto(0, &hello[..1000]))),
            udp(false, 6000, 443, &seal(&[1; 8], 1, &crypto(1000, &hello[1000..]))),
        ];
        assert_eq!(lines(&packets), ["name\tudp\t10.0.0.2\t6000\t9.9.9.9\t443\twww.youtube.com\tquic"]);
    }

    #[test]
    fn tells_who_is_at_the_other_end_of_an_open_port() {
        let mut a = Analysis::default();
        let (out, back) = (udp(false, 51820, 51820, &[4; 40]), udp_back(51820, 51820, &[4; 40]));
        a.take(&out, 0.0);
        assert!(a.lines.is_empty()); // Cannot tell which end is ours
        a.own.insert("10.0.0.2".parse().unwrap());
        for (i, p) in [&out, &back, &out, &back].iter().enumerate() {
            a.take(p, i as f64);
        }
        assert_eq!(a.lines, ["peer\tudp\t10.0.0.2\t51820\t9.9.9.9\t51820"]);
        a.take(&back, 6.0);
        assert_eq!(a.lines.len(), 2);
    }

    #[test]
    fn times_dns() {
        let mut question = dns_answer(7, "svt.se", 0, &[]);
        question[2] = 1;
        let answer = dns_answer(7, "svt.se", 0, &["1.2.3.4".parse().unwrap()]);
        let packets = [udp(false, 5000, 53, &question), udp_back(5000, 53, &answer), udp_back(5000, 53, &answer)];
        assert_eq!(lines(&packets), ["dns\t9.9.9.9\tok\t10.00\tA\tsvt.se\t1.2.3.4"]);

        let mut a = Analysis::default();
        a.take(&packets[0], 0.0);
        a.clean_up(4.0);
        assert!(a.lines.is_empty());
        a.clean_up(5.1);
        assert_eq!(a.lines, ["dns\t9.9.9.9\ttimeout\t5000.00\tA\tsvt.se\t"]);
    }

    #[test]
    fn reports_resets_and_plain_http() {
        assert_eq!(lines(&[tcp(false, 50000, 80, 1, PUSH, b"GET / HTTP/1.1\r\nA: b\r\nHost: Example.com:80\r\n\r\n")]),
                   ["name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t80\texample.com\thttp"]);
        assert_eq!(lines(&[tcp(false, 1, 2, 1, RESET, b"")]), ["reset\ttcp\t9.9.9.9\t2\t10.0.0.2\t1"]);
        // Both packets go the same way here, so the one cut off is not the one that hung up.
        assert_eq!(lines(&[tcp(false, 1, 2, 1, FINISH, b""), tcp(false, 1, 2, 2, RESET, b"")]).len(), 1);
        assert!(lines(&[tcp(false, 1, 2, 1, FINISH, b""), tcp_back(1, 2, RESET)]).is_empty());
    }

    #[test]
    fn nonsense_is_harmless() {
        let mut x = 12345u64;
        let mut random = || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
        let seeds = [
            tcp(false, 50000, 443, 1, PUSH, &client_hello("example.com", 300)), udp(true, 1, 53, &dns_answer(1, "a.b.c", 0, &["1.2.3.4".parse().unwrap()])),
            udp(false, 1, 443, &seal(&[1; 8], 0, &crypto(0, b"abc"))),
            tcp(false, 443, 5, 1, ACK, &[0x16, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3, 1, 1, 1]),
        ];
        let mut a = Analysis::default();
        for i in 0..200_000u64 {
            let mut p = seeds[(i % 4) as usize].clone();
            for _ in 0..random() % 6 { let at = random() as usize % p.len(); p[at] = random() as u8; }
            p.truncate(random() as usize % (p.len() + 1));
            a.take(&p, i as f64 * 0.001);
        }
        assert!(a.lines.iter().all(|l| !l.contains('\n')));
    }
}
