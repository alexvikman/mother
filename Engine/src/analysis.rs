//! Turns packets into lines of text for the app, one event per line with tabs in between.

use crate::{dns, packet::{self, IpPacket, Packet, Transport, ip_packet, parse}, protocols::{self, Line, Step, Vpn}, quic, tls};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

type Pair = (Transport, SocketAddr, SocketAddr);
type Asked = (SocketAddr, SocketAddr, u16);

struct Waiting {
    since: f64,
    /// Where it starts, for TCP.
    sequence: u32,
    pieces: quic::Assembly,
    /// Whether the server name (or ECH marker) has already been emitted while waiting for the rest of a split hello.
    named: bool,
}

/// What may be the end of a hello whose beginning has not come yet.
struct Stray {
    since: f64,
    key: Pair,
    sequence: u32,
    bytes: Vec<u8>,
}

struct Question {
    since: f64,
    name: String,
    kind: u16,
}

/// What both ends of an SSH connection have offered so far.
#[derive(Default)]
struct Shell {
    since: f64,
    client: Option<protocols::Offer>,
    server: Option<protocols::Offer>,
}

/// An encrypted connection that has been asked for but not answered.
struct Asking {
    since: f64,
    /// The app can do TLS 1.3.
    offers_newest: bool,
    /// QUIC: what the app called the server, which its answer is hidden with, and what has come of that.
    called: Vec<u8>,
    pieces: quic::Assembly,
}

/// Which device has an address on the local network.
struct Holder {
    device: [u8; 6],
    /// The one that had it before, and when that changed.
    before: Option<([u8; 6], f64)>,
    said: f64,
    /// What Mother has been told, and when.
    told: Option<([u8; 6], f64)>,
}

/// The address of a network card, as it is usually written.
fn card_name(card: [u8; 6]) -> String {
    let mut s = String::with_capacity(17);
    let _ = write!(s, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", card[0], card[1], card[2], card[3], card[4], card[5]);
    s
}

/// Metadata extracted from a ClientHello alongside its server name.
struct ClientMeta {
    how: &'static str,
    is_whole: bool,
    offers_newest: bool,
    ja4: Option<String>,
}

/// Recent ICMP Echo activity with one remote address, to spot data smuggling or floods.
struct IcmpFlow {
    since: f64,
    packets: u32,
    bytes: u64,
    max_payload: usize,
    told: f64,
}

/// Recent packets of an IP protocol other than TCP, UDP or ICMP.
struct RawProto {
    since: f64,
    packets: u32,
    bytes: u64,
    told: f64,
}

/// Recent Ethernet frames with an unusual non-IP, non-ARP EtherType.
struct L2Flow {
    since: f64,
    packets: u32,
    bytes: u64,
    told: f64,
}

#[derive(Default)]
pub struct Analysis {
    hellos: HashMap<Pair, Waiting>,
    strays: VecDeque<Stray>,
    asking: HashMap<Pair, Asking>,
    questions: HashMap<Asked, Question>,
    /// Ends that have said they are done, from and to, and when.
    done: HashMap<(SocketAddr, SocketAddr), f64>,
    /// Who is at the other end of open UDP ports, and when it was last said.
    peers: HashMap<(SocketAddr, SocketAddr), f64>,
    /// SSH connections being made, by this computer's end and the other.
    shells: HashMap<(SocketAddr, SocketAddr), Shell>,
    /// Tunnels that have been asked for, from and to, and when.
    tunnels: HashMap<(SocketAddr, SocketAddr, Vpn), f64>,
    /// ICMP Echo activity by interface and remote address.
    icmp: HashMap<(String, IpAddr), IcmpFlow>,
    /// Non-TCP/UDP/ICMP IP protocols by interface, remote address and IP protocol number.
    raw_protos: HashMap<(String, IpAddr, u8), RawProto>,
    /// Unusual L2 EtherTypes by interface, EtherType and destination MAC.
    l2_flows: HashMap<(String, u16, [u8; 6]), L2Flow>,
    /// Recent HTTP requests whose headers or body may arrive in a following TCP segment.
    http_requests: HashMap<(SocketAddr, SocketAddr), f64>,
    /// What has been said about a connection, so that it is not said over and over.
    said: HashMap<(SocketAddr, SocketAddr, &'static str), f64>,
    devices: HashMap<[u8; 4], Holder>,
    /// The same for those that have only been heard saying what they are called, and when that was told.
    introduced: HashMap<[u8; 4], ([u8; 6], f64)>,
    /// What devices on the local network have said that they are called.
    called: HashMap<IpAddr, String>,
    /// Addresses of this computer.
    own: HashSet<IpAddr>,
    /// Its network cards.
    cards: HashSet<[u8; 6]>,
    /// The local networks it is on: an address and which bits of it that all there have in common.
    networks: Vec<(u32, u32)>,
    pub lines: Vec<String>,
}

/// How long to wait for an answer, or for the rest of a hello, in seconds.
const DNS_PATIENCE: f64 = 5.0;
const HELLO_PATIENCE: f64 = 5.0;
const MOST_WAITING: usize = 2048;
/// Nearly all of them are the ends of ordinary uploads, so only the latest are kept.
const MOST_STRAYS: usize = 16;
const TUNNEL_PATIENCE: f64 = 5.0;
/// How soon two devices have to take an address from each other to be using it at the same time.
const CONFLICT: f64 = 60.0;
/// How often to repeat who is at the other end, as the app may not have known the port the first time.
const PEER_INTERVAL: f64 = 5.0;

impl Analysis {
    /// What came over Ethernet or Wi-Fi, where `card` is what sent it. Others can write this computer's address as the sender
    /// of a packet, and the kernel shows it to us before it throws it away. It must not be taken for something sent from here.
    #[cfg(test)]
    pub fn take_from(&mut self, card: [u8; 6], bytes: &[u8], time: f64) {
        self.take_from_on("", card, bytes, time);
    }

    pub fn take_from_on(&mut self, interface: &str, card: [u8; 6], bytes: &[u8], time: f64) {
        if !self.cards.is_empty() && !self.cards.contains(&card) && sender(bytes).is_some_and(|ip| self.own.contains(&ip)) {
            return;
        }
        self.look(interface, Some(card), bytes, time);
    }

    /// `time` is in seconds and only compared with itself.
    #[cfg(test)]
    pub fn take(&mut self, bytes: &[u8], time: f64) {
        self.take_on("", bytes, time);
    }

    pub fn take_on(&mut self, interface: &str, bytes: &[u8], time: f64) {
        self.look(interface, None, bytes, time);
    }

    /// Evicts expired entries first; if the table is still at capacity, drops the oldest half
    /// instead of wiping all legitimate in-flight state at once.
    fn bound_map<K: Eq + std::hash::Hash + Clone, V>(map: &mut HashMap<K, V>, limit: usize, now: f64, max_age: f64, ts: impl Fn(&V) -> f64) {
        if map.len() < limit {
            return;
        }
        map.retain(|_, v| now - ts(v) < max_age);
        if map.len() < limit {
            return;
        }
        let mut entries: Vec<(f64, K)> = map.iter().map(|(k, v)| (ts(v), k.clone())).collect();
        entries.sort_by(|a, b| a.0.total_cmp(&b.0));
        let drop_count = entries.len() / 2;
        for (_, key) in entries.into_iter().take(drop_count) {
            map.remove(&key);
        }
    }

    /// Tracks non-IP, non-ARP Ethernet frames with unusual EtherTypes (e.g. covert L2 channels or raw NIC tools).
    pub fn l2(&mut self, interface: &str, dst: [u8; 6], ethertype: u16, wire_len: usize, time: f64) {
        let key = (interface.to_owned(), ethertype, dst);
        if !self.l2_flows.contains_key(&key) {
            Self::bound_map(&mut self.l2_flows, MOST_WAITING, time, 60.0, |v| v.since);
        }
        let entry = self.l2_flows.entry(key).or_insert(L2Flow { since: time, packets: 0, bytes: 0, told: f64::NEG_INFINITY });
        if time - entry.since >= 60.0 {
            *entry = L2Flow { since: time, packets: 0, bytes: 0, told: entry.told };
        }
        entry.packets = entry.packets.saturating_add(1);
        entry.bytes = entry.bytes.saturating_add(wire_len as u64);
        if (entry.packets >= 3 || entry.bytes >= 512) && time - entry.told >= 60.0 {
            entry.told = time;
            self.lines.push(format!("l2\t{ethertype:04x}\t{}\t{}\t{}\t{interface}", card_name(dst), entry.packets, entry.bytes));
        }
    }

    fn look(&mut self, interface: &str, card: Option<[u8; 6]>, bytes: &[u8], time: f64) {
        if let Some(u) = protocols::undelivered(bytes) {
            return self.undelivered(&u);
        }
        let Some(p) = parse(bytes) else {
            if let Some(ip) = ip_packet(bytes) {
                self.other_ip(interface, &ip, time);
            }
            return;
        };
        match p.transport {
            Transport::Udp => {
                self.peer(&p, time);
                if p.from.port() == 53 || p.to.port() == 53 {
                    self.dns(&p, time);
                } else if p.from.port() == 5353 {
                    self.announcement(&p, card, time);
                } else if !self.tunnel(&p, time) {
                    self.quic(&p, time);
                }
            }
            Transport::Tcp if p.is_reset => {
                // Being cut off after hanging up is how many servers say goodbye.
                if !self.done.contains_key(&(p.to, p.from)) {
                    self.line("reset", p.transport, p.to, p.from, &[]);
                }
            }
            Transport::Tcp if p.is_welcome => self.opened(&p),
            Transport::Tcp => {
                if p.is_last {
                    Self::bound_map(&mut self.done, MOST_WAITING, time, 30.0, |&since| since);
                    self.done.insert((p.from, p.to), time);
                }
                if (p.from.port() == 53 || p.to.port() == 53) && self.dns_tcp(&p, time) {
                    return;
                }
                self.tcp(&p, time);
            }
        }
    }

    /// Forgets what has waited too long. Called now and then.
    pub fn clean_up(&mut self, time: f64) {
        self.hellos.retain(|_, w| time - w.since < HELLO_PATIENCE);
        self.strays.retain(|s| time - s.since < HELLO_PATIENCE);
        self.asking.retain(|_, a| time - a.since < HELLO_PATIENCE);
        self.done.retain(|_, since| time - *since < 30.0);
        self.peers.retain(|_, said| time - *said < PEER_INTERVAL);
        self.said.retain(|_, said| time - *said < 60.0);
        self.shells.retain(|_, s| time - s.since < 30.0);
        self.icmp.retain(|_, f| time - f.since < 60.0);
        self.raw_protos.retain(|_, r| time - r.since < 60.0);
        self.l2_flows.retain(|_, l| time - l.since < 60.0);
        self.http_requests.retain(|_, since| time - *since < HELLO_PATIENCE);
        let silent: Vec<_> = self.tunnels.iter().filter(|(_, since)| time - **since >= TUNNEL_PATIENCE).map(|(k, _)| *k).collect();
        for key in silent {
            self.tunnels.remove(&key);
            self.line("tunnel", Transport::Udp, key.0, key.1, &[key.2.name(), "timeout"]);
        }
        let late: Vec<_> = self.questions.iter().filter(|(_, q)| time - q.since >= DNS_PATIENCE).map(|(k, _)| *k).collect();
        for key in late {
            let q = self.questions.remove(&key).expect("just found");
            self.answer(key.1, "timeout", DNS_PATIENCE, &q, "");
        }
    }

    /// What was known about the local network is worth nothing on another one.
    pub fn set_own(&mut self, own: HashSet<IpAddr>) {
        if own != self.own {
            self.devices.clear();
            self.introduced.clear();
            self.called.clear();
            self.own = own;
        }
    }

    pub fn set_network(&mut self, cards: HashSet<[u8; 6]>, networks: Vec<(u32, u32)>) {
        self.cards = cards;
        self.networks = networks;
    }

    /// An ARP packet. Two devices that keep taking the same address from each other is a mistake, or someone who wants
    /// to get in between.
    pub fn arp(&mut self, bytes: &[u8], time: f64) {
        let Some((address, device)) = protocols::arp(bytes) else { return };
        // Made-up addresses could otherwise push out the one that is being taken.
        if !self.is_here(address) {
            return;
        }
        if self.devices.len() >= MOST_WAITING && !self.devices.contains_key(&address) {
            self.devices.retain(|_, h| h.before.is_some());
            if self.devices.len() >= MOST_WAITING {
                self.devices.clear();
            }
        }
        let holder = self.devices.entry(address).or_insert(Holder { device, before: None, said: f64::NEG_INFINITY, told: None });
        // Two that fight over an address could otherwise say a lot.
        let is_own = self.own.contains(&IpAddr::from(address)) || self.cards.contains(&device);
        if !is_own && holder.told.is_none_or(|(known, when)| known != device && time - when >= CONFLICT) {
            holder.told = Some((device, time));
            self.lines.push(format!("card\t{}\t{}", IpAddr::from(address), card_name(device)));
        }
        if holder.device == device {
            return;
        }
        let is_back = holder.before.is_some_and(|(before, since)| before == device && time - since < CONFLICT);
        let other = std::mem::replace(&mut holder.device, device);
        holder.before = Some((other, time));
        if is_back && time - holder.said >= CONFLICT {
            holder.said = time;
            let mut both = [card_name(device), card_name(other)];
            both.sort();
            self.lines.push(format!("conflict\t{}\t{}", IpAddr::from(address), both.join(",")));
        }
    }

    /// Whether the address is on a network that this computer is on, as far as that is known.
    fn is_here(&self, address: [u8; 4]) -> bool {
        let number = u32::from_be_bytes(address);
        self.networks.is_empty() || self.networks.iter().any(|(own, mask)| own & mask == number & mask)
    }

    /// Phones can go for hours without an ARP packet that gets here, but say what they are called all the time. ARP is what
    /// counts where there is any, as one device can speak for another that is asleep.
    fn introduce(&mut self, address: IpAddr, card: Option<[u8; 6]>, time: f64) {
        let (IpAddr::V4(ip), Some(card)) = (address, card) else { return };
        let ip = ip.octets();
        if self.own.contains(&address) || self.cards.contains(&card) || self.devices.contains_key(&ip) || !self.is_here(ip) {
            return;
        }
        if self.introduced.get(&ip).is_some_and(|(known, when)| *known == card || time - when < CONFLICT) {
            return;
        }
        if !self.introduced.contains_key(&ip) {
            Self::bound_map(&mut self.introduced, MOST_WAITING, time, CONFLICT, |&(_, when)| when);
        }
        self.introduced.insert(ip, (card, time));
        self.lines.push(format!("card\t{address}\t{}", card_name(card)));
    }

    /// Whether the address belongs on a local network.
    fn is_local(address: IpAddr) -> bool {
        match address {
            IpAddr::V4(a) => a.is_private() || a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local() || a.is_unique_local(),
        }
    }

    /// Only devices on the local network are listened to, and only about addresses there. One cannot name the address of
    /// another, except that nothing tells which IPv4 address and which IPv6 address belong to the same device.
    fn announcement(&mut self, p: &Packet, card: Option<[u8; 6]>, time: f64) {
        if !Self::is_local(p.from.ip()) {
            return;
        }
        self.introduce(p.from.ip(), card, time);
        for (name, address) in dns::announced(p.content) {
            let is_other = address.is_ipv4() == p.from.is_ipv4() && address != p.from.ip();
            if !Self::is_local(address) || is_other || self.own.contains(&address) {
                continue;
            }
            self.introduce(address, card, time);
            if self.called.get(&address) == Some(&name) {
                continue;
            }
            if self.called.len() >= MOST_WAITING {
                self.called.clear();
            }
            self.lines.push(format!("device\t{address}\t{name}"));
            self.called.insert(address, name);
        }
    }

    /// The one that says yes to a connection is not the one that asked for it.
    fn opened(&mut self, p: &Packet) {
        match (self.own.contains(&p.from.ip()), self.own.contains(&p.to.ip())) {
            (true, false) => self.line("opened", p.transport, p.from, p.to, &["in"]),
            (false, true) => self.line("opened", p.transport, p.to, p.from, &["out"]),
            _ => {}
        }
    }

    /// Tracks ICMP traffic (Echo smuggling or unusual ICMP types) and unusual IP protocols outside TCP and UDP.
    fn other_ip(&mut self, interface: &str, ip: &IpPacket<'_>, time: f64) {
        let (from_here, to_here) = (self.own.contains(&ip.from), self.own.contains(&ip.to));
        if !self.own.is_empty() && from_here == to_here {
            return;
        }
        let remote = if from_here || !to_here { ip.to } else { ip.from };
        if ip.protocol == 1 || ip.protocol == 58 {
            let Some(&kind) = ip.body.first() else { return };
            let is_echo = (ip.protocol == 1 && matches!(kind, 0 | 8)) || (ip.protocol == 58 && matches!(kind, 128 | 129));
            let is_routine = (ip.protocol == 1 && matches!(kind, 3 | 4 | 5 | 9 | 10 | 11 | 12))
                || (ip.protocol == 58 && matches!(kind, 1 | 2 | 3 | 4 | 130 | 131 | 132 | 133 | 134 | 135 | 136 | 137 | 143));
            if is_routine {
                return;
            }
            let payload = ip.body.len().saturating_sub(8);
            let key = (interface.to_owned(), remote);
            if !self.icmp.contains_key(&key) {
                Self::bound_map(&mut self.icmp, MOST_WAITING, time, 60.0, |v| v.since);
            }
            let entry = self.icmp.entry(key).or_insert(IcmpFlow { since: time, packets: 0, bytes: 0, max_payload: 0, told: f64::NEG_INFINITY });
            if time - entry.since >= 60.0 {
                *entry = IcmpFlow { since: time, packets: 0, bytes: 0, max_payload: 0, told: entry.told };
            }
            entry.packets = entry.packets.saturating_add(1);
            entry.bytes = entry.bytes.saturating_add(payload as u64);
            entry.max_payload = entry.max_payload.max(payload);
            let unusual = if ip.is_fragmented {
                true
            } else if is_echo {
                entry.max_payload > 128 || (entry.max_payload > 64 && entry.packets >= 10) || (entry.packets >= 30 && entry.bytes >= 8192)
            } else {
                entry.packets >= 3 || payload > 32
            };
            if unusual && time - entry.told >= 30.0 {
                entry.told = time;
                self.lines.push(format!("icmp\t{remote}\t{}\t{}\t{}\t{interface}", entry.packets, entry.bytes, entry.max_payload));
            }
            return;
        }
        // Ignore routine link/multicast protocols (HOPOPT=0, ICMP=1, IGMP=2, TCP=6, UDP=17, IPv6-ICMP=58).
        if matches!(ip.protocol, 0 | 1 | 2 | 6 | 17 | 58) {
            return;
        }
        let key = (interface.to_owned(), remote, ip.protocol);
        if !self.raw_protos.contains_key(&key) {
            Self::bound_map(&mut self.raw_protos, MOST_WAITING, time, 60.0, |v| v.since);
        }
        let entry = self.raw_protos.entry(key).or_insert(RawProto { since: time, packets: 0, bytes: 0, told: f64::NEG_INFINITY });
        if time - entry.since >= 60.0 {
            *entry = RawProto { since: time, packets: 0, bytes: 0, told: entry.told };
        }
        entry.packets = entry.packets.saturating_add(1);
        entry.bytes = entry.bytes.saturating_add(ip.body.len() as u64);
        if (entry.packets >= 3 || entry.bytes >= 512) && time - entry.told >= 60.0 {
            entry.told = time;
            self.lines.push(format!("rawproto\t{remote}\t{}\t{}\t{}\t{interface}", ip.protocol, entry.packets, entry.bytes));
        }
    }

    /// Something along the way says that what was sent could not be delivered.
    fn undelivered(&mut self, u: &protocols::Undelivered) {
        // Only what this computer has sent. It says the same to strangers who knock on closed ports.
        if self.own.contains(&u.from.ip()) {
            self.line("undelivered", u.transport, u.from, u.to, &[u.reason]);
        }
    }

    /// This computer's end and the other. The one with the lower port is taken for the server when neither is known.
    fn ends(&self, p: &Packet) -> (SocketAddr, SocketAddr) {
        let is_from = if self.own.contains(&p.from.ip()) != self.own.contains(&p.to.ip()) { self.own.contains(&p.from.ip()) } else { p.from.port() >= p.to.port() };
        if is_from { (p.from, p.to) } else { (p.to, p.from) }
    }

    /// Says something about a connection unless it was just said.
    fn say(&mut self, p: &Packet, event: &str, what: &'static str, time: f64) {
        let (local, remote) = self.ends(p);
        // Passwords and protocols have names that differ, so the name is enough to tell them apart.
        if self.note(local, remote, what, time) {
            self.line(event, p.transport, local, remote, &[what]);
        }
    }

    /// Remembers something about a connection, and returns whether it is news. Everything remembered goes through here, as
    /// strangers could otherwise fill the memory.
    fn note(&mut self, from: SocketAddr, to: SocketAddr, what: &'static str, time: f64) -> bool {
        let key = (from, to, what);
        if !self.said.contains_key(&key) {
            Self::bound_map(&mut self.said, MOST_WAITING, time, 60.0, |&when| when);
        }
        self.said.insert(key, time).is_none_or(|before| time - before >= 60.0)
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

    /// Only what is sent tells who an app talks to. Anyone can send something to it.
    fn peer(&mut self, p: &Packet, time: f64) {
        if !self.own.contains(&p.from.ip()) {
            return;
        }
        let (local, remote) = (p.from, p.to);
        if self.peers.get(&(local, remote)).is_some_and(|said| time - said < PEER_INTERVAL) {
            return;
        }
        Self::bound_map(&mut self.peers, MOST_WAITING, time, PEER_INTERVAL, |&when| when);
        self.peers.insert((local, remote), time);
        self.line("peer", p.transport, local, remote, &[]);
    }

    /// Follows attempts to open a tunnel. Returns whether the packet was one.
    fn tunnel(&mut self, p: &Packet, time: f64) -> bool {
        match protocols::tunnel(p.content, p.from.port() == 1194 || p.to.port() == 1194) {
            // Strangers that knock get no answer, and that is no fault.
            Some(Step::Asks(_)) if !self.own.is_empty() && !self.own.contains(&p.from.ip()) => {}
            Some(Step::Asks(kind)) => {
                Self::bound_map(&mut self.tunnels, MOST_WAITING, time, TUNNEL_PATIENCE, |&since| since);
                self.tunnels.entry((p.from, p.to, kind)).or_insert(time);
            }
            Some(Step::Answers(kind)) => {
                // Without a question it may be anything.
                if self.tunnels.remove(&(p.to, p.from, kind)).is_none() {
                    return false;
                }
                self.line("tunnel", p.transport, p.to, p.from, &[kind.name(), "ok"]);
            }
            None => return false,
        }
        true
    }

    /// Whether the sender can be the one that logs in. A server could otherwise send something that looks like a password, and
    /// have this computer blamed for it.
    fn is_asking(&self, p: &Packet) -> bool {
        self.own.contains(&p.from.ip()) && !self.own.contains(&p.to.ip()) || p.from.port() > p.to.port()
    }

    /// Recognises what is spoken, and notices what should not be sent as it is.
    fn conversation(&mut self, p: &Packet, time: f64) {
        let b = p.content;
        let offer = if let Some((version, rest)) = protocols::ssh_greeting(b) {
            self.say(p, "speaks", "ssh", time);
            let (local, remote) = self.ends(p);
            if version.starts_with("1.") && version != "1.99" {
                self.line("shell", p.transport, local, remote, &["", "SSH 1"]);
            }
            if !self.shells.contains_key(&(local, remote)) {
                Self::bound_map(&mut self.shells, MOST_WAITING, time, 30.0, |s| s.since);
            }
            self.shells.entry((local, remote)).or_insert_with(|| Shell { since: time, ..Default::default() });
            protocols::ssh_offer(rest)
        } else {
            protocols::ssh_offer(b)
        };
        if let Some(offer) = offer {
            let key = self.ends(p);
            let asking = self.is_asking(p);
            let Some(shell) = self.shells.get_mut(&key) else { return };
            if asking { shell.client = Some(offer) } else { shell.server = Some(offer) }
            if let (Some(client), Some(server)) = (&shell.client, &shell.server) {
                if let Some(a) = protocols::ssh_agreement(client, server) {
                    self.line("shell", p.transport, key.0, key.1, &[&a.cipher, &a.weak.join(",")]);
                }
                self.shells.remove(&key);
            }
            return;
        }
        if let Some(code) = protocols::http_error(b) {
            let (local, remote) = self.ends(p);
            return self.line("weberror", p.transport, local, remote, &[&code.to_string()]);
        }
        match protocols::text_line(p.to.port(), b) {
            Line::Anonymous => {
                self.note(p.from, p.to, "anonymous", time);
            }
            Line::Password(kind) if self.is_asking(p) && !self.said.contains_key(&(p.from, p.to, "anonymous")) => self.say(p, "password", kind, time),
            _ => {}
        }
        if protocols::is_mysql_greeting(b) {
            self.say(p, "speaks", "mysql", time);
        } else if protocols::is_postgres_start(b) {
            self.say(p, "speaks", "postgres", time);
        } else if protocols::postgres_wants_password(b) {
            let (local, remote) = self.ends(p);
            if self.said.contains_key(&(local, remote, "postgres")) {
                self.say(p, "password", "PostgreSQL", time);
            }
        } else if !self.is_asking(p) {
            // The rest is what apps say.
        } else if let Some(has_password) = protocols::redis_command(b) {
            self.say(p, "speaks", "redis", time);
            if has_password {
                self.say(p, "password", "Redis", time);
            }
        } else if let Some(has_password) = protocols::mqtt_connect(b) {
            self.say(p, "speaks", "mqtt", time);
            if has_password {
                self.say(p, "password", "MQTT", time);
            }
        }
    }

    fn tcp(&mut self, p: &Packet, time: f64) {
        let key = (p.transport, p.from, p.to);
        if p.content.starts_with(&[0x16]) && p.content.get(5) == Some(&2) {
            if let Some(choice) = tls::server_hello(p.content) {
                self.secure((p.transport, p.to, p.from), &choice);
            }
            if let Some(code) = tls::alert(p.content) {
                let (local, remote) = self.ends(p);
                if self.note(local, remote, "alert", time) {
                    self.line("alert", p.transport, local, remote, &[&code.to_string(), if p.from == local { "here" } else { "there" }]);
                }
            }
            return;
        }
        if let Some(code) = tls::alert(p.content) {
            let (local, remote) = self.ends(p);
            if self.note(local, remote, "alert", time) {
                self.line("alert", p.transport, local, remote, &[&code.to_string(), if p.from == local { "here" } else { "there" }]);
            }
            return;
        }
        if protocols::is_http_request(p.content) {
            if let Some(host) = http_host(p.content) {
                let (local, remote) = self.local_remote(p.from, p.to);
                self.line("name", p.transport, local, remote, &[&host, "http"]);
            }
            if self.is_asking(p) {
                if protocols::http_has_password(p.content) {
                    self.http_requests.remove(&(p.from, p.to));
                    self.say(p, "password", "HTTP", time);
                } else if !p.content.windows(4).any(|w| w == b"\r\n\r\n") || matches!(p.content.get(..4), Some(b"POST" | b"PUT " | b"PATC")) {
                    Self::bound_map(&mut self.http_requests, MOST_WAITING, time, HELLO_PATIENCE, |&since| since);
                    self.http_requests.insert((p.from, p.to), time);
                }
            }
            return;
        }
        if self.http_requests.get(&(p.from, p.to)).is_some_and(|&since| time - since < HELLO_PATIENCE) {
            if let Some(host) = http_host_line(p.content) {
                let (local, remote) = self.local_remote(p.from, p.to);
                if self.note(local, remote, "http-host", time) {
                    self.line("name", p.transport, local, remote, &[&host, "http"]);
                }
            }
            if self.is_asking(p) && (protocols::http_has_password(p.content) || protocols::body_has_password(p.content)) {
                self.http_requests.remove(&(p.from, p.to));
                self.say(p, "password", "HTTP", time);
                return;
            }
        }
        let starts_client_hello = p.content.starts_with(&[0x16, 0x03])
            && p.content.get(2).is_some_and(|&v| v <= 4)
            && (p.content.len() < 6 || p.content[5] == 1);
        if starts_client_hello && !self.hellos.contains_key(&key) {
            Self::make_room(&mut self.hellos, &self.own);
            let mut pieces = quic::Assembly::default();
            let early = self.strays.iter().filter(|s| s.key == key);
            pieces.add(early.map(|s| (u64::from(s.sequence.wrapping_sub(p.sequence)), s.bytes.clone())).collect());
            self.strays.retain(|s| s.key != key);
            self.hellos.insert(key, Waiting { since: time, sequence: p.sequence, pieces, named: false });
        } else if starts_client_hello && self.hellos.get(&key).is_some_and(|w| w.sequence == p.sequence) {
            // The same beginning sent again takes nothing away from what has come since.
        } else if !self.hellos.contains_key(&key) {
            if tls::PORTS.contains(&p.to.port()) && !p.content.is_empty() {
                self.strays.truncate(MOST_STRAYS - 1);
                self.strays.push_front(Stray { since: time, key, sequence: p.sequence, bytes: p.content.to_vec() });
            }
            return self.conversation(p, time);
        }
        let Some(w) = self.hellos.get_mut(&key) else { return };
        // In any order. What comes from somewhere else in the connection is too far away to fit.
        w.pieces.add(vec![(u64::from(p.sequence.wrapping_sub(w.sequence)), p.content.to_vec())]);
        let bytes = w.pieces.start();
        let inspected = tls::inspect_client_hello(&bytes);
        let meta = ClientMeta { how: "tls", is_whole: inspected.is_whole, offers_newest: inspected.offers_newest, ja4: inspected.ja4 };
        self.finish(key, inspected.hello, &meta, &[], time);
    }

    /// Orders endpoints as `(local, remote)` when the destination is this computer and the sender is not.
    fn local_remote(&self, a: SocketAddr, b: SocketAddr) -> (SocketAddr, SocketAddr) {
        if self.own.contains(&b.ip()) && !self.own.contains(&a.ip()) { (b, a) } else { (a, b) }
    }

    /// What the server chose. `key` goes from the app to the server.
    fn secure(&mut self, key: Pair, c: &tls::Choice) {
        let asking = self.asking.remove(&key);
        // Without a question it is no answer, but something made to look like one. Only the first counts, for the same reason.
        if asking.is_none() && self.hellos.remove(&key).is_none() {
            return;
        }
        let mut flaws = vec![];
        // Servers say that they can do better to every old app. It only means something to one that can do better too.
        if c.could_be_newer && asking.is_some_and(|a| a.offers_newest) {
            flaws.push("downgraded");
        }
        if c.is_compressed {
            flaws.push("compressed");
        }
        // Someone who connects to a server on this computer is the app, but not this computer.
        let (local, remote) = self.local_remote(key.1, key.2);
        self.line("secure", key.0, local, remote, &[&format!("{:04x}", c.version), &format!("{:04x}", c.cipher), &format!("{:04x}", c.group), &flaws.join(",")]);
    }

    fn quic(&mut self, p: &Packet, time: f64) {
        let key = (p.transport, p.to, p.from);
        if let Some(asking) = self.asking.get_mut(&key) {
            if let Some(pieces) = quic::crypto_frames(p.content, Some(&asking.called)) {
                asking.pieces.add(pieces);
                // The key comes last and may be in the next packet.
                if let Some(choice) = tls::server_hello_message(&asking.pieces.start()).filter(|c| c.group != 0) {
                    self.secure(key, &choice);
                }
            }
            return;
        }
        let Some(pieces) = quic::crypto_frames(p.content, None) else { return };
        let key = (p.transport, p.from, p.to);
        if !self.hellos.contains_key(&key) {
            Self::make_room(&mut self.hellos, &self.own);
        }
        let w = self.hellos.entry(key).or_insert_with(|| Waiting { since: time, sequence: 0, pieces: Default::default(), named: false });
        w.pieces.add(pieces);
        let start = w.pieces.start();
        let inspected = tls::inspect_client_hello_message(&start, true);
        let meta = ClientMeta { how: "quic", is_whole: inspected.is_whole, offers_newest: inspected.offers_newest, ja4: inspected.ja4 };
        self.finish(key, inspected.hello, &meta, quic::destination(p.content).unwrap_or_default(), time);
    }

    fn finish(&mut self, key: Pair, hello: tls::Hello, meta: &ClientMeta, called: &[u8], time: f64) {
        let already_named = self.hellos.get(&key).is_some_and(|w| w.named);
        let (local, remote) = self.local_remote(key.1, key.2);
        match hello {
            tls::Hello::Partial => return,
            // Stands in for the real name, which is encrypted.
            tls::Hello::Server(Some(name)) if name == "cloudflare-ech.com" => {
                if !already_named {
                    self.line("hidden", key.0, local, remote, &[]);
                }
            }
            // An address is no name, but could be made to look like where the connection goes.
            tls::Hello::Server(Some(name)) if name.parse::<IpAddr>().is_ok() => {}
            tls::Hello::Server(Some(name)) => {
                if !already_named {
                    self.line("name", key.0, local, remote, &[&name, meta.how]);
                }
            }
            tls::Hello::Server(None) => {}
            tls::Hello::Other => {
                self.hellos.remove(&key);
                return;
            }
        }
        if let Some(fp) = &meta.ja4 {
            self.line("ja4", key.0, local, remote, &[fp]);
        }
        if !self.asking.contains_key(&key) {
            Self::make_room(&mut self.asking, &self.own);
            self.asking.insert(key, Asking { since: time, offers_newest: meta.offers_newest, called: called.to_vec(), pieces: Default::default() });
        }
        if meta.is_whole {
            self.hellos.remove(&key);
        } else if let Some(w) = self.hellos.get_mut(&key) {
            w.named = true;
        }
    }

    /// Strangers go first, so that they cannot push out what this computer has asked.
    fn make_room<T>(waiting: &mut HashMap<Pair, T>, own: &HashSet<IpAddr>) {
        if waiting.len() >= MOST_WAITING {
            waiting.retain(|key, _| own.contains(&key.1.ip()));
            if waiting.len() >= MOST_WAITING {
                waiting.clear();
            }
        }
    }

    fn dns(&mut self, p: &Packet, time: f64) {
        self.dns_message(p.from, p.to, p.content, time);
    }

    /// Parses one or more RFC 1035 2-byte length-prefixed DNS messages carried over TCP port 53.
    fn dns_tcp(&mut self, p: &Packet, time: f64) -> bool {
        let b = p.content;
        let (mut at, mut parsed) = (0usize, false);
        for _ in 0..16 {
            let Some(len) = packet::be16(b, at).map(usize::from) else { break };
            if len < 12 {
                break;
            }
            let start = at + 2;
            let end = (start + len).min(b.len());
            if start >= end {
                break;
            }
            if self.dns_message(p.from, p.to, &b[start..end], time) {
                parsed = true;
            }
            if start + len > b.len() {
                break;
            }
            at = start + len;
        }
        parsed
    }

    fn dns_message(&mut self, from: SocketAddr, to: SocketAddr, content: &[u8], time: f64) -> bool {
        // Only what this computer asks. Others could otherwise make up both questions and answers.
        let Some((id, is_answer)) = dns::number(content) else { return false };
        if if is_answer { !self.questions.contains_key(&(to, from, id)) } else { !self.own.is_empty() && !self.own.contains(&from.ip()) } {
            return false;
        }
        let Some(m) = dns::parse(content) else { return false };
        if !m.is_answer {
            if !self.questions.contains_key(&(from, to, m.id)) {
                Self::bound_map(&mut self.questions, MOST_WAITING, time, DNS_PATIENCE, |q| q.since);
            }
            // Asked again: the time counts from the first.
            self.questions.entry((from, to, m.id)).or_insert(Question { since: time, name: m.name, kind: m.kind });
            return true;
        }
        let Some(q) = self.questions.remove(&(to, from, m.id)) else { return false };
        if q.name != m.name {
            return false;
        }
        let outcome = match m.code {
            0 => "ok",
            3 => "missing",
            _ => "failed",
        };
        let mut addresses = String::with_capacity(m.addresses.len() * 16);
        for (i, addr) in m.addresses.iter().enumerate() {
            if i > 0 {
                addresses.push(',');
            }
            let _ = write!(addresses, "{addr}");
        }
        self.answer(from, outcome, time - q.since, &q, &addresses);
        true
    }

    fn answer(&mut self, server: SocketAddr, outcome: &str, seconds: f64, q: &Question, addresses: &str) {
        let kind = dns::kind_name(q.kind);
        self.lines.push(format!("dns\t{}\t{outcome}\t{:.2}\t{kind}\t{}\t{addresses}", server.ip(), seconds * 1000.0, q.name));
    }
}

/// The address that an IP packet says it comes from.
fn sender(b: &[u8]) -> Option<IpAddr> {
    match b.first()? >> 4 {
        4 => Some(<[u8; 4]>::try_from(b.get(12..16)?).ok()?.into()),
        6 => Some(<[u8; 16]>::try_from(b.get(8..24)?).ok()?.into()),
        _ => None,
    }
}

fn http_host(b: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&b[..b.len().min(4096)]);
    let host = text.split("\r\n").skip(1).find_map(parse_host_header)?;
    clean_http_host(&host)
}

fn http_host_line(b: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&b[..b.len().min(4096)]);
    let host = text.split("\r\n").find_map(parse_host_header)?;
    clean_http_host(&host)
}

fn parse_host_header(line: &str) -> Option<String> {
    let (field, value) = line.split_once(':')?;
    field.eq_ignore_ascii_case("host").then(|| value.trim().to_owned())
}

fn clean_http_host(host: &str) -> Option<String> {
    let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |h| h.0);
    // An address is no name.
    if name.parse::<std::net::IpAddr>().is_ok() { None } else { tls::clean(name) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{protocols::tests::ssh_packet, quic::tests::{crypto, seal, seal_answer}, testing::*};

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
        let without_ja4 = |p: &[Vec<u8>]| lines(p).into_iter().filter(|l| !l.starts_with("ja4\t")).collect::<Vec<_>>();
        assert_eq!(without_ja4(&split), ["name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t443\texample.com\ttls"]);
        assert!(lines(&split).iter().any(|l| l.starts_with("ja4\ttcp\t10.0.0.2\t50000\t9.9.9.9\t443\t")));
        // In the wrong order, with the beginning sent twice, and where the numbers start over
        assert_eq!(lines(&[split[1].clone(), split[0].clone()]), lines(&split));
        assert_eq!(lines(&[split[0].clone(), split[0].clone(), split[1].clone()]), lines(&split));
        let part = |port: u16, sequence: u32, range: std::ops::Range<usize>| tcp(false, 50000, port, sequence, PUSH, &hello[range]);
        assert_eq!(lines(&[part(443, u32::MAX - 99, 0..700), part(443, 1300, 1400..hello.len()), part(443, 600, 700..1400)]), lines(&split));
        assert_eq!(without_ja4(&[part(8443, 1, 0..1400), part(8443, 1401, 1400..hello.len())]).len(), 1);
        // The end of something else must not be joined on.
        let wrong = [split[0].clone(), tcp(false, 50000, 443, 9999, PUSH, &hello[1400..])];
        assert!(lines(&wrong).is_empty());
        assert_eq!(without_ja4(&[tcp(true, 5, 443, 1, PUSH, &client_hello("a.se", 0))]), ["name\ttcp\tfd00::2\t5\t2a00::9\t443\ta.se\ttls"]);
        assert_eq!(without_ja4(&[tcp(false, 5, 443, 1, PUSH, &client_hello("cloudflare-ech.com", 0))]), ["hidden\ttcp\t10.0.0.2\t5\t9.9.9.9\t443"]);
    }

    #[test]
    fn tells_who_opened_a_connection() {
        let (mut inward, mut outward) = (tcp(false, 22, 50000, 1, 0x12, b""), tcp_back(50000, 443, 0x12));
        let mut a = Analysis::default();
        a.take(&inward, 0.0);
        assert!(a.lines.is_empty()); // Not known which end is ours
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        a.take(&inward, 0.0);
        a.take(&outward, 0.0);
        assert_eq!(a.lines, ["opened\ttcp\t10.0.0.2\t22\t9.9.9.9\t50000\tin", "opened\ttcp\t10.0.0.2\t50000\t9.9.9.9\t443\tout"]);
        // Only asking, which strangers do all the time
        (inward[33], outward[33]) = (2, 2);
        a.take(&inward, 0.0);
        a.take(&outward, 0.0);
        assert_eq!(a.lines.len(), 2);
    }

    #[test]
    fn tells_what_the_server_chose() {
        let random = [&[7; 24][..], b"DOWNGRD\x01"].concat();
        let old = tcp_answer(50000, 443, &server_hello(0xc02f, &random, &[]));
        let ends = "tcp\t10.0.0.2\t50000\t9.9.9.9\t443";
        // Asked for by an app that can do better, and by one nobody has heard
        let hello = tcp(false, 50000, 443, 1, PUSH, &client_hello("a.se", 0));
        assert_eq!(lines(&[hello, old.clone()]).into_iter().filter(|l| l.starts_with("secure\t")).collect::<Vec<_>>(), [format!("secure\t{ends}\t0303\tc02f\t0000\tdowngraded")]);
        // Made to look like an answer, where nobody has asked or after the real one
        assert!(lines(&[old]).is_empty());
        let (hello, weak) = (tcp(false, 50000, 443, 1, PUSH, &client_hello("a.se", 0)), tcp_answer(50000, 443, &server_hello(0x0005, &[7; 32], &[])));
        let good = tcp_answer(50000, 443, &server_hello(0x1301, &[7; 32], &[(43, &[3, 4]), (51, &[0, 0x1d])]));
        assert_eq!(lines(&[hello, weak, good]).into_iter().filter(|l| l.starts_with("secure\t")).collect::<Vec<_>>(), [format!("secure\t{ends}\t0303\t0005\t0000\t")]);
        // Someone who connects to this computer
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        a.take(&tcp_answer(443, 50000, &client_hello("a.se", 0)), 0.0);
        a.take(&tcp(false, 443, 50000, 1, PUSH, &server_hello(0x1301, &[7; 32], &[(51, &[0, 0x1d])])), 0.0);
        assert_eq!(a.lines.into_iter().filter(|l| l.starts_with("secure\t")).collect::<Vec<_>>(), ["secure\ttcp\t10.0.0.2\t443\t9.9.9.9\t50000\t0304\t1301\t001d\t"]);
    }

    #[test]
    fn opens_the_answer_over_quic() {
        let hello = &client_hello("a.se", 0)[5..];
        let answer = &server_hello(0x1301, &[7; 32], &[(43, &[3, 4]), (51, &[&[0x11, 0xec, 4, 0x60][..], &[9; 1120]].concat())])[5..];
        let asks = udp(false, 6000, 443, &seal(&[1; 8], 0, &crypto(0, hello)));
        let (first, second) = (udp_back(6000, 443, &seal_answer(&[1; 8], &crypto(0, &answer[..45]))), udp_back(6000, 443, &seal_answer(&[1; 8], &crypto(45, &answer[45..]))));
        let found = lines(&[asks, first.clone(), second.clone(), second]);
        assert_eq!(found.into_iter().filter(|l| l.starts_with("secure\t")).collect::<Vec<_>>(), ["secure\tudp\t10.0.0.2\t6000\t9.9.9.9\t443\t0304\t1301\t11ec\t"]);
        assert!(lines(&[first]).is_empty());
    }

    #[test]
    fn tells_why_there_is_no_encryption() {
        let (here, there) = (tcp(false, 50000, 443, 1, PUSH, &[0x15, 3, 3, 0, 2, 2, 48]), tcp_answer(50000, 443, &[0x15, 3, 3, 0, 2, 2, 40]));
        let ends = "tcp\t10.0.0.2\t50000\t9.9.9.9\t443";
        assert_eq!(lines(&[here.clone(), here]), [format!("alert\t{ends}\t48\there")]);
        assert_eq!(lines(&[there]), [format!("alert\t{ends}\t40\tthere")]);
    }

    #[test]
    fn names_a_quic_connection() {
        let hello = &client_hello("www.youtube.com", 1700)[5..];
        let packets = [
            udp(false, 6000, 443, &seal(&[1; 8], 0, &crypto(0, &hello[..1000]))),
            udp(false, 6000, 443, &seal(&[1; 8], 1, &crypto(1000, &hello[1000..]))),
        ];
        let found = lines(&packets);
        assert_eq!(found.iter().filter(|l| l.starts_with("name\t")).cloned().collect::<Vec<_>>(), ["name\tudp\t10.0.0.2\t6000\t9.9.9.9\t443\twww.youtube.com\tquic"]);
        assert!(found.iter().any(|l| l.starts_with("ja4\tudp\t10.0.0.2\t6000\t9.9.9.9\t443\tq")));
    }

    #[test]
    fn tells_who_is_at_the_other_end_of_an_open_port() {
        let mut a = Analysis::default();
        let (out, back) = (udp(false, 51820, 51820, &[4; 40]), udp_back(51820, 51820, &[4; 40]));
        a.take(&out, 0.0);
        assert!(a.lines.is_empty()); // Cannot tell which end is ours
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        for (i, p) in [&out, &back, &out, &back].iter().enumerate() {
            a.take(p, i as f64);
        }
        assert_eq!(a.lines, ["peer\tudp\t10.0.0.2\t51820\t9.9.9.9\t51820"]);
        a.take(&back, 6.0);
        assert_eq!(a.lines.len(), 1); // Anyone can send something
        a.take(&out, 6.0);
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

    fn tcp_answer(local: u16, remote: u16, content: &[u8]) -> Vec<u8> {
        let mut p = tcp_back(local, remote, PUSH);
        p.extend(content);
        let length = (p.len() as u16).to_be_bytes();
        p[2..4].copy_from_slice(&length);
        p
    }

    #[test]
    fn follows_ssh() {
        let modern = ssh_packet(["curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com,aes128-cbc", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256"]);
        let old = ssh_packet(["curve25519-sha256", "ssh-ed25519", "aes128-cbc", "aes128-cbc", "hmac-sha2-256", "hmac-sha2-256"]);
        let talk = |server: &[u8]| lines(&[
            tcp(false, 50000, 2222, 1, PUSH, b"SSH-2.0-OpenSSH_9.9\r\n"), tcp_answer(50000, 2222, &[b"SSH-2.0-x\r\n", server].concat()),
            tcp(false, 50000, 2222, 22, PUSH, &modern), tcp(false, 50000, 2222, 22, PUSH, &modern),
        ]);
        let ends = "tcp\t10.0.0.2\t50000\t9.9.9.9\t2222";
        assert_eq!(talk(&modern), [format!("speaks\t{ends}\tssh"), format!("shell\t{ends}\taes256-gcm@openssh.com\t")]);
        assert_eq!(talk(&old)[1], format!("shell\t{ends}\taes128-cbc\taes128-cbc"));
        assert_eq!(lines(&[tcp_answer(50000, 22, b"SSH-1.5-old\n")])[1], "shell\ttcp\t10.0.0.2\t50000\t9.9.9.9\t22\t\tSSH 1");
    }

    #[test]
    fn tells_of_passwords_once_and_never_which() {
        let login = tcp(false, 50000, 8080, 1, PUSH, b"GET / HTTP/1.1\r\nHost: a.se\r\nAuthorization: Basic c2VjcmV0\r\n\r\n");
        let found = lines(&[login.clone(), login]);
        assert_eq!(found.iter().filter(|l| l.starts_with("password")).collect::<Vec<_>>(), ["password\ttcp\t10.0.0.2\t50000\t9.9.9.9\t8080\tHTTP"]);
        assert!(!found.join("").contains("c2VjcmV0"));
        assert_eq!(lines(&[tcp(false, 5000, 21, 1, PUSH, b"USER me\r\n"), tcp(false, 5000, 21, 9, PUSH, b"PASS hunter2\r\n")]), ["password\ttcp\t10.0.0.2\t5000\t9.9.9.9\t21\tFTP"]);
        assert!(lines(&[tcp(false, 5000, 21, 1, PUSH, b"USER anonymous\r\n"), tcp(false, 5000, 21, 9, PUSH, b"PASS me@a.se\r\n")]).is_empty());
        let (start, wants) = (tcp(false, 50000, 5432, 1, PUSH, &[0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f]), tcp_answer(50000, 5432, &[b'R', 0, 0, 0, 8, 0, 0, 0, 3]));
        assert!(lines(std::slice::from_ref(&wants)).is_empty());
        // A server that sends what an app would
        let same = b"GET / HTTP/1.1\r\nHost: a.se\r\nAuthorization: Basic c2VjcmV0\r\n\r\n";
        assert!(!lines(&[tcp_answer(50000, 80, same), tcp_answer(50000, 80, b"*2\r\n$4\r\nauth\r\n$1\r\na\r\n")]).join("").contains("password"));
        assert_eq!(lines(&[start, wants])[1..], ["password\ttcp\t10.0.0.2\t50000\t9.9.9.9\t5432\tPostgreSQL"]);
    }

    #[test]
    fn recognises_protocols_on_any_port() {
        assert_eq!(lines(&[tcp(false, 50000, 7000, 1, PUSH, b"*1\r\n$4\r\nPING\r\n")]), ["speaks\ttcp\t10.0.0.2\t50000\t9.9.9.9\t7000\tredis"]);
        assert_eq!(lines(&[tcp(false, 50000, 7000, 1, PUSH, &[0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f])]), ["speaks\ttcp\t10.0.0.2\t50000\t9.9.9.9\t7000\tpostgres"]);
        assert_eq!(lines(&[tcp_answer(50000, 80, b"HTTP/1.1 503 Busy\r\n")]), ["weberror\ttcp\t10.0.0.2\t50000\t9.9.9.9\t80\t503"]);
    }

    #[test]
    fn notices_tunnels_without_answers() {
        let (ask, answer) = ([&[1, 0, 0, 0][..], &[7; 144]].concat(), [&[2, 0, 0, 0][..], &[7; 88]].concat());
        let mut a = Analysis::default();
        a.take(&udp(false, 51820, 51820, &ask), 0.0);
        a.take(&udp_back(51820, 51820, &answer), 0.1);
        a.take(&udp(false, 51820, 51820, &ask), 1.0);
        a.take(&udp(false, 51820, 51820, &ask), 4.0);
        a.clean_up(6.5);
        a.clean_up(60.0);
        let ends = "udp\t10.0.0.2\t51820\t9.9.9.9\t51820\twireguard";
        assert_eq!(a.lines, [format!("tunnel\t{ends}\tok"), format!("tunnel\t{ends}\ttimeout")]);

        // Someone who knocks on a closed door
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        a.take(&udp_back(51820, 40000, &ask), 0.0);
        a.clean_up(10.0);
        assert!(!a.lines.iter().any(|l| l.starts_with("tunnel")));
    }

    #[test]
    fn notices_two_devices_with_one_address() {
        let packet = |device: u8| [&[0, 1, 8, 0, 6, 4, 0, 2][..], &[2, 0, 0, 0, 0, device], &[10, 0, 0, 1], &[0; 10]].concat();
        let talk = |times: &[(u8, f64)]| {
            let mut a = Analysis::default();
            times.iter().for_each(|(device, time)| a.arp(&packet(*device), *time));
            a.lines.retain(|l| !l.starts_with("card"));
            a.lines
        };
        // Handed over to another device
        assert!(talk(&[(1, 0.0), (1, 1.0), (2, 2.0), (2, 50.0)]).is_empty());
        // One that sleeps, while another answers for it
        assert!(talk(&[(1, 0.0), (2, 2.0), (1, 500.0)]).is_empty());
        assert_eq!(talk(&[(1, 0.0), (2, 2.0), (1, 5.0), (2, 6.0), (1, 7.0)]), ["conflict\t10.0.0.1\t02:00:00:00:00:01,02:00:00:00:00:02"]);
    }

    #[test]
    fn made_up_addresses_do_not_hide_a_conflict() {
        let packet = |device: u8, address: [u8; 4]| [&[0, 1, 8, 0, 6, 4, 0, 2][..], &[2, 0, 0, 0, 0, device], &address, &[0; 10]].concat();
        let mut a = Analysis::default();
        a.set_network(HashSet::new(), vec![(u32::from_be_bytes([10, 0, 0, 2]), 0xffff_ff00)]);
        for (time, device) in [(0.0, 1), (2.0, 2), (4.0, 1), (6.0, 2)] {
            a.arp(&packet(device, [10, 0, 0, 1]), time);
            for i in 0..5000u16 {
                a.arp(&packet(9, [172, 16, (i >> 8) as u8, i as u8]), time + 1.0);
            }
        }
        assert_eq!(a.lines.iter().filter(|l| l.starts_with("conflict")).count(), 1);
        assert_eq!(a.devices.len(), 1);
    }

    #[test]
    fn tells_which_card_has_an_address() {
        let packet = |device: u8, last: u8| [&[0, 1, 8, 0, 6, 4, 0, 1][..], &[2, 0, 0, 0, 0, device], &[10, 0, 0, last], &[0; 10]].concat();
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        a.set_network([[2, 0, 0, 0, 0, 2]].into(), vec![(u32::from_be_bytes([10, 0, 0, 2]), 0xffff_ff00)]);
        // This computer, another one twice, and the one that takes over its address.
        for (device, last, time) in [(2, 2, 0.0), (7, 7, 0.0), (7, 7, 100.0), (8, 7, 200.0), (7, 7, 201.0), (8, 7, 202.0)] {
            a.arp(&packet(device, last), time);
        }
        a.lines.retain(|l| l.starts_with("card"));
        assert_eq!(a.lines, ["card\t10.0.0.7\t02:00:00:00:00:07", "card\t10.0.0.7\t02:00:00:00:00:08"]);
    }

    #[test]
    fn tells_the_card_of_those_that_say_their_name() {
        let says = |from: [u8; 4], about: [u8; 4]| {
            let mut p = udp(false, 5353, 5353, &dns_answer(0, "phone.local", 0, &[IpAddr::from(about)]));
            p[12..16].copy_from_slice(&from);
            p
        };
        let (phone, other, own) = ([2, 0, 0, 0, 0, 7], [2, 0, 0, 0, 0, 8], [2, 0, 0, 0, 0, 2]);
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        a.set_network([own].into(), vec![(u32::from_be_bytes([10, 0, 0, 2]), 0xffff_ff00)]);
        a.take_from(phone, &says([10, 0, 0, 7], [10, 0, 0, 7]), 0.0);
        a.take_from(phone, &says([10, 0, 0, 7], [10, 0, 0, 7]), 100.0);
        // This computer, one that names another, one from another network, and one where the card is not known.
        a.take_from(own, &says([10, 0, 0, 2], [10, 0, 0, 2]), 100.0);
        a.take_from(other, &says([10, 0, 0, 8], [10, 0, 0, 9]), 100.0);
        a.take_from(other, &says([10, 0, 1, 8], [10, 0, 1, 8]), 100.0);
        a.take(&says([10, 0, 0, 6], [10, 0, 0, 6]), 100.0);
        a.lines.retain(|l| l.starts_with("card"));
        assert_eq!(a.lines, ["card\t10.0.0.7\t02:00:00:00:00:07", "card\t10.0.0.8\t02:00:00:00:00:08"]);
        // ARP knows better, and is not contradicted afterwards.
        a.lines.clear();
        a.arp(&[&[0, 1, 8, 0, 6, 4, 0, 1][..], &other, &[10, 0, 0, 7], &[0; 10]].concat(), 101.0);
        a.take_from(phone, &says([10, 0, 0, 7], [10, 0, 0, 7]), 300.0);
        assert_eq!(a.lines, ["card\t10.0.0.7\t02:00:00:00:00:08"]);
        // Over IPv6, which says nothing about IPv4 but by what is in it.
        let b = dns_answer(0, "pad.local", 0, &["10.0.0.5".parse().unwrap()]);
        let mut p = udp(true, 5353, 5353, &b);
        p[8..24].copy_from_slice(&[&[0xfe, 0x80][..], &[0; 13], &[5]].concat());
        a.lines.clear();
        a.take_from([2, 0, 0, 0, 0, 5], &p, 301.0);
        assert_eq!(a.lines, ["card\t10.0.0.5\t02:00:00:00:00:05", "device\t10.0.0.5\tpad.local"]);
        // Many made-up ones do not fill the memory.
        a.set_network([own].into(), vec![]);
        for i in 0..5000u16 {
            let [x, y] = i.to_be_bytes();
            a.take_from(other, &says([10, 9, x, y], [10, 9, x, y]), 400.0);
        }
        assert!(a.introduced.len() <= MOST_WAITING);
    }

    #[test]
    fn others_cannot_send_in_this_computers_name() {
        let (own, other) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap(), "fd00::2".parse().unwrap()].into());
        a.set_network([own].into(), vec![]);
        let (welcome, hello) = (tcp(false, 50000, 443, 1, 0x12, b""), tcp(true, 50000, 443, 1, PUSH, &client_hello("a.se", 0)));
        a.take_from(other, &welcome, 0.0);
        a.take_from(other, &hello, 0.0);
        assert!(a.lines.is_empty());
        a.take_from(own, &welcome, 0.0);
        a.take_from(own, &hello, 0.0);
        a.take_from(other, &tcp_back(50001, 443, 0x12), 0.0);
        assert_eq!(a.lines.iter().filter(|l| !l.starts_with("ja4\t")).count(), 3);
    }

    #[test]
    fn only_believes_answers_to_what_was_asked_here() {
        let mut question = dns_answer(7, "www.apple.com", 0, &[]);
        question[2] = 1;
        let answer = dns_answer(7, "www.apple.com", 0, &["6.6.6.6".parse().unwrap()]);
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        // Between others, and asked of this computer
        let (mut asks, mut answers) = (udp(false, 5000, 53, &question), udp_back(5000, 53, &answer));
        (asks[15], answers[19]) = (77, 77);
        for p in [asks, answers, udp_back(53, 5000, &question)] {
            a.take(&p, 0.0);
        }
        a.clean_up(10.0);
        assert!(a.lines.is_empty());
        a.take(&udp(false, 5000, 53, &question), 11.0);
        a.take(&udp_back(5000, 53, &answer), 11.1);
        assert!(a.lines.iter().any(|l| l.starts_with("dns\t9.9.9.9\tok")));
    }

    #[test]
    fn an_address_is_no_name() {
        assert!(lines(&[tcp(false, 5, 443, 1, PUSH, &client_hello("17.253.144.10", 0))]).iter().all(|l| !l.starts_with("name\t")));
    }

    #[test]
    fn notices_large_icmp_and_unusual_protocols() {
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        // Normal 56-byte ping stays silent.
        let small = ip(false, 1, &[&[8, 0, 0, 0, 0, 1, 0, 1][..], &[0x41; 56]].concat(), false);
        a.take_on("en0", &small, 0.0);
        assert!(a.lines.is_empty());
        // Large ICMP payload (e.g. tunnel) is reported with its interface.
        let large = ip(false, 1, &[&[8, 0, 0, 0, 0, 1, 0, 2][..], &[0x42; 300]].concat(), false);
        a.take_on("en0", &large, 1.0);
        assert_eq!(a.lines, ["icmp\t9.9.9.9\t2\t356\t300\ten0"]);
        // Unusual IP protocol (GRE = 47) is reported after 3 packets with its interface.
        a.lines.clear();
        let gre = ip(false, 47, &[0; 64], false);
        for i in 0..3 {
            a.take_on("utun4", &gre, 2.0 + i as f64);
        }
        assert_eq!(a.lines, ["rawproto\t9.9.9.9\t47\t3\t192\tutun4"]);
        // Unusual L2 EtherType is reported after 3 frames or >= 512 bytes, rate-limited to 60s.
        a.lines.clear();
        let dst = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        a.l2("en0", dst, 0x88b5, 64, 10.0);
        a.l2("en0", dst, 0x88b5, 64, 11.0);
        assert!(a.lines.is_empty());
        a.l2("en0", dst, 0x88b5, 64, 12.0);
        a.l2("en0", dst, 0x88b5, 64, 13.0);
        assert_eq!(a.lines, ["l2\t88b5\tff:ff:ff:ff:ff:ff\t3\t192\ten0"]);
        // Single large frame (>= 512 bytes) triggers immediately.
        a.lines.clear();
        a.l2("en0", [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 0x0842, 600, 15.0);
        assert_eq!(a.lines, ["l2\t0842\taa:bb:cc:dd:ee:ff\t1\t600\ten0"]);
        a.clean_up(100.0);
        assert!(a.l2_flows.is_empty());
    }

    #[test]
    fn strangers_cannot_push_out_what_is_waiting() {
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        let hello = client_hello("a.se", 0);
        a.take(&tcp(false, 50000, 443, 1, PUSH, &hello), 0.0);
        for i in 0..10_000u32 {
            let mut p = tcp_answer(443, i as u16, &hello);
            p[12..16].copy_from_slice(&i.to_be_bytes());
            a.take(&p, 0.1);
        }
        a.lines.clear();
        a.take(&tcp_answer(50000, 443, &server_hello(0x1301, &[7; 32], &[(51, &[0, 0x1d])])), 0.2);
        assert_eq!(a.lines.len(), 1);
    }

    #[test]
    fn strangers_cannot_fill_the_memory() {
        let mut a = Analysis::default();
        for i in 0..100_000u32 {
            let mut p = tcp(false, i as u16, 21, 1, PUSH, b"USER anonymous\r\n");
            p[12..16].copy_from_slice(&i.to_be_bytes());
            a.take(&p, 1.0);
        }
        assert!(a.said.len() <= MOST_WAITING);
        for i in 0..1000u32 {
            a.take(&tcp(false, 50000, 443, i * 5000, PUSH, &[99; 4000]), 1.0);
        }
        assert_eq!(a.strays.len(), MOST_STRAYS);
        let hello = client_hello("a.se", 0);
        for i in 0..10_000u32 {
            let mut p = tcp(false, i as u16, 443, 1, PUSH, &hello);
            p[12..16].copy_from_slice(&i.to_be_bytes());
            a.take(&p, 1.0);
        }
        assert!(!a.asking.is_empty() && a.asking.len() <= MOST_WAITING);
        a.clean_up(10.0);
        assert!(a.asking.is_empty() && a.strays.is_empty());
    }

    #[test]
    fn devices_can_only_name_themselves() {
        let announce = |address: [u8; 4], name: &str| {
            let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, name.len() as u8];
            b.extend(name.bytes());
            b.extend(b"\x05local\0\0\x01\x80\x01\0\0\0\x78\0\x04");
            b.extend(address);
            udp(false, 5353, 5353, &b) // From 10.0.0.2
        };
        let mut a = Analysis::default();
        for p in [announce([10, 0, 0, 2], "printer"), announce([10, 0, 0, 2], "printer"), announce([10, 0, 0, 9], "router"), announce([10, 0, 0, 2], "other")] {
            a.take(&p, 0.0);
        }
        assert_eq!(a.lines, ["device\t10.0.0.2\tprinter.local", "device\t10.0.0.2\tother.local"]);
        // Someone on the internet, about a device on the local network.
        let mut p = udp(false, 5353, 5353, &dns_answer(0, "nas.local", 0, &["fd00::7".parse().unwrap()]));
        let mut a = Analysis::default();
        for sender in [[9, 9, 9, 9], [10, 0, 0, 2]] {
            assert!(a.lines.is_empty());
            p[12..16].copy_from_slice(&sender);
            a.take(&p, 0.0);
        }
        assert_eq!(a.lines, ["device\tfd00::7\tnas.local"]);
    }

    #[test]
    fn tells_what_could_not_be_delivered() {
        let sent = udp(false, 50000, 9999, b"hello");
        let mut a = Analysis::default();
        let news = ip(false, 1, &[&[3, 1, 0, 0, 0, 0, 0, 0][..], &sent].concat(), true);
        a.take(&news, 0.0);
        assert!(a.lines.is_empty()); // Not known to be ours
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        a.take(&news, 0.0);
        assert_eq!(a.lines, ["undelivered\tudp\t10.0.0.2\t50000\t9.9.9.9\t9999\thost"]);
    }

    #[test]
    fn nonsense_is_harmless() {
        let mut x = 12345u64;
        let mut random = || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
        let seeds = [
            tcp(false, 50000, 443, 1, PUSH, &client_hello("example.com", 300)), udp(true, 1, 53, &dns_answer(1, "a.b.c", 0, &["1.2.3.4".parse().unwrap()])),
            udp(false, 1, 443, &seal(&[1; 8], 0, &crypto(0, b"abc"))),
            tcp(false, 443, 5, 1, ACK, &[0x16, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3, 1, 1, 1]), tcp_back(50000, 443, 0x12),
            tcp_answer(50000, 443, &server_hello(0x1301, &[7; 32], &[(51, &[0, 0x1d, 0, 2, 1, 1]), (43, &[3, 4])])), tcp_answer(50000, 443, &[0x15, 3, 3, 0, 2, 2, 40]),
            udp_back(1, 443, &seal_answer(&[1; 8], &crypto(0, &server_hello(0x1301, &[7; 32], &[(51, &[0, 0x1d])])[5..]))), udp(false, 1, 443, &seal(&[1; 8], 0, &crypto(0, &client_hello("b.se", 0)[5..]))),
            tcp(false, 5, 22, 1, PUSH, &[b"SSH-2.0-x\r\n", ssh_packet(["a", "b", "c", "c", "d", "d"]).as_slice()].concat()),
            tcp(false, 22, 5, 1, PUSH, &[b"SSH-2.0-x\r\n", ssh_packet(["a", "b", "c", "c", "d", "d"]).as_slice()].concat()),
            tcp(false, 5, 1883, 1, PUSH, b"\x10\x14\0\x04MQTT\x04\xc2\0\0"), tcp(false, 5, 6379, 1, PUSH, b"*2\r\n$4\r\nauth\r\n$1\r\na\r\n"),
            tcp(false, 3306, 5, 1, PUSH, &[&[0x0f, 0, 0, 0, 10][..], b"8.4.0\0", &[1; 8]].concat()), tcp(false, 5, 80, 1, PUSH, b"POST / HTTP/1.1\r\nHost: a\r\n\r\npassword=b"),
            ip(false, 1, &[&[3, 1, 0, 0, 0, 0, 0, 0][..], &udp(false, 5, 6, b"hello")].concat(), true), udp(false, 5353, 5353, &dns_answer(0, "a.local", 0, &["10.0.0.2".parse().unwrap()])),
            udp(false, 1194, 1194, &[&[0x38; 9][..], &[0; 5]].concat()), tcp(false, 5, 5432, 1, PUSH, &[&[0, 0, 0, 16, 0, 3, 0, 0][..], b"user\0me\0"].concat()),
        ];
        let mut a = Analysis::default();
        for i in 0..200_000u64 {
            let mut p = seeds[i as usize % seeds.len()].clone();
            for _ in 0..random() % 6 { let at = random() as usize % p.len(); p[at] = random() as u8; }
            p.truncate(random() as usize % (p.len() + 1));
            a.take(&p, i as f64 * 0.001);
            a.arp(p.get(20..).unwrap_or(&[]), i as f64 * 0.001);
        }
        a.clean_up(1e6);
        assert!(a.lines.iter().all(|l| !l.contains('\n')));
    }

    #[test]
    fn split_client_hello_with_early_sni_still_emits_ja4_without_duplicate_name() {
        // Build a ClientHello where SNI precedes a 1500-byte padding extension, like post-quantum TLS 1.3 hellos.
        let sni_host = b"pq.example.com";
        let mut ext = vec![0, 0];
        let entry_len = (sni_host.len() + 3) as u16;
        ext.extend((entry_len + 2).to_be_bytes());
        ext.extend(entry_len.to_be_bytes());
        ext.push(0);
        ext.extend((sni_host.len() as u16).to_be_bytes());
        ext.extend(sni_host);
        // Large trailing extension (e.g. key_share / padding).
        ext.extend([0, 21]);
        ext.extend(1500u16.to_be_bytes());
        ext.extend([0u8; 1500]);

        let mut body = vec![3, 3];
        body.extend([1; 32]);
        body.push(0); // session_id
        body.extend([0, 4, 0x13, 1, 0x13, 2, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(&ext);

        let mut msg = vec![1, 0];
        msg.extend((body.len() as u16).to_be_bytes());
        msg.extend(&body);

        let mut rec = vec![0x16, 3, 1];
        rec.extend((msg.len() as u16).to_be_bytes());
        rec.extend(&msg);

        let split = 200; // Packet 1 includes SNI, Packet 2 finishes the ClientHello.
        let mut a = Analysis::default();
        a.take(&tcp(false, 50000, 443, 100, PUSH, &rec[..split]), 1.0);
        assert_eq!(a.lines.iter().filter(|l| l.starts_with("name\t")).count(), 1);
        assert_eq!(a.lines.iter().filter(|l| l.starts_with("ja4\t")).count(), 0);

        a.take(&tcp(false, 50000, 443, 100 + split as u32, PUSH, &rec[split..]), 1.1);
        assert_eq!(a.lines.iter().filter(|l| l.starts_with("name\t")).count(), 1);
        assert_eq!(a.lines.iter().filter(|l| l.starts_with("ja4\t")).count(), 1);
    }

    #[test]
    fn incoming_tls_and_http_normalize_local_and_remote_endpoints() {
        let mut a = Analysis::default();
        // Destination in testing::tcp is 9.9.9.9; treat it as this computer so the packet is incoming.
        a.set_own(["9.9.9.9".parse().unwrap()].into());
        a.take(&tcp(false, 54321, 443, 1, PUSH, &client_hello("local.example.com", 0)), 1.0);
        let name = a.lines.iter().find(|l| l.starts_with("name\t")).unwrap();
        let ja4 = a.lines.iter().find(|l| l.starts_with("ja4\t")).unwrap();
        assert!(name.starts_with("name\ttcp\t9.9.9.9\t443\t10.0.0.2\t54321\tlocal.example.com\ttls"), "{name}");
        assert!(ja4.starts_with("ja4\ttcp\t9.9.9.9\t443\t10.0.0.2\t54321\t"), "{ja4}");
    }

    #[test]
    fn rejects_short_ipv4_and_tcp_headers() {
        let mut short_ip = tcp(false, 50000, 443, 1, PUSH, b"hello");
        short_ip[0] = 0x40; // IHL = 0 (< 5)
        assert!(crate::packet::ip_packet(&short_ip).is_none());
        let mut short_tcp = tcp(false, 50000, 443, 1, PUSH, b"hello");
        short_tcp[20 + 12] = 0x40; // TCP data offset = 4 (< 5)
        assert!(crate::packet::parse(&short_tcp).is_none());
    }

    #[test]
    fn parses_dns_over_tcp_and_unusual_icmp_and_esp() {
        // DNS over TCP (RFC 1035 2-byte length prefix).
        let mut q = dns_answer(9, "tcp-dns.example", 0, &[]);
        q[2] = 1;
        let a_msg = dns_answer(9, "tcp-dns.example", 0, &["5.6.7.8".parse().unwrap()]);
        let frame = |m: &[u8]| [((m.len() as u16).to_be_bytes()).as_slice(), m].concat();
        let out = lines(&[tcp(false, 50000, 53, 1, PUSH, &frame(&q)), tcp_answer(50000, 53, &frame(&a_msg))]);
        assert_eq!(out, ["dns\t9.9.9.9\tok\t10.00\tA\ttcp-dns.example\t5.6.7.8"]);

        // Sustained >64B ICMP Echo smuggling (10 packets of 80 bytes) triggers even below 128B.
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        let mid_ping = ip(false, 1, &[&[8, 0, 0, 0, 0, 1, 0, 1][..], &[0x41; 80]].concat(), false);
        for i in 0..9 {
            a.take_on("en0", &mid_ping, i as f64);
        }
        assert!(a.lines.is_empty());
        a.take_on("en0", &mid_ping, 9.0);
        assert_eq!(a.lines, ["icmp\t9.9.9.9\t10\t800\t80\ten0"]);

        // Unusual non-echo ICMPv4 type (Timestamp = 13) triggers after 3 packets.
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        let ts = ip(false, 1, &[&[13, 0, 0, 0, 0, 1, 0, 1][..], &[0; 12]].concat(), false);
        for i in 0..3 {
            a.take_on("en0", &ts, i as f64);
        }
        assert_eq!(a.lines, ["icmp\t9.9.9.9\t3\t36\t12\ten0"]);

        // Raw IPsec ESP (protocol 50) is reported via rawproto.
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        let esp = ip(false, 50, &[0xde; 200], false);
        for i in 0..3 {
            a.take_on("en0", &esp, i as f64);
        }
        assert_eq!(a.lines, ["rawproto\t9.9.9.9\t50\t3\t600\ten0"]);

        // IPv6 with Hop-by-Hop extension header wrapping TLS ClientHello still yields SNI.
        let inner_tcp = tcp(true, 50000, 443, 1, PUSH, &client_hello("hbh.example", 0));
        let hop_by_hop = [6u8, 0, 0, 0, 0, 0, 0, 0]; // Next Header = TCP (6), Hdr Ext Len = 0 (8 bytes)
        let v6_hbh = ip(true, 0, &[hop_by_hop.as_slice(), &inner_tcp[40..]].concat(), false);
        let hbh_lines = lines(&[v6_hbh]);
        assert!(hbh_lines.iter().any(|l| l == "name\ttcp\tfd00::2\t50000\t2a00::9\t443\thbh.example\ttls"), "{hbh_lines:?}");

        // Multi-record split TLS ClientHello on a non-standard port (9999) still yields SNI.
        let full_msg = &client_hello("split-rec.example", 0)[5..];
        let rec1 = [&[0x16u8, 3, 1], &((20u16).to_be_bytes())[..], &full_msg[..20]].concat();
        let rec2 = [&[0x16u8, 3, 1], &(((full_msg.len() - 20) as u16).to_be_bytes())[..], &full_msg[20..]].concat();
        let split_lines = lines(&[
            tcp(false, 50000, 9999, 10, PUSH, &rec1),
            tcp(false, 50000, 9999, 10 + rec1.len() as u32, PUSH, &rec2),
        ]);
        assert!(split_lines.iter().any(|l| l == "name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t9999\tsplit-rec.example\ttls"), "{split_lines:?}");

        // Tiny 4-byte split TLS record header on port 4443 still yields SNI.
        let raw_hello = client_hello("tiny-hdr.example", 0);
        let tiny_lines = lines(&[
            tcp(false, 50000, 4443, 1, PUSH, &raw_hello[..4]),
            tcp(false, 50000, 4443, 5, PUSH, &raw_hello[4..]),
        ]);
        assert!(tiny_lines.iter().any(|l| l == "name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t4443\ttiny-hdr.example\ttls"), "{tiny_lines:?}");

        // QUIC Initial on a non-standard port (4443) still yields SNI.
        let q_hello = &client_hello("alt-quic.example", 0)[5..];
        let q_lines = lines(&[udp(false, 50000, 4443, &seal(&[2; 8], 0, &crypto(0, q_hello)))]);
        assert!(q_lines.iter().any(|l| l == "name\tudp\t10.0.0.2\t50000\t9.9.9.9\t4443\talt-quic.example\tquic"), "{q_lines:?}");

        // Fragmented IPv4 ICMP Echo (MF=1 with only 16B payload in frag 1) still triggers immediately.
        let mut frag_icmp = ip(false, 1, &[&[8, 0, 0, 0, 0, 1, 0, 1][..], &[0x58; 16]].concat(), false);
        frag_icmp[6] = 0x20; // MF=1, offset=0
        let mut a = Analysis::default();
        a.set_own(["10.0.0.2".parse().unwrap()].into());
        a.take_on("en0", &frag_icmp, 1.0);
        assert_eq!(a.lines, ["icmp\t9.9.9.9\t1\t16\t16\ten0"]);

        // Split HTTP GET with Host + Basic Auth in segment 2 is detected.
        let split_get = lines(&[
            tcp(false, 50000, 80, 1, PUSH, b"GET / HTTP/1.1\r\nUser-Agent: test\r\n"),
            tcp(false, 50000, 80, 35, PUSH, b"Host: splitget.example\r\nAuthorization: Basic c2VjcmV0\r\n\r\n"),
        ]);
        assert!(split_get.contains(&"name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t80\tsplitget.example\thttp".into()), "{split_get:?}");
        assert!(split_get.contains(&"password\ttcp\t10.0.0.2\t50000\t9.9.9.9\t80\tHTTP".into()), "{split_get:?}");

        // HTTP CONNECT proxy tunnel + Proxy-Authorization: Basic is detected.
        let connect = lines(&[tcp(false, 50000, 3128, 1, PUSH, b"CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n")]);
        assert!(connect.contains(&"name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t3128\ttunnel.example\thttp".into()), "{connect:?}");
        assert!(connect.contains(&"password\ttcp\t10.0.0.2\t50000\t9.9.9.9\t3128\tHTTP".into()), "{connect:?}");

        // HTTP POST with spaced JSON password and non-standard port FTP PASS are detected.
        let spaced = lines(&[tcp(false, 50000, 80, 1, PUSH, b"POST / HTTP/1.1\r\nHost: sp.example\r\n\r\n{\"password\" : \"secret\"}")]);
        assert!(spaced.contains(&"password\ttcp\t10.0.0.2\t50000\t9.9.9.9\t80\tHTTP".into()), "{spaced:?}");
        let alt_ftp = lines(&[tcp(false, 50000, 2121, 1, PUSH, b"PASS hunter2\r\n")]);
        assert_eq!(alt_ftp, ["password\ttcp\t10.0.0.2\t50000\t9.9.9.9\t2121\tFTP"]);
    }
}
