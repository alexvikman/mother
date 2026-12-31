//! The program the kernel runs on every packet. Only the few packets that say something about names,
//! encryption or broken connections are copied to us, so ordinary traffic costs next to nothing.

use libc::bpf_insn;

/// Enough for a ClientHello with post-quantum keys.
pub const SNAP: u32 = 4096;
/// Enough for addresses and ports.
const SAMPLE: u32 = 96;
/// Enough to recognise what is spoken.
const LITTLE: u32 = 512;

const LD_IMM: u16 = 0x00;
const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_W_IND: u16 = 0x40;
const LD_H_IND: u16 = 0x48;
const LD_B_IND: u16 = 0x50;
const LD_MEM: u16 = 0x60;
const LDX_IMM: u16 = 0x01;
const LDX_MSH: u16 = 0xb1; // X = 4 * (byte & 15), the length of an IPv4 header
const ST: u16 = 0x02;
const ADD: u16 = 0x04;
const AND: u16 = 0x54;
const RSH: u16 = 0x74;
const ADD_X: u16 = 0x0c;
const TAX: u16 = 0x07;
const TXA: u16 = 0x87;
const JEQ: u16 = 0x15;
const JGT: u16 = 0x25;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;

#[derive(Clone, Copy, PartialEq)]
enum To {
    Next,
    Label(&'static str),
}

/// Code, number and where to go when it fits and when it does not.
type Step = (u16, u32, Option<(To, To)>);

#[derive(Default)]
struct Assembler {
    code: Vec<Step>,
    labels: Vec<(&'static str, usize)>,
}

impl Assembler {
    fn op(&mut self, code: u16, k: u32) {
        self.code.push((code, k, None));
    }
    fn jump(&mut self, code: u16, k: u32, yes: To, no: To) {
        self.code.push((code, k, Some((yes, no))));
    }
    fn label(&mut self, name: &'static str) {
        self.labels.push((name, self.code.len()));
    }
    fn finish(self) -> Vec<bpf_insn> {
        let offset = |from: usize, to: To| match to {
            To::Next => 0,
            To::Label(name) => {
                let target = self.labels.iter().find(|l| l.0 == name).expect("label").1;
                u8::try_from(target - from - 1).expect("jump too long")
            }
        };
        let build = |(i, &(code, k, jump)): (usize, &Step)| {
            let (jt, jf) = jump.map_or((0, 0), |(yes, no)| (offset(i, yes), offset(i, no)));
            bpf_insn { code, jt, jf, k }
        };
        self.code.iter().enumerate().map(build).collect()
    }
}

/// `link` is the length of the header before the IP packet.
pub fn program(link: u32) -> Vec<bpf_insn> {
    use To::{Label as L, Next};
    let mut a = Assembler::default();

    if link == 14 {
        a.op(LD_H_ABS, 12);
        a.jump(JEQ, 0x0800, L("v4?"), Next);
        a.jump(JEQ, 0x86dd, L("v6?"), Next);
        a.jump(JEQ, 0x0806, L("arp"), Next);
        a.jump(JEQ, 0x8100, Next, L("l2_check")); // 802.1Q VLAN: inspect inner EtherType
        a.op(LD_H_ABS, 16);
        a.jump(JEQ, 0x0800, L("vlan_v4"), Next);
        a.jump(JEQ, 0x86dd, L("vlan_v6"), Next);
        a.jump(JEQ, 0x0806, L("arp"), Next);
        a.label("l2_check");
        // IEEE 802.3 length frames (<= 1500, e.g. STP/LLC) and routine link-layer protocols are dropped;
        // unusual non-IP/non-ARP EtherTypes are sampled (header only) for inspection.
        a.jump(JGT, 0x05dc, Next, L("l2_drop"));
        for routine in [
            0x8035, // RARP
            0x8100, // Nested 802.1Q VLAN
            0x8808, // Ethernet Flow Control (PAUSE)
            0x8809, // Slow Protocols (LACP)
            0x8863, // PPPoE Discovery
            0x8864, // PPPoE Session
            0x888e, // EAPOL (802.1X / Wi-Fi)
            0x88a8, // 802.1ad QinQ
            0x88c7, // 802.11i Pre-Authentication
            0x88cc, // LLDP
            0x88f7, // PTP
            0x890d, // 802.11 TDLS
            0x9000, // Ethernet Loopback
        ] {
            a.jump(JEQ, routine, L("l2_drop"), Next);
        }
        a.op(RET, SAMPLE);
        a.label("arp");
        a.op(RET, LITTLE);
        a.label("l2_drop");
        a.op(RET, 0);

        // 802.1Q VLAN-tagged IPv4/IPv6: add 4 bytes to X so all indexed loads below hit the inner transport header.
        a.label("vlan_v4");
        a.op(LD_B_ABS, 18);
        a.op(AND, 0xf0);
        a.jump(JEQ, 0x40, Next, L("ip_drop"));
        a.op(LD_H_ABS, 18 + 6);
        a.jump(JSET, 0x1fff, L("ip_drop"), Next);
        a.op(LD_H_ABS, 18 + 4);
        a.op(ST, 4); // M4: IPv4 identification for UDP peer sampling
        a.op(LDX_MSH, 18);
        a.op(TXA, 0);
        a.op(ADD, 4);
        a.op(TAX, 0);
        a.op(LD_B_ABS, 18 + 9);
        a.jump(JEQ, 6, L("tcp"), L("v4_proto"));

        a.label("vlan_v6");
        a.op(LD_B_ABS, 18);
        a.op(AND, 0xf0);
        a.jump(JEQ, 0x60, Next, L("ip_drop"));
        a.op(LD_IMM, 0);
        a.op(ST, 4); // M4: no IPv4 ID
        a.op(LDX_IMM, 44); // 4-byte VLAN tag + 40-byte IPv6 header
        a.op(LD_B_ABS, 18 + 6);
        a.jump(JEQ, 6, L("tcp"), L("v6_proto"));
    }

    a.label("v4?");
    a.op(LD_B_ABS, link);
    a.op(AND, 0xf0);
    a.jump(JEQ, 0x40, Next, if link == 14 { L("ip_drop") } else { L("v6?") });
    a.op(LD_H_ABS, link + 6);
    a.jump(JSET, 0x1fff, L("ip_drop"), Next); // Later fragments have no ports
    a.op(LD_H_ABS, link + 4);
    a.op(ST, 4); // M4: IPv4 identification for UDP peer sampling
    a.op(LDX_MSH, link);
    a.op(LD_B_ABS, link + 9);
    a.jump(JEQ, 6, L("tcp"), Next);
    a.label("v4_proto");
    a.jump(JEQ, 17, L("udp"), Next);
    a.jump(JEQ, 1, L("icmp4"), Next);
    for routine in [0, 2] {
        a.jump(JEQ, routine, L("ip_drop"), Next); // Reserved / IGMP
    }
    a.op(RET, SNAP); // Unusual IPv4 protocols (GRE, ESP, AH, SCTP, IP-in-IP, etc.)

    a.label("v6?");
    a.op(LD_B_ABS, link);
    a.op(AND, 0xf0);
    a.jump(JEQ, 0x60, Next, L("ip_drop"));
    a.op(LD_IMM, 0);
    a.op(ST, 4); // M4: no IPv4 ID
    a.op(LDX_IMM, 40);
    a.op(LD_B_ABS, link + 6);
    a.jump(JEQ, 6, L("tcp"), Next);
    a.label("v6_proto");
    a.jump(JEQ, 17, L("udp"), Next);
    a.jump(JEQ, 58, L("icmp6"), Next);
    a.jump(JEQ, 2, L("ip_drop"), Next); // IGMP
    // IPv6 extension headers (0=Hop-by-Hop, 43=Routing, 44=Fragment, 60=DestOpts) and unusual protocols (GRE, ESP, etc.)
    // pass to userspace where `packet::ip_packet` walks extension headers.
    a.op(RET, SNAP);

    a.label("ip_drop");
    a.op(RET, 0);

    // X is the length of the IP header (+4 for 802.1Q VLAN) from here on.
    a.label("tcp");
    a.op(LD_B_IND, link + 13);
    a.jump(JSET, 0x05, L("keep"), Next); // Reset, or done sending
    a.jump(JSET, 0x02, Next, L("content"));
    a.jump(JSET, 0x10, L("little"), Next); // The answer to a connection being opened, which tells who asked for it
    a.label("content");
    a.op(ST, 0); // M0: flags
    a.op(LD_H_IND, link);
    a.op(ST, 2); // M2: source port
    a.op(LD_H_IND, link + 2);
    a.op(ST, 1); // M1: destination port
    a.op(LD_B_IND, link + 12);
    a.op(AND, 0xf0);
    a.op(RSH, 2);
    a.op(ADD_X, 0);
    a.op(TAX, 0);
    // X now points at the content. Reading past the end of a packet drops it.
    a.op(LD_B_IND, link);
    a.op(ST, 3); // M3: first payload byte
    a.op(LD_MEM, 1);
    a.jump(JEQ, 53, L("keep"), Next); // DNS over TCP
    a.op(LD_MEM, 2);
    a.jump(JEQ, 53, L("keep"), Next);
    a.op(LD_MEM, 3);
    a.jump(JEQ, 0x17, L("drop"), Next); // Encrypted content
    a.jump(JEQ, 0x16, L("hello"), Next);
    a.jump(JEQ, 0x15, L("alert?"), Next);
    a.jump(JEQ, 0, L("zero"), L("pushed?"));
    a.label("hello");
    // Check TLS record version (0x03 0x00..=0x04) before reading byte 5 so split headers and multi-record
    // ClientHellos are kept on any port when pushed, without letting arbitrary 0x16 bytes bypass filtering.
    a.op(LD_B_IND, link + 1);
    a.jump(JEQ, 3, Next, L("pushed?"));
    a.op(LD_B_IND, link + 2);
    a.jump(JGT, 4, L("pushed?"), Next);
    a.op(LD_MEM, 0);
    a.jump(JSET, 0x08, L("keep"), Next); // Pushed TLS handshake record (split header or multi-record ClientHello)
    a.op(LD_B_IND, link + 5);
    a.jump(JEQ, 1, L("keep"), Next); // ClientHello
    a.jump(JEQ, 2, L("keep"), L("drop")); // ServerHello
    a.label("alert?");
    a.op(LD_H_IND, link + 3);
    a.jump(JEQ, 2, L("little"), L("pushed?")); // Why there will be no encryption. Longer ones are encrypted themselves
    a.label("zero");
    a.op(LD_MEM, 1);
    for port in crate::tls::PORTS {
        a.jump(JEQ, port.into(), L("pushed?"), Next);
    }
    a.op(LD_B_IND, link + 5);
    a.jump(JEQ, 20, L("keep"), Next); // SSH, choosing its algorithms
    a.op(LD_W_IND, link + 4);
    a.jump(JEQ, 0x0003_0000, L("little"), Next); // Hello to PostgreSQL
    a.jump(JEQ, 0x04d2_162f, L("little"), L("drop")); // The same, asking for encryption
    a.label("pushed?");
    // What begins a conversation fits in one packet, or ends with one that was pushed. Most of a large transfer is not.
    a.op(LD_MEM, 0);
    a.jump(JSET, 0x08, L("pushed"), Next);
    a.op(LD_MEM, 1);
    a.jump(JEQ, 80, L("words"), L("drop"));
    a.label("pushed");
    a.op(LD_MEM, 1);
    for port in crate::tls::PORTS {
        a.jump(JEQ, port.into(), L("keep"), Next); // The end of a ClientHello that did not fit in one packet
    }
    for port in [21, 25, 110, 143, 587] {
        a.jump(JEQ, port, L("little"), Next); // Files and mail, where passwords may be sent as they are
    }
    a.label("words");
    a.op(LD_W_IND, link);
    for method in crate::protocols::HTTP_METHODS {
        a.jump(JEQ, u32::from_be_bytes(*method), L("keep"), Next);
    }
    a.jump(JEQ, u32::from_be_bytes(*b"SSH-"), L("keep"), Next);
    a.jump(JEQ, u32::from_be_bytes(*b"HTTP"), L("answer"), Next);
    a.jump(JEQ, 0x5200_0000, L("postgres"), Next);
    a.op(AND, 0xff00_ffff);
    a.jump(JEQ, 0x2a00_0d0a, L("redis"), Next); // "*2\r\n"
    a.op(AND, 0xff);
    a.jump(JEQ, 0, Next, L("text_auth?"));
    a.op(LD_B_IND, link + 4);
    a.jump(JEQ, 10, L("little"), L("text_auth?")); // The greeting of MySQL
    a.label("text_auth?");
    // Cleartext FTP/SMTP/POP3 auth commands on non-standard ports (e.g. 2121, 2525).
    a.op(LD_W_IND, link);
    a.op(AND, 0xdfdf_dfdf);
    for word in [b"PASS", b"AUTH", b"USER"] {
        a.jump(JEQ, u32::from_be_bytes(*word), L("little"), Next);
    }
    a.label("mqtt?");
    a.op(LD_B_IND, link);
    a.jump(JEQ, 0x10, Next, L("http_body?"));
    for at in [4, 5] {
        a.op(LD_W_IND, link + at); // Depends on how many bytes the length takes
        a.jump(JEQ, u32::from_be_bytes(*b"MQTT"), L("little"), Next);
    }
    a.label("http_body?");
    // Split HTTP headers or POST bodies on common HTTP/proxy ports arrive in a pushed continuation segment.
    a.op(LD_MEM, 0);
    a.jump(JSET, 0x08, Next, L("drop"));
    a.op(LD_MEM, 1);
    for port in [80, 3128, 8000, 8080] {
        a.jump(JEQ, port, L("little"), Next);
    }
    a.op(RET, 0);
    a.label("answer");
    a.op(LD_B_IND, link + 9);
    a.jump(JEQ, u32::from(b'4'), L("little"), Next);
    a.jump(JEQ, u32::from(b'5'), L("little"), L("drop"));
    a.label("postgres");
    a.op(LD_W_IND, link + 5);
    a.jump(JEQ, 3, L("little"), L("drop"));
    a.label("redis");
    // Only the commands that begin a conversation, as there can be thousands of others every second.
    a.op(LD_W_IND, link + 8);
    a.op(AND, 0xdfdf_dfdf);
    for command in [b"AUTH", b"HELL", b"CLIE", b"PING", b"SELE"] {
        a.jump(JEQ, u32::from_be_bytes(*command), L("little"), Next);
    }
    a.op(RET, 0);

    a.label("udp");
    a.op(LD_H_IND, link);
    a.jump(JEQ, 53, L("keep"), Next);
    a.jump(JEQ, 5353, L("keep"), Next); // Devices on the local network that say what they are called
    a.op(LD_H_IND, link + 2);
    a.jump(JEQ, 53, L("keep"), Next);
    a.op(LD_H_IND, link + 4);
    a.jump(JGT, 11, Next, L("sample")); // Short UDP (< 4 payload bytes) cannot be QUIC/WireGuard/OpenVPN; still sample peer
    // QUIC Initial (v1: 0xc? + version 1, v2: 0xd? + version 0x6b3343cf) on any port.
    a.op(LD_B_IND, link + 8);
    a.op(AND, 0xf0);
    a.jump(JEQ, 0xc0, L("quic_v1"), Next);
    a.jump(JEQ, 0xd0, L("quic_v2"), L("tunnel?"));
    a.label("quic_v1");
    a.op(LD_W_IND, link + 9);
    a.jump(JEQ, 0x0000_0001, L("keep"), L("sample"));
    a.label("quic_v2");
    a.op(LD_W_IND, link + 9);
    a.jump(JEQ, 0x6b33_43cf, L("keep"), L("sample"));
    a.label("tunnel?");
    a.op(LD_W_IND, link + 8);
    a.jump(JEQ, 0x0100_0000, L("little"), Next); // WireGuard asks
    a.jump(JEQ, 0x0200_0000, L("little"), Next); // and answers
    a.op(LD_B_IND, link + 8);
    a.jump(JEQ, 0x38, L("small?"), Next); // The same for OpenVPN
    a.jump(JEQ, 0x40, L("small?"), L("sample"));
    a.label("small?");
    a.op(LD_H_IND, link + 4);
    a.jump(JGT, 168, L("sample"), L("little"));

    a.label("icmp4");
    a.op(LD_B_IND, link);
    for kind in [3, 11] {
        a.jump(JEQ, kind, L("little"), Next); // Could not be delivered
    }
    for kind in [0, 8] {
        a.jump(JEQ, kind, L("keep"), Next); // Echo request / reply
    }
    // Routine ICMPv4 control messages are dropped; other types (Timestamp, Mask, custom) are kept for inspection.
    for routine in [4, 5, 9, 10, 12] {
        a.jump(JEQ, routine, L("drop"), Next);
    }
    a.op(RET, SNAP);

    a.label("icmp6");
    a.op(LD_B_IND, link);
    for kind in [1, 3] {
        a.jump(JEQ, kind, L("little"), Next); // Could not be delivered
    }
    for kind in [128, 129] {
        a.jump(JEQ, kind, L("keep"), Next); // Echo request / reply
    }
    // Routine ICMPv6 control, MLD, and NDP messages are dropped; other types are kept for inspection.
    for routine in [2, 4, 130, 131, 132, 133, 134, 135, 136, 137, 143] {
        a.jump(JEQ, routine, L("drop"), Next);
    }
    a.op(RET, SNAP);

    // The kernel does not know who an app talks to through an open UDP port, such as a VPN.
    // Sample via UDP checksum (works for short/fixed payloads), IPv4 ID (works under TX checksum offload),
    // and payload bytes (works for encrypted traffic).
    a.label("sample");
    a.op(LD_H_IND, link + 6);
    a.jump(JEQ, 0, L("sample_id"), Next);
    a.jump(JSET, 0x7f, L("sample_id"), L("sample_hit"));
    a.label("sample_id");
    a.op(LD_MEM, 4);
    a.jump(JEQ, 0, L("sample_body"), Next);
    a.jump(JSET, 0x7f, L("sample_body"), L("sample_hit"));
    a.label("sample_body");
    a.op(LD_H_IND, link + 8 + 16);
    a.jump(JSET, 0x3f, L("drop"), Next);
    a.label("sample_hit");
    a.op(RET, SAMPLE);
    a.label("drop");
    a.op(RET, 0);
    a.label("little");
    a.op(RET, LITTLE);
    a.label("keep");
    a.op(RET, SNAP);
    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::*;

    #[link(name = "pcap")]
    unsafe extern "C" {
        fn bpf_filter(program: *const bpf_insn, packet: *const u8, wire: u32, captured: u32) -> u32;
        fn bpf_validate(program: *const bpf_insn, length: i32) -> i32;
    }

    fn run_len(link: usize, framed: &[u8]) -> u32 {
        let p = program(link as u32);
        assert_eq!(unsafe { bpf_validate(p.as_ptr(), p.len() as i32) }, 1);
        unsafe { bpf_filter(p.as_ptr(), framed.as_ptr(), framed.len() as u32, framed.len() as u32) }
    }

    fn runs(link: usize, framed: &[u8]) -> bool {
        run_len(link, framed) > 0
    }

    fn keeps(packet: &[u8]) -> bool {
        let eth_header = |packet: &[u8]| {
            let mut h = vec![0u8; 14];
            match packet.first().map(|b| b >> 4) {
                Some(4) => h[12..14].copy_from_slice(&[0x08, 0x00]),
                Some(6) => h[12..14].copy_from_slice(&[0x86, 0xdd]),
                _ => {}
            }
            h
        };
        let results: Vec<_> = [0usize, 4, 14]
            .iter()
            .map(|&link| {
                let prefix = if link == 14 { eth_header(packet) } else { vec![0u8; link] };
                runs(link, &[prefix, packet.to_vec()].concat())
            })
            .collect();
        assert!(results.iter().all(|r| *r == results[0]));
        results[0]
    }

    #[test]
    fn keeps_only_what_is_needed() {
        for v6 in [false, true] {
            let hello = client_hello("example.com", 0);
            assert!(keeps(&tcp(v6, 50000, 443, 1, PUSH, &hello)));
            assert!(keeps(&tcp(v6, 50000, 8443, 1, PUSH, &hello)));
            assert!(keeps(&tcp(v6, 443, 50000, 1, ACK, &[0x16, 3, 3, 0, 90, 2, 0, 0])));
            for port in crate::tls::PORTS {
                assert!(keeps(&tcp(v6, 50000, port, 1, PUSH, b"rest of a hello")) && keeps(&tcp(v6, 50000, port, 1, PUSH, b"\0rest of a hello")));
            }
            assert!(keeps(&tcp(v6, 443, 50000, 1, RESET, b"")));
            assert!(keeps(&tcp(v6, 50000, 443, 1, FINISH, b"")));
            assert!(keeps(&tcp(v6, 50000, 80, 1, PUSH, b"GET / HTTP/1.1\r\n")));
            assert!(keeps(&udp(v6, 50000, 53, b"query")));
            assert!(keeps(&udp(v6, 53, 50000, b"answer")));
            assert!(keeps(&udp(v6, 50000, 443, &[0xc3, 0, 0, 0, 1])));
            assert!(keeps(&udp(v6, 50000, 853, &[0xc3, 0, 0, 0, 1])));
            assert!(keeps(&udp(v6, 50000, 8443, &[0xc3, 0, 0, 0, 1])));
            assert!(keeps(&udp(v6, 50000, 55555, &[0xc3, 0, 0, 0, 1])), "QUIC v1 on any port");
            assert!(keeps(&udp(v6, 50000, 55555, &[0xd1, 0x6b, 0x33, 0x43, 0xcf])), "QUIC v2 on any port");
            assert!(keeps(&udp(v6, 853, 50000, &[0xc1, 0, 0, 0, 1])) && keeps(&udp(v6, 8443, 50000, &[0xd1, 0x6b, 0x33, 0x43, 0xcf])));
            assert!(!keeps(&udp(v6, 50000, 55555, &[0xc3, 9, 9, 9, 9])), "non-QUIC 0xc3 drops");
            assert!(keeps(&tcp(v6, 50000, 80, 1, PUSH, b"user=a&password=secret")));
            assert!(!keeps(&tcp(v6, 50000, 80, 1, ACK, b"bulk upload without push")));

            assert!(keeps(&tcp(v6, 443, 50000, 1, 0x12, b"")) && !keeps(&tcp(v6, 50000, 443, 1, 0x02, b"")));
            assert!(keeps(&tcp(v6, 50000, 443, 1, 0x02, &hello))); // Sent along with the question
            assert!(keeps(&tcp(v6, 50000, 9999, 1, PUSH, &[0x16, 3, 1, 0, 10])), "split TLS header on any port");
            assert!(keeps(&tcp(v6, 50000, 9999, 1, PUSH, &[0x16, 3, 1, 0, 10, 99, 99, 99])), "multi-record ClientHello continuation on any port");
            assert!(keeps(&tcp(v6, 443, 50000, 1, ACK, &[0x15, 3, 3, 0, 2, 2, 40])) && !keeps(&tcp(v6, 443, 50000, 1, PUSH, &[0x15, 3, 3, 0, 26, 2, 40])));
            assert!(keeps(&udp(v6, 443, 50000, &[0xc1, 0, 0, 0, 1])) && keeps(&udp(v6, 443, 50000, &[0xd1, 0x6b, 0x33, 0x43, 0xcf])));
            assert!(!keeps(&udp(v6, 443, 50000, &[0xe1, 0, 0, 0, 1])) && !keeps(&udp(v6, 443, 50000, &[0x41, 0, 0, 0, 1])));

            assert!(!keeps(&tcp(v6, 50000, 443, 1, ACK, b"")));
            assert!(!keeps(&tcp(v6, 50000, 443, 1, PUSH, &[0x17, 3, 3, 1, 0, 9])));
            assert!(!keeps(&tcp(v6, 50000, 443, 1, ACK, b"middle of an upload")));
            assert!(!keeps(&tcp(v6, 443, 50000, 1, PUSH, b"a download")));
            assert!(!keeps(&tcp(v6, 80, 50000, 1, PUSH, b"HTTP/1.1 200 OK")));

            // Recognised on any port
            let pushed = |content: &[u8]| keeps(&tcp(v6, 50000, 9999, 1, PUSH, content));
            for start in [&b"GET / HTTP/1.1"[..], b"SSH-2.0-x\r\n", b"HTTP/1.1 404 Not Found", b"HTTP/1.1 500 Oh", b"*2\r\n$4\r\nauth\r\n", b"\x10\x14\0\x04MQTT\x04\xc2", b"\x10\x94\x01\0\x04MQTT\x04\xc2",
                          &[0x4a, 0, 0, 0, 10, b'8', b'.'], &[0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f], &[0, 0, 0, 30, 0, 3, 0, 0, b'u'], &[b'R', 0, 0, 0, 8, 0, 0, 0, 3]] {
                assert!(pushed(start), "{start:?}");
            }
            assert!(keeps(&tcp(v6, 22, 50000, 1, ACK, &[0, 0, 5, 0, 4, 20, 1, 2])));
            assert!(keeps(&tcp(v6, 50000, 21, 1, PUSH, b"PASS x\r\n")));
            assert!(keeps(&tcp(v6, 50000, 80, 1, ACK, b"GET /long")));
            assert!(keeps(&udp(v6, 50000, 5000, &[1, 0, 0, 0, 9])));
            assert!(keeps(&udp(v6, 50000, 443, &[1, 0, 0, 0, 9])));
            assert!(keeps(&udp(v6, 5000, 50000, &[2, 0, 0, 0, 9])));
            assert!(keeps(&udp(v6, 50000, 5000, &[0x38; 14])));
            for start in [&b"HTTP/1.1 200 OK"[..], b"*3\r\n$3\r\nSET\r\n", b"something", b"a", &[0, 0, 0, 8, 1, 2, 3, 4], &[b'R', 0, 0, 0, 8, 0, 0, 0, 0], &[0x4a, 0, 0, 0, 9, 9], &[0x10; 12]] {
                assert!(!pushed(start), "{start:?}");
            }
            assert!(!keeps(&tcp(v6, 50000, 9999, 1, ACK, b"SSH-2.0-x middle of something")));
            assert!(!keeps(&udp(v6, 50000, 5000, &[0x38; 1000])));
            assert!(!keeps(&udp(v6, 50000, 443, &[0x43, 1, 2, 3])));
            assert!(!keeps(&udp(v6, 50000, 5000, b"something")));
            let sampled = (0..=255u8).filter(|i| keeps(&udp(v6, 50000, 5000, &[[0; 17].as_slice(), &[*i, 0]].concat()))).count();
            assert_eq!(sampled, 4);
        }
        for (v6, protocol, kept, other) in [
            (false, 1, &[0, 3, 8, 11, 13, 14][..], &[4, 5, 9, 10, 12][..]),
            (true, 58, &[1, 3, 128, 129, 200][..], &[2, 4, 130, 133, 135, 136, 143][..]),
        ] {
            assert!(kept.iter().all(|kind| keeps(&ip(v6, protocol, &[&[*kind][..], &[0; 40]].concat(), false))));
            assert!(!other.iter().any(|kind| keeps(&ip(v6, protocol, &[&[*kind][..], &[0; 40]].concat(), false))));
        }
        // Unusual raw IP protocols (GRE=47, ESP=50, SCTP=132) pass; IPv4 proto 0 and IGMP=2 drop.
        // IPv6 Next Header 0 (Hop-by-Hop) and other extension headers pass so userspace can walk them.
        for proto in [47, 50, 132] {
            assert!(keeps(&ip(false, proto, &[0; 40], false)));
            assert!(keeps(&ip(true, proto, &[0; 40], false)));
        }
        assert!(!keeps(&ip(false, 0, &[0; 40], false)));
        assert!(keeps(&ip(true, 0, &[0; 40], false)), "IPv6 Hop-by-Hop must not be dropped");
        assert!(!keeps(&ip(false, 2, &[0; 40], false)) && !keeps(&ip(true, 2, &[0; 40], false)));
        // DNS over TCP port 53 (with payload) passes in both directions; empty ACKs drop.
        for v6 in [false, true] {
            assert!(keeps(&tcp(v6, 50000, 53, 1, PUSH, b"\x00\x10query_bytes_here")));
            assert!(keeps(&tcp(v6, 53, 50000, 1, ACK, b"\x00\x10answer_bytes_here")));
            assert!(!keeps(&tcp(v6, 50000, 53, 1, ACK, b"")));
        }
        // Short unconnected UDP packets (< 18 B) are sampled via UDP checksum and IPv4 ID.
        let csum_sampled = (1..=255u16).filter(|&csum| {
            let mut p = udp(true, 50000, 5000, b"hi");
            p[40 + 6..40 + 8].copy_from_slice(&csum.to_be_bytes());
            keeps(&p)
        }).count();
        assert_eq!(csum_sampled, 1, "1 in 128 for checksum 1..=255 (128)");
        let id_sampled = (1..=255u16).filter(|&id| {
            let mut p = udp(false, 50000, 5000, b"hi");
            p[4..6].copy_from_slice(&id.to_be_bytes());
            keeps(&p)
        }).count();
        assert_eq!(id_sampled, 1, "1 in 128 for IPv4 ID 1..=255 (128)");

        assert!(keeps(&udp(false, 5353, 5353, b"hello")) && !keeps(&udp(false, 50000, 5353, b"hello")));
        let l2 = |kind: [u8; 2], first: u8| [&[9; 12][..], &kind, &[first, 1, 8, 0, 6, 4, 0, 1], &[0; 20]].concat();
        // ARP passes on Ethernet with LITTLE snaplen, not on tunnel links.
        assert_eq!(run_len(14, &l2([0x08, 0x06], 0)), LITTLE);
        assert!(!runs(4, &l2([0x08, 0x06], 0)));
        // 802.1Q VLAN-tagged IPv4/IPv6/ARP frames are filtered just like untagged frames.
        let vlan = |inner_eth: [u8; 2], payload: &[u8]| [&[9; 12][..], &[0x81, 0x00, 0x00, 0x0a], &inner_eth, payload].concat();
        assert_eq!(run_len(14, &vlan([0x08, 0x00], &tcp(false, 50000, 443, 1, PUSH, &client_hello("vlan.example", 0)))), SNAP);
        assert_eq!(run_len(14, &vlan([0x86, 0xdd], &udp(true, 50000, 53, b"query"))), SNAP);
        assert_eq!(run_len(14, &vlan([0x08, 0x06], &[0; 28])), LITTLE);
        assert!(!runs(14, &vlan([0x08, 0x00], &tcp(false, 50000, 443, 1, PUSH, &[0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5]))));
        assert!(!runs(14, &vlan([0x81, 0x00], &[0; 20])));
        // IEEE 802.3 length frames and routine L2 EtherTypes are dropped.
        for routine in [0x0040u16, 0x05dc, 0x8035, 0x8808, 0x8809, 0x8863, 0x8864, 0x888e, 0x88a8, 0x88c7, 0x88cc, 0x88f7, 0x890d, 0x9000] {
            assert!(!runs(14, &l2(routine.to_be_bytes(), 0)), "routine EtherType {routine:#06x} should drop");
        }
        // Unusual L2 EtherTypes are sampled with SAMPLE snaplen, even if payload starts with 0x45 or 0x60.
        for unusual in [0x0807u16, 0x0842, 0x88a2, 0x88b5] {
            for first in [0x00u8, 0x45, 0x60] {
                assert_eq!(run_len(14, &l2(unusual.to_be_bytes(), first)), SAMPLE, "unusual EtherType {unusual:#06x} first={first:#04x}");
            }
        }
        // Malformed IPv4 EtherType with non-IPv4 payload drops.
        assert!(!runs(14, &l2([0x08, 0x00], 0x60)));
        assert!(!runs(14, &l2([0x86, 0xdd], 0x45)));
        assert!(!keeps(&[0; 60]));
        assert!(!keeps(&[]));
    }
}
