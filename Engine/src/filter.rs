//! The program the kernel runs on every packet. Only the few packets that say something about names,
//! encryption or broken connections are copied to us, so ordinary traffic costs next to nothing.

use libc::bpf_insn;

/// Enough for a ClientHello with post-quantum keys.
pub const SNAP: u32 = 4096;
/// Enough for addresses and ports.
const SAMPLE: u32 = 96;

const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_W_IND: u16 = 0x40;
const LD_H_IND: u16 = 0x48;
const LD_B_IND: u16 = 0x50;
const LD_MEM: u16 = 0x60;
const LDX_IMM: u16 = 0x01;
const LDX_MSH: u16 = 0xb1; // X = 4 * (byte & 15), the length of an IPv4 header
const ST: u16 = 0x02;
const AND: u16 = 0x54;
const RSH: u16 = 0x74;
const ADD_X: u16 = 0x0c;
const TAX: u16 = 0x07;
const JEQ: u16 = 0x15;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;

#[derive(Clone, Copy, PartialEq)]
enum To {
    Next,
    Label(&'static str),
}

#[derive(Default)]
struct Assembler {
    code: Vec<(u16, u32, Option<(To, To)>)>,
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
        let build = |(i, &(code, k, jump)): (usize, &(u16, u32, Option<(To, To)>))| {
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

    a.op(LD_B_ABS, link);
    a.op(AND, 0xf0);
    a.jump(JEQ, 0x40, Next, L("v6?"));
    a.op(LD_H_ABS, link + 6);
    a.jump(JSET, 0x1fff, L("drop"), Next); // Later fragments have no ports
    a.op(LDX_MSH, link);
    a.op(LD_B_ABS, link + 9);
    a.jump(JEQ, 6, L("tcp"), L("udp?"));
    a.label("v6?");
    a.jump(JEQ, 0x60, Next, L("drop"));
    a.op(LDX_IMM, 40);
    a.op(LD_B_ABS, link + 6);
    a.jump(JEQ, 6, L("tcp"), L("udp?"));

    // X is the length of the IP header from here on.
    a.label("tcp");
    a.op(LD_B_IND, link + 13);
    a.jump(JSET, 0x05, L("keep"), Next); // Reset, or done sending
    a.op(ST, 0); // M0: flags
    a.op(LD_H_IND, link + 2);
    a.op(ST, 1); // M1: destination port
    a.op(LD_B_IND, link + 12);
    a.op(AND, 0xf0);
    a.op(RSH, 2);
    a.op(ADD_X, 0);
    a.op(TAX, 0);
    // X now points at the content. Reading past the end of a packet drops it.
    a.op(LD_B_IND, link);
    a.jump(JEQ, 0x16, Next, L("more?"));
    a.op(LD_B_IND, link + 5);
    a.jump(JEQ, 1, L("keep"), Next); // ClientHello
    a.jump(JEQ, 2, L("keep"), L("drop")); // ServerHello
    a.label("more?");
    a.jump(JEQ, 0x17, L("drop"), Next); // Encrypted content
    a.op(LD_MEM, 1);
    a.jump(JEQ, 80, L("http"), Next);
    a.jump(JEQ, 443, Next, L("drop"));
    // The end of a ClientHello that did not fit in one packet was pushed. Most of a large upload is not.
    a.op(LD_MEM, 0);
    a.jump(JSET, 0x08, L("keep"), L("drop"));
    a.label("http");
    a.op(LD_W_IND, link);
    for method in [b"GET ", b"POST", b"HEAD"] {
        a.jump(JEQ, u32::from_be_bytes(*method), L("keep"), Next);
    }
    a.op(RET, 0);

    a.label("udp?");
    a.jump(JEQ, 17, Next, L("drop"));
    a.op(LD_H_IND, link);
    a.jump(JEQ, 53, L("keep"), Next);
    a.op(LD_H_IND, link + 2);
    a.jump(JEQ, 53, L("keep"), Next);
    a.jump(JEQ, 443, Next, L("sample"));
    a.op(LD_B_IND, link + 8);
    a.op(AND, 0xc0);
    a.jump(JEQ, 0xc0, L("keep"), Next); // QUIC, while the connection is being made
    // The kernel does not know who an app talks to through an open UDP port, such as a VPN. One packet in 64 tells.
    // What picks them is the content, where most protocols are encrypted and so as good as random.
    a.label("sample");
    a.op(LD_H_IND, link + 8 + 16);
    a.jump(JSET, 0x3f, L("drop"), Next);
    a.op(RET, SAMPLE);
    a.label("drop");
    a.op(RET, 0);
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

    fn keeps(packet: &[u8]) -> bool {
        let mut results = vec![];
        for link in [0usize, 4, 14] {
            let framed = [vec![0u8; link], packet.to_vec()].concat();
            let p = program(link as u32);
            assert_eq!(unsafe { bpf_validate(p.as_ptr(), p.len() as i32) }, 1);
            results.push(unsafe { bpf_filter(p.as_ptr(), framed.as_ptr(), framed.len() as u32, framed.len() as u32) } > 0);
        }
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
            assert!(keeps(&tcp(v6, 50000, 443, 1, PUSH, b"rest of a hello")));
            assert!(keeps(&tcp(v6, 443, 50000, 1, RESET, b"")));
            assert!(keeps(&tcp(v6, 50000, 443, 1, FINISH, b"")));
            assert!(keeps(&tcp(v6, 50000, 80, 1, PUSH, b"GET / HTTP/1.1\r\n")));
            assert!(keeps(&udp(v6, 50000, 53, b"query")));
            assert!(keeps(&udp(v6, 53, 50000, b"answer")));
            assert!(keeps(&udp(v6, 50000, 443, &[0xc3, 0, 0, 0, 1])));

            assert!(!keeps(&tcp(v6, 50000, 443, 1, ACK, b"")));
            assert!(!keeps(&tcp(v6, 50000, 443, 1, PUSH, &[0x17, 3, 3, 1, 0, 9])));
            assert!(!keeps(&tcp(v6, 50000, 443, 1, ACK, b"middle of an upload")));
            assert!(!keeps(&tcp(v6, 443, 50000, 1, PUSH, b"a download")));
            assert!(!keeps(&tcp(v6, 80, 50000, 1, PUSH, b"HTTP/1.1 200 OK")));
            assert!(!keeps(&udp(v6, 50000, 443, &[0x43, 1, 2, 3])));
            assert!(!keeps(&udp(v6, 50000, 5000, b"something")));
            let sampled = (0..=255u8).filter(|i| keeps(&udp(v6, 50000, 5000, &[[0; 17].as_slice(), &[*i, 0]].concat()))).count();
            assert_eq!(sampled, 4);
        }
        assert!(!keeps(&[0; 60]));
        assert!(!keeps(&[]));
    }
}
