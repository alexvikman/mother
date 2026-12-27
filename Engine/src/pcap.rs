//! Offline PCAP wire-capture reader and libpcap BPF evaluator for headless probes.
//!
//! Reads standard libpcap captures (Ethernet, BSD loopback/null, raw IP, Linux cooked SLL/SLL2)
//! and evaluates each frame through Mother's exact production BPF program (`filter::program`)
//! before dispatching into `Analysis`, without opening `/dev/bpf` or requiring root.

use crate::filter;
use libc::bpf_insn;
use std::fs;
use std::path::Path;

#[link(name = "pcap")]
unsafe extern "C" {
    fn bpf_filter(program: *const bpf_insn, packet: *const u8, wire: u32, captured: u32) -> u32;
    fn bpf_validate(program: *const bpf_insn, length: i32) -> i32;
}

/// Compiled and kernel-validated BPF program for a fixed link-layer header length (`0`, `4`, or `14`).
pub struct BpfRunner {
    link: usize,
    insns: Vec<bpf_insn>,
}

impl BpfRunner {
    pub fn new(link: usize) -> Result<Self, String> {
        let insns = filter::program(link as u32);
        let len = i32::try_from(insns.len()).map_err(|_| "BPF program length overflow".to_string())?;
        // SAFETY: `insns` points to `len` valid `bpf_insn` instructions.
        let valid = unsafe { bpf_validate(insns.as_ptr(), len) };
        if valid != 1 {
            return Err(format!("bpf_validate rejected program for link={link} ({} insns)", insns.len()));
        }
        Ok(Self { link, insns })
    }

    pub fn link(&self) -> usize {
        self.link
    }

    pub fn insn_count(&self) -> usize {
        self.insns.len()
    }

    /// Evaluates the BPF program on a link-framed packet, returning the snaplen (0 = dropped).
    pub fn filter(&self, frame: &[u8], wire_len: usize) -> usize {
        let cap = u32::try_from(frame.len()).unwrap_or(u32::MAX);
        let wire = u32::try_from(wire_len.max(frame.len())).unwrap_or(u32::MAX);
        // SAFETY: `insns` was validated by `bpf_validate` and `frame` has `cap` readable bytes.
        let snap = unsafe { bpf_filter(self.insns.as_ptr(), frame.as_ptr(), wire, cap) };
        (snap as usize).min(frame.len())
    }
}

/// Supported link-layer encapsulations in a PCAP file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// BSD NULL / Loopback (4-byte address family prefix, DLT_NULL = 0).
    Null,
    /// Ethernet II (14-byte MAC + EtherType header, DLT_EN10MB = 1).
    Ethernet,
    /// Bare IPv4/IPv6 packet (DLT_RAW = 12 or 101).
    RawIp,
    /// Linux cooked v1 (16-byte header, DLT_LINUX_SLL = 113).
    LinuxSll,
    /// Linux cooked v2 (20-byte header, DLT_LINUX_SLL2 = 276).
    LinuxSll2,
}

impl LinkType {
    fn from_dlt(dlt: u32) -> Result<Self, String> {
        match dlt {
            0 => Ok(Self::Null),
            1 => Ok(Self::Ethernet),
            12 | 101 => Ok(Self::RawIp),
            113 => Ok(Self::LinuxSll),
            276 => Ok(Self::LinuxSll2),
            other => Err(format!("unsupported PCAP link type (DLT={other})")),
        }
    }

    /// The Mother BPF link header length that frames are normalized to (`0`, `4`, or `14`).
    pub fn normalized_link_len(self) -> usize {
        match self {
            Self::Null => 4,
            Self::Ethernet => 14,
            Self::RawIp | Self::LinuxSll | Self::LinuxSll2 => 0,
        }
    }
}

/// One captured packet normalized to either Ethernet (14B), Null (4B), or Raw IP (0B).
pub struct PcapFrame {
    pub timestamp: f64,
    pub wire_len: usize,
    pub frame: Vec<u8>,
}

pub struct PcapFile {
    pub link: LinkType,
    pub frames: Vec<PcapFrame>,
}

pub fn read_file(path: &Path) -> Result<PcapFile, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read PCAP {}: {e}", path.display()))?;
    parse_bytes(&raw)
}

pub fn parse_bytes(raw: &[u8]) -> Result<PcapFile, String> {
    if raw.len() < 24 {
        return Err(format!("PCAP truncated: {} bytes (< 24 byte header)", raw.len()));
    }
    let magic = [raw[0], raw[1], raw[2], raw[3]];
    let (little_endian, nanos) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err(format!("invalid PCAP magic: {:02x?}", magic)),
    };
    let read_u32 = |at: usize| -> Option<u32> {
        let bytes: [u8; 4] = raw.get(at..at + 4)?.try_into().ok()?;
        Some(if little_endian { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    };
    let dlt = read_u32(20).ok_or_else(|| "missing PCAP link type".to_string())?;
    let link = LinkType::from_dlt(dlt)?;
    let mut frames = Vec::new();
    let mut at = 24usize;
    let mut base_ts: Option<f64> = None;

    while at + 16 <= raw.len() {
        let ts_sec = read_u32(at).ok_or("truncated ts_sec")?;
        let ts_sub = read_u32(at + 4).ok_or("truncated ts_sub")?;
        let incl_len = read_u32(at + 8).ok_or("truncated incl_len")? as usize;
        let orig_len = read_u32(at + 12).ok_or("truncated orig_len")? as usize;
        at += 16;
        let Some(payload) = raw.get(at..at + incl_len) else {
            break;
        };
        at += incl_len;

        let abs_ts = f64::from(ts_sec) + f64::from(ts_sub) / if nanos { 1e9 } else { 1e6 };
        let t0 = *base_ts.get_or_insert(abs_ts);
        let rel_ts = (abs_ts - t0).max(0.0);

        let normalized = match link {
            LinkType::Ethernet | LinkType::Null | LinkType::RawIp => Some(payload.to_vec()),
            LinkType::LinuxSll => payload.get(16..).map(<[u8]>::to_vec),
            LinkType::LinuxSll2 => payload.get(20..).map(<[u8]>::to_vec),
        };
        if let Some(frame) = normalized {
            frames.push(PcapFrame { timestamp: rel_ts, wire_len: orig_len.max(frame.len()), frame });
        }
    }

    Ok(PcapFile { link, frames })
}
