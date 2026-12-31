//! Finds addresses, ports and content in an IP packet. Nothing in a packet is trusted to be as long as it says.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug)]
pub struct Packet<'a> {
    pub transport: Transport,
    pub from: SocketAddr,
    pub to: SocketAddr,
    /// Sequence number, for TCP.
    pub sequence: u32,
    pub is_reset: bool,
    /// Says yes to a connection that the receiver asked for.
    pub is_welcome: bool,
    /// The sender is done.
    pub is_last: bool,
    pub content: &'a [u8],
}

pub fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
pub fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// A parsed IPv4 or IPv6 header and its payload, before checking TCP or UDP.
#[derive(Debug)]
pub struct IpPacket<'a> {
    pub protocol: u8,
    pub from: IpAddr,
    pub to: IpAddr,
    pub is_fragmented: bool,
    pub body: &'a [u8],
}

pub fn ip_packet(b: &[u8]) -> Option<IpPacket<'_>> {
    match b.first()? >> 4 {
        4 => {
            let header = usize::from(b[0] & 15) * 4;
            if header < 20 {
                return None;
            }
            let total = usize::from(be16(b, 2)?);
            // Zero when the network card cuts up large packets after we have seen them.
            let end = if total == 0 { b.len() } else { total.min(b.len()) };
            let is_fragmented = be16(b, 6)? & 0x3fff != 0;
            let ip = |at: usize| Some(Ipv4Addr::from(<[u8; 4]>::try_from(b.get(at..at + 4)?).ok()?));
            Some(IpPacket { protocol: *b.get(9)?, from: ip(12)?.into(), to: ip(16)?.into(), is_fragmented, body: b.get(header..end)? })
        }
        6 => {
            let length = usize::from(be16(b, 4)?);
            let end = if length == 0 { b.len() } else { (40 + length).min(b.len()) };
            let ip = |at: usize| Some(Ipv6Addr::from(<[u8; 16]>::try_from(b.get(at..at + 16)?).ok()?));
            let mut protocol = *b.get(6)?;
            let mut offset = 40usize;
            let mut is_fragmented = false;
            // Walk up to 4 standard IPv6 extension headers (Hop-by-Hop, Routing, Fragment, Destination Options).
            for _ in 0..4 {
                match protocol {
                    0 | 43 | 60 => {
                        let next = *b.get(offset)?;
                        let ext_len = (usize::from(*b.get(offset + 1)?) + 1) * 8;
                        offset = offset.checked_add(ext_len)?;
                        if offset > end {
                            return None;
                        }
                        protocol = next;
                    }
                    44 => {
                        let next = *b.get(offset)?;
                        let frag = be16(b, offset + 2)?;
                        if frag & 0xfff8 != 0 {
                            return None; // Non-initial fragment carries no transport header.
                        }
                        if frag & 1 != 0 {
                            is_fragmented = true;
                        }
                        offset = offset.checked_add(8)?;
                        if offset > end {
                            return None;
                        }
                        protocol = next;
                    }
                    _ => break,
                }
            }
            Some(IpPacket { protocol, from: ip(8)?.into(), to: ip(24)?.into(), is_fragmented, body: b.get(offset..end)? })
        }
        _ => None,
    }
}

pub fn parse(b: &[u8]) -> Option<Packet<'_>> {
    let ip = ip_packet(b)?;
    let (protocol, from, to, body) = (ip.protocol, ip.from, ip.to, ip.body);
    let from = SocketAddr::new(from, be16(body, 0)?);
    let to = SocketAddr::new(to, be16(body, 2)?);
    match protocol {
        6 => {
            let data_offset = usize::from(body.get(12)? >> 4) * 4;
            if data_offset < 20 {
                return None;
            }
            Some(Packet {
                transport: Transport::Tcp,
                from,
                to,
                sequence: be32(body, 4)?,
                is_reset: body.get(13)? & 4 != 0,
                is_welcome: body.get(13)? & 0x12 == 0x12,
                is_last: body.get(13)? & 1 != 0,
                content: body.get(data_offset..)?,
            })
        }
        17 => Some(Packet { transport: Transport::Udp, from, to, sequence: 0, is_reset: false, is_welcome: false, is_last: false, content: body.get(8..)? }),
        _ => None,
    }
}
