//! QUIC hides its first packets with keys anyone can work out from the packet itself (RFC 9001).

use crate::packet::be32;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::{Aes128Gcm, aead::{Aead, Payload}};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeMap;

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

/// Parts of a message, with where they belong.
pub type Pieces = Vec<(u64, Vec<u8>)>;

/// Variable-length number.
fn number(b: &[u8], at: &mut usize) -> Option<u64> {
    let first = *b.get(*at)?;
    let length = 1usize << (first >> 6);
    let value = b.get(*at..*at + length)?[1..].iter().fold(u64::from(first & 0x3f), |n, x| n << 8 | u64::from(*x));
    *at += length;
    Some(value)
}

fn expand(secret: &Hkdf<Sha256>, label: &str, out: &mut [u8]) -> Option<()> {
    let prefix = b"tls13 ";
    let full_len = prefix.len() + label.len();
    if full_len + 4 > 32 {
        return None;
    }
    let mut info = [0u8; 32];
    let len_bytes = (out.len() as u16).to_be_bytes();
    info[0] = len_bytes[0];
    info[1] = len_bytes[1];
    info[2] = full_len as u8;
    info[3..3 + prefix.len()].copy_from_slice(prefix);
    info[3 + prefix.len()..3 + full_len].copy_from_slice(label.as_bytes());
    info[3 + full_len] = 0;
    secret.expand(&info[..4 + full_len], out).ok()
}

/// Pieces of the hello in one datagram, with where they belong. `None` if it is something else. `asked` is missing for the
/// app's own packets, and for the answers it is what the app called the server in its first one, see `destination`.
pub fn crypto_frames(datagram: &[u8], asked: Option<&[u8]>) -> Option<Pieces> {
    let (mut pieces, mut rest) = (vec![], datagram);
    // Several packets may share a datagram.
    while let Some((more, next)) = initial(rest, asked) {
        pieces.extend(more);
        rest = next;
    }
    (!pieces.is_empty()).then_some(pieces)
}

/// What the sender calls the receiver.
pub fn destination(b: &[u8]) -> Option<&[u8]> {
    b.get(6..6 + usize::from(*b.get(5)?))
}

fn initial<'a>(b: &'a [u8], asked: Option<&[u8]>) -> Option<(Pieces, &'a [u8])> {
    let version = be32(b, 1)?;
    let (salt, kind, labels) = match version {
        V1 => (&SALT_V1, 0, ["quic key", "quic iv", "quic hp"]),
        V2 => (&SALT_V2, 1, ["quicv2 key", "quicv2 iv", "quicv2 hp"]),
        _ => return None,
    };
    if b[0] & 0xc0 != 0xc0 || b[0] >> 4 & 3 != kind {
        return None;
    }
    let receiver = destination(b)?;
    let mut at = 6 + receiver.len();
    at += 1 + usize::from(*b.get(at)?);
    let token = usize::try_from(number(b, &mut at)?).ok()?;
    at = at.checked_add(token)?;
    let length = usize::try_from(number(b, &mut at)?).ok()?;
    let end = at.checked_add(length)?;
    let sample = b.get(at + 4..at + 20)?;
    b.get(at..end)?;

    let (_, common) = Hkdf::<Sha256>::extract(Some(salt), asked.unwrap_or(receiver));
    let mut secret = [0; 32];
    expand(&common, if asked.is_some() { "server in" } else { "client in" }, &mut secret)?;
    let secret = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let (mut key, mut iv, mut mask_key) = ([0; 16], [0; 12], [0; 16]);
    expand(&secret, labels[0], &mut key)?;
    expand(&secret, labels[1], &mut iv)?;
    expand(&secret, labels[2], &mut mask_key)?;

    let mut mask: [u8; 16] = sample.try_into().ok()?;
    aes::Aes128::new(&mask_key.into()).encrypt_block((&mut mask).into());
    let first = b[0] ^ mask[0] & 0x0f;
    let digits = usize::from(first & 3) + 1;
    let mut header = b[..at + digits].to_vec();
    header[0] = first;
    let mut packet_number = 0u32;
    for i in 0..digits {
        header[at + i] ^= mask[1 + i];
        packet_number = packet_number << 8 | u32::from(header[at + i]);
    }
    for (i, byte) in packet_number.to_be_bytes().iter().enumerate() {
        iv[8 + i] ^= byte;
    }
    let sealed = Payload { msg: b.get(at + digits..end)?, aad: &header };
    let open = Aes128Gcm::new(&key.into()).decrypt(&iv.into(), sealed).ok()?;
    Some((frames(&open), &b[end..]))
}

fn frames(b: &[u8]) -> Pieces {
    let (mut pieces, mut at) = (vec![], 0);
    let mut read = || -> Option<bool> {
        match number(b, &mut at)? {
            0 | 1 => {}
            kind @ (2 | 3) => {
                number(b, &mut at)?;
                number(b, &mut at)?;
                let ranges = number(b, &mut at)?;
                number(b, &mut at)?;
                for _ in 0..ranges.checked_mul(2)? + if kind == 3 { 3 } else { 0 } {
                    number(b, &mut at)?;
                }
            }
            6 => {
                let offset = number(b, &mut at)?;
                let length = usize::try_from(number(b, &mut at)?).ok()?;
                let end = at.checked_add(length)?;
                pieces.push((offset, b.get(at..end)?.to_vec()));
                at = end;
            }
            _ => return Some(false),
        }
        Some(true)
    };
    while read() == Some(true) {}
    pieces
}

/// Real ones are a few KB. What claims to be longer is not kept.
pub const LONGEST_HELLO: usize = 16 * 1024;

/// Puts pieces together in the right order. Browsers shuffle them on purpose.
#[derive(Default)]
pub struct Assembly {
    pieces: BTreeMap<u64, Vec<u8>>,
    size: usize,
}

impl Assembly {
    pub fn add(&mut self, pieces: Pieces) {
        for (offset, bytes) in pieces {
            let known = self.pieces.get(&offset).map_or(0, Vec::len);
            // Anyone can send pieces, so neither their number nor their size may grow freely.
            if bytes.len() > known
                && offset.saturating_add(bytes.len() as u64) <= LONGEST_HELLO as u64
                && self.size - known + bytes.len() <= LONGEST_HELLO
                && (known > 0 || self.pieces.len() < 256)
            {
                self.size += bytes.len() - known;
                self.pieces.insert(offset, bytes);
            }
        }
    }

    /// The beginning, as far as it is known without gaps.
    pub fn start(&self) -> Vec<u8> {
        let mut all = vec![];
        for (offset, bytes) in &self.pieces {
            let offset = *offset as usize;
            if offset > all.len() {
                break;
            }
            if offset + bytes.len() > all.len() {
                all.extend_from_slice(&bytes[all.len() - offset..]);
            }
        }
        all
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{testing, tls};

    /// Seals frames the way an app does.
    pub fn seal(destination: &[u8; 8], packet_number: u32, frames: &[u8]) -> Vec<u8> {
        seal_as("client in", destination, destination, packet_number, frames)
    }

    /// Seals frames the way a server does, for an app that first called it `asked`.
    pub fn seal_answer(asked: &[u8; 8], frames: &[u8]) -> Vec<u8> {
        seal_as("server in", asked, &[5; 8], 0, frames)
    }

    fn seal_as(who: &str, asked: &[u8; 8], destination: &[u8; 8], packet_number: u32, frames: &[u8]) -> Vec<u8> {
        let (_, common) = Hkdf::<Sha256>::extract(Some(&SALT_V1), asked);
        let mut secret = [0; 32];
        expand(&common, who, &mut secret).unwrap();
        // RFC 9001, appendix A.1
        if asked == &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08] {
            let known = if who == "client in" { [0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75] } else { [0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd] };
            assert_eq!(secret[..8], known);
        }
        let secret = Hkdf::<Sha256>::from_prk(&secret).unwrap();
        let (mut key, mut iv, mut mask_key) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        expand(&secret, "quic key", &mut key).unwrap();
        expand(&secret, "quic iv", &mut iv).unwrap();
        expand(&secret, "quic hp", &mut mask_key).unwrap();
        for (i, byte) in packet_number.to_be_bytes().iter().enumerate() {
            iv[8 + i] ^= byte;
        }
        let mut body = frames.to_vec();
        body.resize(body.len().max(1162), 0);
        let mut header = vec![0xc3, 0, 0, 0, 1, 8];
        header.extend(destination);
        header.extend([0, 0]);
        header.extend((0x4000u16 | (body.len() + 4 + 16) as u16).to_be_bytes());
        let at = header.len();
        header.extend(packet_number.to_be_bytes());
        let sealed = Aes128Gcm::new(&key.into()).encrypt(&iv.into(), Payload { msg: &body, aad: &header }).unwrap();
        let mut packet = [header, sealed].concat();
        let mut mask: [u8; 16] = packet[at + 4..at + 20].try_into().unwrap();
        aes::Aes128::new(&mask_key.into()).encrypt_block((&mut mask).into());
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[at + i] ^= mask[1 + i];
        }
        packet
    }

    pub fn crypto(offset: usize, bytes: &[u8]) -> Vec<u8> {
        let wide = |n: usize| (0x4000u16 | n as u16).to_be_bytes();
        [&[6][..], &wide(offset), &wide(bytes.len()), bytes].concat()
    }

    #[test]
    fn opens_the_first_packet() {
        // RFC 9001, appendix A.2: the beginning of the protected packet
        let hello = &testing::client_hello("example.com", 0)[5..];
        let id = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let packet = seal(&id, 2, &crypto(0, hello));
        let mut all = Assembly::default();
        all.add(crypto_frames(&packet, None).unwrap());
        assert_eq!(tls::client_hello_message(&all.start()), tls::Hello::Server(Some("example.com".into())));
        for end in 0..packet.len() {
            crypto_frames(&packet[..end], None);
        }
    }

    #[test]
    fn opens_the_answer() {
        let id = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let packet = seal_answer(&id, &[vec![2, 0, 0, 0, 0], crypto(0, b"hello")].concat());
        assert_eq!(crypto_frames(&packet, Some(&id)), Some(vec![(0, b"hello".to_vec())]));
        assert!(crypto_frames(&packet, None).is_none() && crypto_frames(&packet, Some(&[1; 8])).is_none());
        assert_eq!(destination(&packet), Some(&[5; 8][..]));
        for end in 0..packet.len() {
            crypto_frames(&packet[..end], Some(&id));
            destination(&packet[..end]);
        }
    }

    #[test]
    fn strangers_cannot_fill_the_memory() {
        let mut all = Assembly::default();
        for i in 0..5000u64 {
            all.add(vec![(i, vec![0; 3000]), (u64::MAX - i, vec![0; 10]), (60_000 + i, vec![0; 3000])]);
        }
        assert!(all.pieces.values().map(Vec::len).sum::<usize>() <= LONGEST_HELLO);
        for i in 0..5000u64 {
            all.add(vec![(i * 2, vec![0; 1])]);
        }
        assert!(all.pieces.len() <= 256);
        // A shorter piece sent again does not replace what is known.
        let mut all = Assembly::default();
        all.add(vec![(0, vec![1; 50]), (0, vec![1; 5])]);
        assert_eq!(all.start().len(), 50);
    }

    #[test]
    fn puts_shuffled_pieces_in_order() {
        let hello = &testing::client_hello("www.youtube.com", 1700)[5..];
        let id = [1; 8];
        let first = seal(&id, 0, &[crypto(900, &hello[900..1000]), vec![1], crypto(0, &hello[..700])].concat());
        let second = seal(&id, 1, &[crypto(1000, &hello[1000..]), crypto(700, &hello[700..900])].concat());
        let mut all = Assembly::default();
        all.add(crypto_frames(&first, None).unwrap());
        assert_eq!(all.start().len(), 700);
        all.add(crypto_frames(&second, None).unwrap());
        assert_eq!(all.start(), hello);
        assert_eq!(tls::client_hello_message(&all.start()), tls::Hello::Server(Some("www.youtube.com".into())));
    }
}
