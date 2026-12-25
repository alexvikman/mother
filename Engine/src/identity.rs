//! Tells Mother from every other program, before anything is handed out.
//!
//! Mother has no Developer ID, but the kernel knows the fingerprint (cdhash) of every signed program that runs, and
//! keeps other programs out of one that is hardened. The fingerprint of the Mother that the user gave the password in is
//! written down where only root can write. A newer one is let in when its fingerprint is signed with the release key.
//!
//! A program can connect, share the connection with a child of its own and then turn into Mother. So it is not enough to
//! look at who is there. The kernel remembers which process last used the other end: whoever answers a question that could
//! not be known in advance has to be Mother, before and after.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Error, ErrorKind, Read, Write};
use std::mem::{MaybeUninit, size_of};
use std::os::fd::RawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Made by root when the helper is installed. Nobody else can look inside.
pub const FOLDER: &str = "/Library/Application Support/local.mother.engine";
/// The public keys in `Updates.swift`.
const KEYS: &[&str] = &["AAAAC3NzaC1lZDI1NTE5AAAAIIvvKHsqsbCWaLe7zsG29PysIW8ftlMTr/s8ju3z7rRZ"];
/// What the signature is for. `release.yml` has the same.
const NAMESPACE: &str = "mother-fingerprint";
const PATIENCE: Duration = Duration::from_secs(5);
const LONGEST: usize = 1024;

pub type Fingerprint = [u8; 20];
pub type Key = [u8; 32];

/// What Mother wants.
#[derive(Debug, PartialEq)]
pub enum Want {
    Packets,
    /// Every socket on the Mac, also those of the system.
    Sockets,
    /// The key to the history, if there is one.
    Key,
    /// A key that Mother has used so far, to be kept here from now on.
    Keep(Key),
    /// A new key, in the place of any other.
    Renew,
}

/// A running program, as the kernel knows it. The number is never used again, and changes if it turns into another.
#[derive(Clone, Copy, PartialEq)]
struct Peer {
    token: [u32; 8],
    fingerprint: Fingerprint,
    flags: u32,
}

unsafe extern "C" {
    fn csops_audittoken(pid: libc::pid_t, operation: u32, to: *mut libc::c_void, size: usize, token: *const [u32; 8]) -> libc::c_int;
}

/// The process that last used the other end of a connection.
fn peer(connection: RawFd) -> io::Result<Peer> {
    const LOCAL_PEERTOKEN: libc::c_int = 6;
    const STATUS: u32 = 0;
    const CDHASH: u32 = 5;
    let (mut token, mut size) = ([0u32; 8], size_of::<[u32; 8]>() as libc::socklen_t);
    let (mut fingerprint, mut flags) = ([0u8; 20], 0u32);
    // SAFETY: every pointer is to something as large as the size given. The process number is the sixth part of the token.
    let answers = unsafe {
        libc::getsockopt(connection, libc::SOL_LOCAL, LOCAL_PEERTOKEN, token.as_mut_ptr().cast(), &mut size) == 0
            && size as usize == size_of::<[u32; 8]>()
            && csops_audittoken(token[5] as _, CDHASH, fingerprint.as_mut_ptr().cast(), 20, &token) == 0
            && csops_audittoken(token[5] as _, STATUS, (&raw mut flags).cast(), 4, &token) == 0
    };
    if answers { Ok(Peer { token, fingerprint, flags }) } else { Err(Error::other("It is not possible to tell who is asking.")) }
}

/// Whether its signature holds and macOS keeps other programs out of it.
fn is_closed_to_others(flags: u32) -> bool {
    const VALID: u32 = 0x1;
    const LETS_OTHERS_IN: u32 = 0x4;
    const HARDENED: u32 = 0x1_0000;
    const DEBUGGED: u32 = 0x1000_0000;
    flags & (VALID | HARDENED) == VALID | HARDENED && flags & (LETS_OTHERS_IN | DEBUGGED) == 0
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut all = [0; N];
    for (i, byte) in all.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(all)
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut all = [0; N];
    // SAFETY: it fills as many bytes as there are.
    if unsafe { libc::getentropy(all.as_mut_ptr().cast(), N) } == 0 { Ok(all) } else { Err(Error::last_os_error()) }
}

/// Proof that the release key vouches for a version.
#[derive(Debug, PartialEq)]
struct Proof {
    version: [u32; 3],
    signature: [u8; 64],
}

fn version(text: &str) -> Option<[u32; 3]> {
    let parts: Vec<&str> = text.split('.').collect();
    let mut all = [0; 3];
    if parts.len() != 3 {
        return None;
    }
    for (to, part) in all.iter_mut().zip(parts) {
        if !(1..=9).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *to = part.parse().ok()?;
    }
    Some(all)
}

/// `mother <number> <want> <key or -> <version> <signature or ->`, with tabs in between.
fn answer(line: &str, number: &str) -> Option<(Want, [u32; 3], Option<Proof>)> {
    let parts: Vec<&str> = line.split('\t').collect();
    let &["mother", told, want, key, release, signature] = &parts[..] else { return None };
    if told != number {
        return None;
    }
    let want = match (want, key) {
        ("packets", "-") => Want::Packets,
        ("sockets", "-") => Want::Sockets,
        ("key", "-") => Want::Key,
        ("renew", "-") => Want::Renew,
        ("keep", key) => Want::Keep(unhex(key)?),
        _ => return None,
    };
    let version = version(release)?;
    let proof = if signature == "-" { None } else { Some(Proof { version, signature: unhex(signature)? }) };
    Some((want, version, proof))
}

/// Asks who is there. `Ok(None)` is someone else than the Mother that was let in.
pub fn let_in(connection: RawFd, folder: &Path, ask: impl FnOnce(&str) -> io::Result<()>) -> io::Result<Option<Want>> {
    let number = hex(&random::<16>()?);
    let before = peer(connection)?;
    ask(&number)?;
    let line = read_line(connection)?;
    let after = peer(connection)?;
    let Some((want, _, proof)) = answer(&line, &number) else { return Err(Error::other("The answer is not one that Mother gives.")) };
    if before != after || !is_closed_to_others(after.flags) || !is_known(&after.fingerprint, proof, folder, KEYS)? {
        return Ok(None);
    }
    Ok(Some(want))
}

/// Up to the end of the line and no further, or an error when it takes too long.
fn read_line(connection: RawFd) -> io::Result<String> {
    let end = Instant::now() + PATIENCE;
    let mut line = vec![];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        let timeout_ms = left.as_millis().max(1).min(i32::MAX as u128) as libc::c_int;
        let mut waiting = libc::pollfd { fd: connection, events: libc::POLLIN, revents: 0 };
        // SAFETY: one item, and one byte to fill.
        let polled = unsafe { libc::poll(&mut waiting, 1, timeout_ms) };
        if polled < 0 {
            if Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::last_os_error());
        }
        if polled == 0 {
            return Err(ErrorKind::TimedOut.into());
        }
        let byte = unsafe {
            let mut byte = MaybeUninit::<u8>::uninit();
            let n = libc::read(connection, byte.as_mut_ptr().cast(), 1);
            if n < 0 {
                if Error::last_os_error().kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(Error::last_os_error());
            }
            if n != 1 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            byte.assume_init()
        };
        if byte == b'\n' {
            return String::from_utf8(line).map_err(Error::other);
        }
        if line.len() >= LONGEST {
            return Err(ErrorKind::InvalidData.into());
        }
        line.push(byte);
    }
}

/// The one that was written down, or one that the release key vouches for. An older release than that is not let in, as
/// something may have been wrong with it.
fn is_known(fingerprint: &Fingerprint, proof: Option<Proof>, folder: &Path, keys: &[&str]) -> io::Result<bool> {
    let file = folder.join("allowed");
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut parts = text.split_whitespace();
    let (Some(known), Some(oldest)) = (parts.next().and_then(unhex::<20>), parts.next().and_then(version)) else { return Ok(false) };
    if known == *fingerprint {
        return Ok(true);
    }
    let Some(proof) = proof.filter(|p| p.version >= oldest) else { return Ok(false) };
    let [a, b, c] = proof.version;
    if !is_signed(&format!("Mother {a}.{b}.{c} {}\n", hex(fingerprint)), &proof.signature, folder, keys)? {
        return Ok(false);
    }
    replace(&file, format!("{} {a}.{b}.{c}\n", hex(fingerprint)).as_bytes())?;
    Ok(true)
}

/// Lets `ssh-keygen`, which is a part of macOS, check a signature made by `ssh-keygen -Y sign`. The file it reads is put
/// together here, so that nothing but the 64 bytes comes from the one who asks.
fn is_signed(message: &str, signature: &[u8; 64], folder: &Path, keys: &[&str]) -> io::Result<bool> {
    let number = hex(&random::<8>()?);
    let (signers, signed) = (folder.join(format!("signers.{number}")), folder.join(format!("signature.{number}")));
    let check = |key: &str| -> io::Result<bool> {
        let public = unbase64(key).ok_or(ErrorKind::InvalidData)?;
        let mut all = b"SSHSIG\0\0\0\x01".to_vec();
        let mut inner = vec![];
        for piece in [&b"ssh-ed25519"[..], signature] {
            add(&mut inner, piece);
        }
        for piece in [&public[..], NAMESPACE.as_bytes(), b"", b"sha512", &inner] {
            add(&mut all, piece);
        }
        replace(&signers, format!("mother ssh-ed25519 {key}\n").as_bytes())?;
        let mut text = String::from("-----BEGIN SSH SIGNATURE-----\n");
        for line in base64(&all).as_bytes().chunks(70) {
            text += std::str::from_utf8(line).expect("base64 is ASCII");
            text += "\n";
        }
        replace(&signed, (text + "-----END SSH SIGNATURE-----\n").as_bytes())?;
        let mut child = Command::new("/usr/bin/ssh-keygen")
            .env_clear()
            .current_dir("/")
            .args(["-Y", "verify", "-I", "mother", "-n", NAMESPACE, "-f"])
            .arg(&signers)
            .arg("-s")
            .arg(&signed)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        // It ends without reading when the signature is for something else.
        let _ = child.stdin.take().expect("piped").write_all(message.as_bytes());
        Ok(child.wait()?.success())
    };
    let mut result = Ok(false);
    for key in keys {
        result = check(key);
        if !matches!(result, Ok(false)) {
            break;
        }
    }
    let _ = (fs::remove_file(&signers), fs::remove_file(&signed));
    result
}

fn add(all: &mut Vec<u8>, piece: &[u8]) {
    all.extend((piece.len() as u32).to_be_bytes());
    all.extend(piece);
}

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut text = String::new();
    for part in bytes.chunks(3) {
        let number = part.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - part.len()));
        for i in 0..4 {
            text.push(if i <= part.len() { LETTERS[(number >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    text
}

/// Only for the keys above.
fn unbase64(text: &str) -> Option<Vec<u8>> {
    let (mut all, mut number, mut bits) = (vec![], 0u32, 0);
    for letter in text.bytes().take_while(|b| *b != b'=') {
        number = number << 6 | LETTERS.iter().position(|l| *l == letter)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            all.push((number >> bits) as u8);
        }
    }
    Some(all)
}

/// Writes a file that only root can read, whole or not at all.
fn replace(file: &Path, contents: &[u8]) -> io::Result<()> {
    let new = PathBuf::from(format!("{}.{}", file.display(), hex(&random::<8>()?)));
    let write = || -> io::Result<()> {
        let mut to: File = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_CLOEXEC).open(&new)?;
        to.write_all(contents)?;
        to.sync_all()?;
        fs::rename(&new, file)
    };
    write().inspect_err(|_| {
        let _ = fs::remove_file(&new);
    })
}

// The key to the history

/// Does what Mother wants with the key, and gives the one that there is now.
pub fn key(want: &Want, folder: &Path, owner: u32) -> io::Result<Option<Key>> {
    let file = folder.join(format!("key.{owner}"));
    let there = || -> io::Result<Option<Key>> {
        let mut bytes = vec![];
        match File::open(&file) {
            Ok(from) => from.take(33).read_to_end(&mut bytes)?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        bytes.try_into().map(Some).map_err(|_| Error::other("The key to the history is damaged."))
    };
    let new = match want {
        Want::Renew => random()?,
        // Never over one that is there, as what it has closed could not be opened again.
        Want::Keep(key) => match there()? {
            Some(old) => return Ok(Some(old)),
            None => *key,
        },
        _ => return there(),
    };
    fs::DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    replace(&file, &new)?;
    Ok(Some(new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    struct Folder(PathBuf);
    impl Folder {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("mother {}", hex(&random::<8>().unwrap())));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_only_what_mother_says() {
        let n = "00112233445566778899aabbccddeeff";
        assert_eq!(answer(&format!("mother\t{n}\tpackets\t-\t0.1.2\t-"), n), Some((Want::Packets, [0, 1, 2], None)));
        assert_eq!(answer(&format!("mother\t{n}\tkeep\t{}\t1.0.0\t-", "ab".repeat(32)), n).unwrap().0, Want::Keep([0xab; 32]));
        let signed = answer(&format!("mother\t{n}\tkey\t-\t0.1.2\t{}", "01".repeat(64)), n).unwrap();
        assert_eq!(signed.2, Some(Proof { version: [0, 1, 2], signature: [1; 64] }));
        for bad in ["packets\t-\t0.1\t-", "packets\t-\t0.1.2\tzz", "packets\tx\t0.1.2\t-", "keep\tabcd\t0.1.2\t-", "shell\t-\t0.1.2\t-", "packets\t-\t0.1.2", "packets\t-\t0.1.+2\t-", "packets\t-\t0.1.2\t-\tmore"] {
            assert_eq!(answer(&format!("mother\t{n}\t{bad}"), n), None, "{bad}");
        }
        assert_eq!(answer(&format!("mother\t{}\tpackets\t-\t0.1.2\t-", "0".repeat(32)), n), None, "An answer to another question");
    }

    #[test]
    fn base64_goes_both_ways() {
        for text in ["", "a", "ab", "abc", "abcd"] {
            assert_eq!(unbase64(&base64(text.as_bytes())).unwrap(), text.as_bytes());
        }
        assert_eq!(base64(b"Mother"), "TW90aGVy");
        assert!(KEYS.iter().all(|k| base64(&unbase64(k).unwrap()) == *k));
    }

    #[test]
    fn only_hardened_programs_count() {
        assert!(is_closed_to_others(0x2201_0001 & !0x1000_0000));
        for bad in [0, 0x1, 0x1_0000, 0x1_0005, 0x1001_0001] {
            assert!(!is_closed_to_others(bad));
        }
    }

    /// Signs as the release does.
    fn sign(folder: &Path, message: &str, namespace: &str) -> [u8; 64] {
        let file = folder.join("message");
        fs::write(&file, message).unwrap();
        let _ = fs::remove_file(folder.join("message.sig"));
        let done = Command::new("/usr/bin/ssh-keygen").args(["-q", "-Y", "sign", "-n", namespace, "-f"]).arg(folder.join("id")).arg(&file).stderr(Stdio::null()).status().unwrap();
        assert!(done.success());
        let text = fs::read_to_string(folder.join("message.sig")).unwrap();
        let all = unbase64(&text.lines().filter(|l| !l.starts_with('-')).collect::<String>()).unwrap();
        all[all.len() - 64..].try_into().unwrap()
    }

    #[test]
    fn lets_in_releases_but_never_older_ones() {
        let folder = Folder::new();
        assert!(Command::new("/usr/bin/ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(folder.0.join("id")).status().unwrap().success());
        let public = fs::read_to_string(folder.0.join("id.pub")).unwrap();
        let keys = [KEYS[0], public.split(' ').nth(1).unwrap()];
        let (first, second) = ([1; 20], [2; 20]);
        let known = |who: &Fingerprint, proof: Option<([u32; 3], [u8; 64])>| is_known(who, proof.map(|(version, signature)| Proof { version, signature }), &folder.0, &keys).unwrap();

        assert!(!known(&first, None), "Nobody before the password has been given");
        fs::write(folder.0.join("allowed"), format!("{} 0.1.2\n", hex(&first))).unwrap();
        assert!(known(&first, None) && !known(&second, None));

        let message = |version: &str| format!("Mother {version} {}\n", hex(&second));
        let good = sign(&folder.0, &message("0.2.0"), NAMESPACE);
        assert!(!known(&second, Some(([0, 2, 1], good))), "Signed for another version");
        assert!(!known(&[3; 20], Some(([0, 2, 0], good))), "Signed for another program");
        assert!(!known(&second, Some(([0, 2, 0], sign(&folder.0, &message("0.2.0"), "mother-release")))), "Signed for something else");
        assert!(!known(&second, Some(([0, 1, 1], sign(&folder.0, &message("0.1.1"), NAMESPACE)))), "Older");
        assert!(!known(&second, Some(([0, 2, 0], [7; 64]))));
        assert!(known(&first, None), "Nothing has changed so far");
        assert!(known(&second, Some(([0, 2, 0], good))));
        assert!(known(&second, None) && !known(&first, None), "From now on without proof, and only this one");
        assert!(fs::read_dir(&folder.0).unwrap().all(|f| !f.unwrap().file_name().to_string_lossy().contains("sign")), "Nothing is left behind");

        // With a key that nobody has put in the list
        fs::write(folder.0.join("allowed"), format!("{} 0.1.2\n", hex(&first))).unwrap();
        assert!(!is_known(&second, Some(Proof { version: [0, 2, 0], signature: good }), &folder.0, KEYS).unwrap());
    }

    #[test]
    fn keeps_one_key_for_each_user() {
        use std::os::unix::fs::PermissionsExt;
        let folder = Folder::new();
        let inner = folder.0.join("made when needed");
        let get = |want: Want, owner| key(&want, &inner, owner).unwrap();
        assert_eq!(get(Want::Key, 501), None);
        assert_eq!(get(Want::Keep([5; 32]), 501), Some([5; 32]));
        assert_eq!(get(Want::Keep([6; 32]), 501), Some([5; 32]), "Never replaced by one that someone brings");
        assert_eq!((get(Want::Key, 501), get(Want::Key, 502)), (Some([5; 32]), None));
        let new = get(Want::Renew, 501).unwrap();
        assert!(new != [5; 32] && get(Want::Key, 501) == Some(new));
        assert_eq!(fs::metadata(inner.join("key.501")).unwrap().permissions().mode() & 0o777, 0o600);
        fs::write(inner.join("key.501"), "short").unwrap();
        assert!(key(&Want::Key, &inner, 501).is_err(), "A damaged key is not the same as none");
    }

    /// Everything here rests on the kernel telling who last used the other end, so this has to fail if that ever changes.
    #[test]
    fn the_kernel_tells_who_answered() {
        let listener = |name: &str| {
            let path = std::env::temp_dir().join(format!("m{name}{}", hex(&random::<6>().unwrap())));
            (std::os::unix::net::UnixListener::bind(&path).unwrap(), path)
        };
        // One who answers itself
        let (door, path) = listener("a");
        let mut honest = Command::new("/usr/bin/nc").arg("-U").arg(&path).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        let (inside, _) = door.accept().unwrap();
        let before = peer(inside.as_raw_fd()).unwrap();
        assert_eq!(before.token[5], honest.id());
        honest.stdin.as_mut().unwrap().write_all(b"hello\n").unwrap();
        assert_eq!(read_line(inside.as_raw_fd()).unwrap(), "hello");
        assert!(before == peer(inside.as_raw_fd()).unwrap());
        let _ = (honest.kill(), honest.wait(), fs::remove_file(path));

        // One who shares the connection with a child, and turns into another program while the child answers
        let (door, path) = listener("b");
        let script = "use Socket; socket(S, AF_UNIX, SOCK_STREAM, 0); connect(S, sockaddr_un($ARGV[0])); $^F = 99;
            if (!fork) { select(undef, undef, undef, 1.0); syswrite(S, \"hello\\n\"); sleep 2; exit } exec '/bin/sleep', '3';";
        let mut sly = Command::new("/usr/bin/perl").arg("-e").arg(script).arg(&path).spawn().unwrap();
        let (inside, _) = door.accept().unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let before = peer(inside.as_raw_fd()).unwrap();
        assert_eq!(before.token[5], sly.id());
        assert_eq!(read_line(inside.as_raw_fd()).unwrap(), "hello");
        let after = peer(inside.as_raw_fd()).unwrap();
        assert!(before != after && after.token[5] != sly.id() && before.fingerprint != after.fingerprint);
        let _ = (sly.kill(), sly.wait(), fs::remove_file(path));
    }

    #[test]
    fn strangers_get_nothing() {
        let folder = Folder::new();
        let (inside, mut outside) = UnixStream::pair().unwrap();
        // This very program is not hardened, so it stays out also when its fingerprint is in the list.
        let own = peer(inside.as_raw_fd()).unwrap();
        fs::write(folder.0.join("allowed"), format!("{} 0.1.2\n", hex(&own.fingerprint))).unwrap();
        let result = let_in(inside.as_raw_fd(), &folder.0, |number| outside.write_all(format!("mother\t{number}\tkey\t-\t0.1.2\t-\n").as_bytes())).unwrap();
        assert_eq!(result, None);
        let nonsense = let_in(inside.as_raw_fd(), &folder.0, |_| outside.write_all(b"mother\t0\tkey\t-\t0.1.2\t-\n"));
        assert!(nonsense.is_err());
    }
}
