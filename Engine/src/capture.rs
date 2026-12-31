//! Reading packets from the kernel through BPF.
//!
//! Only opening a BPF device needs administrator rights. `serve` is started by launchd as root when someone connects. It
//! makes sure that it is Mother, opens the devices, gives up its rights for good, shuts itself in and only then looks at what
//! strangers send.

use crate::{analysis::Analysis, filter, identity::{self, Want}, sandbox, sockets};
use std::collections::{BTreeSet, HashSet};
use std::ffi::{CStr, c_int, c_ulong, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Error, Write};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Devices without an interface, for those that appear later, such as a VPN or VM.
const SPARES: usize = 8;
/// How many of each kind can run at a time. macOS has 256 devices for all programs.
const MOST: usize = 6;
const BUFFER: u32 = 256 * 1024;

const fn io_code(direction: u32, number: u32, size: usize) -> c_ulong {
    (direction | (size as u32 & 0x1fff) << 16 | (b'B' as u32) << 8 | number) as c_ulong
}
const OUT: u32 = 0x4000_0000;
const IN: u32 = 0x8000_0000;
const BIOCSBLEN: c_ulong = io_code(IN | OUT, 102, 4);
const BIOCGBLEN: c_ulong = io_code(OUT, 102, 4);
const BIOCSETF: c_ulong = io_code(IN, 103, size_of::<libc::bpf_program>());
const BIOCGDLT: c_ulong = io_code(OUT, 106, 4);
const BIOCSETIF: c_ulong = io_code(IN, 108, size_of::<libc::ifreq>());
const BIOCIMMEDIATE: c_ulong = io_code(IN, 112, 4);

fn control<T>(device: &OwnedFd, request: c_ulong, value: &mut T) -> io::Result<()> {
    // SAFETY: every request above is paired with the type it reads or writes.
    let result = unsafe { libc::ioctl(device.as_raw_fd(), request, value as *mut T) };
    if result < 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

/// Talks to Mother on stdin and stdout, which launchd has made the two ends of one connection. Only the Mother of `owner` is let in.
pub fn serve(owner: u32) -> io::Result<()> {
    let (mut user, mut group) = (0, 0);
    // SAFETY: both pointers are valid.
    if unsafe { libc::getpeereid(0, &mut user, &mut group) } != 0 {
        return Err(Error::other("This program is started by launchd."));
    }
    if user != owner {
        return Err(Error::other("Names are only shown to the user who installed the helper."));
    }
    say(&format!("version\t{}", crate::VERSION))?;
    let folder = Path::new(identity::FOLDER);
    let Some(want) = identity::let_in(0, folder, |number| say(&format!("question\t{number}")))? else {
        return say("stranger");
    };
    match want {
        Want::Packets => {}
        Want::Sockets => {
            let _place = take_place("sockets.")?;
            sockets::open()?;
            give_up_rights()?;
            sandbox::enter()?;
            return sockets::run();
        }
        _ => {
            let key = identity::key(&want, folder, owner)?;
            return say(&format!("key\t{}", key.map_or("none".into(), |k| identity::hex(&k))));
        }
    }

    let _place = take_place("")?;
    let (mut opened, mut spares) = (vec![], vec![]);
    for name in interfaces() {
        let device = open_device()?;
        if attach(&device, &name).is_ok() {
            opened.push((device, name));
        }
    }
    for _ in 0..SPARES {
        spares.push(open_device()?);
    }
    give_up_rights()?;
    sandbox::enter()?;

    // Without a network there is nothing to read yet, but one may come.
    let (mut sources, mut unknown) = (vec![], vec![]);
    for (device, name) in opened {
        match prepare(device, name.clone()) {
            Ok(source) => sources.push(source),
            Err(PrepareError { device, unsupported_link }) => {
                if unsupported_link {
                    unknown.push(name);
                }
                spares.push(device);
            }
        }
    }
    run(sources, spares, unknown)
}

/// Held until the process ends. `/var/run` can only be written to by root, and is emptied when the Mac starts.
fn take_place(kind: &str) -> io::Result<File> {
    for i in 0..MOST {
        let file = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW).open(format!("/var/run/local.mother.engine.{kind}{i}"))?;
        if file.try_lock().is_ok() {
            return Ok(file);
        }
    }
    Err(Error::other("The helper is already used by too many programs."))
}

/// Becomes `nobody`, who owns nothing and whom the user's other programs cannot look into.
pub fn give_up_rights() -> io::Result<()> {
    const NOBODY: u32 = -2i32 as u32;
    // SAFETY: plain calls. The group goes first, as changing it takes the rights that the user change gives up.
    unsafe {
        if libc::setgroups(1, &NOBODY) != 0 || libc::setgid(NOBODY) != 0 || libc::setuid(NOBODY) != 0 {
            return Err(Error::last_os_error());
        }
        if libc::setuid(0) == 0 || libc::getuid() != NOBODY || libc::geteuid() != NOBODY || libc::getegid() != NOBODY {
            return Err(Error::other("the administrator rights could not be given up"));
        }
    }
    Ok(())
}

fn open_device() -> io::Result<OwnedFd> {
    let mut last = Error::from_raw_os_error(libc::ENOENT);
    for i in 0..256 {
        match OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(format!("/dev/bpf{i}")) {
            Ok(file) => {
                let device = OwnedFd::from(file);
                control(&device, BIOCSBLEN, &mut { BUFFER })?;
                return Ok(device);
            }
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

struct Source<D = OwnedFd> {
    device: D,
    interface: String,
    link: usize,
    buf_len: usize,
}

struct PrepareError {
    device: OwnedFd,
    /// True only when `BIOCGDLT` succeeded with a link-layer type we do not understand.
    /// Transient ioctl failures during interface bring-up leave this false so we retry.
    unsupported_link: bool,
}

enum AttachError<D> {
    Transient(D),
    UnsupportedLink(D),
}

fn attach(device: &OwnedFd, interface: &str) -> io::Result<()> {
    // SAFETY: all zeroes is a valid ifreq.
    let mut request: libc::ifreq = unsafe { zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(interface.bytes().take(15)) {
        *to = from as _;
    }
    control(device, BIOCSETIF, &mut request)
}

/// Sets the filter that fits the kind of network. Returns the device back on unsupported link types or errors so spares are not lost.
fn prepare(device: OwnedFd, interface: String) -> Result<Source, PrepareError> {
    let mut kind = 0u32;
    if control(&device, BIOCGDLT, &mut kind).is_err() {
        return Err(PrepareError { device, unsupported_link: false });
    }
    let link = match kind {
        0 => 4,    // Tunnels
        1 => 14,   // Ethernet and Wi-Fi
        12 => 0,   // Bare IP
        _ => return Err(PrepareError { device, unsupported_link: true }),
    };
    let mut instructions = filter::program(link as u32);
    let mut program = libc::bpf_program { bf_len: instructions.len() as u32, bf_insns: instructions.as_mut_ptr() };
    if control(&device, BIOCSETF, &mut program).is_err() || control(&device, BIOCIMMEDIATE, &mut 1u32).is_err() {
        return Err(PrepareError { device, unsupported_link: false });
    }
    let mut size = BUFFER;
    let _ = control(&device, BIOCGBLEN, &mut size);
    Ok(Source { device, interface, link, buf_len: size as usize })
}

/// Reconciles active BPF sources, spare descriptors, and unknown-link names against the latest interface snapshot.
/// Returns whether `sources` changed.
fn sync_interfaces<D>(
    sources: &mut Vec<Source<D>>,
    spares: &mut Vec<D>,
    unknown: &mut Vec<String>,
    current: &[String],
    mut open_on: impl FnMut(D, &str) -> Result<Source<D>, AttachError<D>>,
) -> bool {
    let present: HashSet<&str> = current.iter().map(String::as_str).collect();
    let mut changed = false;

    // Proactively prune disappeared interfaces and recycle their BPF fds before attaching new ones.
    let mut i = 0;
    while i < sources.len() {
        if present.contains(sources[i].interface.as_str()) {
            i += 1;
        } else {
            spares.push(sources.remove(i).device);
            changed = true;
        }
    }

    // Drop unknown-link entries once those interfaces disappear so reused names can be tried again.
    unknown.retain(|name| present.contains(name.as_str()));

    for name in current {
        if unknown.contains(name) || sources.iter().any(|s| s.interface == *name) {
            continue;
        }
        let Some(device) = spares.pop() else { break };
        match open_on(device, name) {
            Ok(source) => {
                sources.push(source);
                changed = true;
            }
            Err(AttachError::UnsupportedLink(device)) => {
                unknown.push(name.clone());
                spares.push(device);
            }
            Err(AttachError::Transient(device)) => {
                spares.push(device);
            }
        }
    }
    changed
}

fn run(mut sources: Vec<Source>, mut spares: Vec<OwnedFd>, mut unknown: Vec<String>) -> io::Result<()> {
    let start = Instant::now();
    let mut analysis = Analysis::default();
    let mut buffer = vec![0u8; BUFFER as usize];
    let (mut sources_changed, mut checked) = (true, f64::NEG_INFINITY);
    let mut devices: Vec<RawFd> = Vec::with_capacity(sources.len() + SPARES);
    let mut gone: Vec<usize> = Vec::new();
    loop {
        let now = start.elapsed().as_secs_f64();
        if now - checked >= 2.0 {
            checked = now;
            analysis.clean_up(now);
            let snap = interface_snapshot();
            analysis.set_own(snap.own);
            analysis.set_network(snap.cards, snap.networks);
            if sync_interfaces(&mut sources, &mut spares, &mut unknown, &snap.interfaces, |device, name| {
                if attach(&device, name).is_err() {
                    return Err(AttachError::Transient(device));
                }
                prepare(device, name.to_owned()).map_err(|e| {
                    if e.unsupported_link { AttachError::UnsupportedLink(e.device) } else { AttachError::Transient(e.device) }
                })
            }) {
                sources_changed = true;
            }
        }
        if sources_changed {
            sources_changed = false;
            let current = sources.iter().map(|s| s.interface.as_str()).collect::<Vec<_>>().join(",");
            say(&format!("reading\t{current}"))?;
            devices.clear();
            devices.extend(sources.iter().map(|s| s.device.as_raw_fd()));
        }

        let active = ready(&devices, Some(Duration::from_secs(2)))?;
        gone.clear();
        for (i, source) in sources.iter().enumerate() {
            if !active.contains(&devices[i]) {
                continue;
            }
            if buffer.len() != source.buf_len {
                buffer.resize(source.buf_len, 0); // The kernel insists on exactly its own size
            }
            // SAFETY: the buffer is as long as we say.
            let length = unsafe { libc::read(devices[i], buffer.as_mut_ptr().cast::<c_void>(), buffer.len()) };
            if length < 0 {
                match Error::last_os_error().raw_os_error() {
                    Some(libc::EINTR | libc::EAGAIN) => {}
                    _ => gone.push(i),
                }
                continue;
            }
            let time = start.elapsed().as_secs_f64();
            records(&buffer[..length as usize], |frame, wire_len| {
                dispatch_frame(&mut analysis, source.link, &source.interface, frame, wire_len, time);
            });
        }
        // A VPN that is turned off takes its interface with it. The device can be used again.
        if !gone.is_empty() {
            for &i in gone.iter().rev() {
                spares.push(sources.remove(i).device);
            }
            sources_changed = true;
        }
        if !analysis.lines.is_empty() {
            let stdout = io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            for line in &analysis.lines {
                out.write_all(line.as_bytes())?;
                out.write_all(b"\n")?;
            }
            out.flush()?;
            analysis.lines.clear();
        }
    }
}

/// Routes one captured link-layer frame into `Analysis`, unwrapping a single 802.1Q VLAN tag on Ethernet.
pub(crate) fn dispatch_frame(analysis: &mut Analysis, link: usize, interface: &str, frame: &[u8], wire_len: usize, time: f64) {
    let Some(packet) = frame.get(link..) else { return };
    if link != 14 {
        analysis.take_on(interface, packet, time);
        return;
    }
    let dst: [u8; 6] = frame[0..6].try_into().expect("six bytes");
    let src: [u8; 6] = frame[6..12].try_into().expect("six bytes");
    let (eth, payload) = if frame[12] == 0x81 && frame[13] == 0x00 {
        let (Some(inner), Some(rest)) = (frame.get(16..18), frame.get(18..)) else { return };
        ([inner[0], inner[1]], rest)
    } else {
        ([frame[12], frame[13]], packet)
    };
    match eth {
        [0x08, 0x00] | [0x86, 0xdd] => analysis.take_from_on(interface, src, payload, time),
        [0x08, 0x06] => analysis.arp(payload, time),
        eth => analysis.l2(interface, dst, u16::from_be_bytes(eth), wire_len, time),
    }
}

/// Splits what was read into packets, passing each captured slice and its original wire length.
pub(crate) fn records(mut b: &[u8], mut each: impl FnMut(&[u8], usize)) {
    while b.len() >= 18 {
        let number = |at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().expect("four bytes")) as usize;
        let captured = number(8);
        let wire_len = number(12).max(captured);
        let header = usize::from(u16::from_ne_bytes([b[16], b[17]]));
        let Some(frame) = b.get(header..header + captured) else { return };
        each(frame, wire_len);
        let next = (header + captured + 3) & !3;
        if next == 0 || next >= b.len() {
            return;
        }
        b = &b[next..];
    }
}

/// Waits until something can be read. Ends the process when Mother has hung up.
///
/// Uses `select`, as `poll` does not support devices on macOS.
pub fn ready(devices: &[RawFd], timeout: Option<Duration>) -> io::Result<Vec<RawFd>> {
    let highest = devices.iter().copied().max().unwrap_or(0);
    if highest as usize >= libc::FD_SETSIZE {
        return Err(Error::other("too many open files"));
    }
    // SAFETY: the set is plain data, and every number put in it has just been checked to fit.
    unsafe {
        let mut set: libc::fd_set = zeroed();
        libc::FD_SET(0, &mut set);
        for &fd in devices {
            libc::FD_SET(fd, &mut set);
        }
        let mut time = timeout.map(|t| libc::timeval { tv_sec: t.as_secs() as _, tv_usec: t.subsec_micros() as _ });
        let limit = time.as_mut().map_or(std::ptr::null_mut(), |t| t as *mut _);
        if libc::select(highest + 1, &mut set, std::ptr::null_mut(), std::ptr::null_mut(), limit) < 0 {
            let error = Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted { Ok(vec![]) } else { Err(error) };
        }
        if libc::FD_ISSET(0, &set) {
            std::process::exit(0); // Nothing is ever written to us, so this means the end
        }
        Ok(devices.iter().copied().filter(|&fd| libc::FD_ISSET(fd, &set)).collect())
    }
}

pub fn say(status: &str) -> io::Result<()> {
    let mut out = io::stdout();
    writeln!(out, "status\t{status}")?;
    out.flush()
}

struct InterfaceSnapshot {
    own: HashSet<IpAddr>,
    cards: HashSet<[u8; 6]>,
    networks: Vec<(u32, u32)>,
    interfaces: Vec<String>,
}

/// Reads own addresses, cards, IPv4 networks, and attachable interfaces in a single `getifaddrs` syscall.
fn interface_snapshot() -> InterfaceSnapshot {
    let (mut own, mut cards, mut networks, mut names) = (HashSet::new(), HashSet::new(), vec![], BTreeSet::new());
    let mut list = std::ptr::null_mut();
    // SAFETY: the list is valid until it is freed, and is read before that. The family tells which kind of address it is.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return InterfaceSnapshot { own, cards, networks, interfaces: vec![] };
        }
        let mut item = list;
        while let Some(i) = item.as_ref() {
            item = i.ifa_next;
            let flags = i.ifa_flags as c_int;
            if i.ifa_addr.is_null() || flags & libc::IFF_LOOPBACK != 0 {
                continue;
            }
            let is_up = flags & libc::IFF_UP != 0;
            match c_int::from((*i.ifa_addr).sa_family) {
                libc::AF_LINK => {
                    let link = i.ifa_addr.cast::<libc::sockaddr_dl>();
                    let min_dl = std::mem::offset_of!(libc::sockaddr_dl, sdl_data);
                    if usize::from((*i.ifa_addr).sa_len) >= min_dl {
                        let at = min_dl + usize::from((*link).sdl_nlen);
                        if (*link).sdl_alen == 6 && at + 6 <= usize::from((*link).sdl_len) {
                            cards.insert(i.ifa_addr.cast::<u8>().add(at).cast::<[u8; 6]>().read_unaligned());
                        }
                    }
                }
                libc::AF_INET => {
                    let addr_off = std::mem::offset_of!(libc::sockaddr_in, sin_addr);
                    if usize::from((*i.ifa_addr).sa_len) >= addr_off + 4 {
                        let a = i.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                        if !i.ifa_netmask.is_null() {
                            // BSD trims trailing zero bytes from ifa_netmask, so sa_len can be smaller than sockaddr_in.
                            let mut mask = [0u8; 4];
                            let n = usize::from((*i.ifa_netmask).sa_len).saturating_sub(addr_off).min(4);
                            if n > 0 {
                                std::ptr::copy_nonoverlapping(i.ifa_netmask.cast::<u8>().add(addr_off), mask.as_mut_ptr(), n);
                            }
                            networks.push((u32::from_be(a.sin_addr.s_addr), u32::from_be_bytes(mask)));
                        }
                        if is_up {
                            own.insert(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()).into());
                            let name = CStr::from_ptr(i.ifa_name).to_string_lossy();
                            if !["awdl", "llw", "nan", "anpi"].iter().any(|p| name.starts_with(p)) {
                                names.insert(name.into_owned());
                            }
                        }
                    }
                }
                libc::AF_INET6 if is_up => {
                    let addr_off = std::mem::offset_of!(libc::sockaddr_in6, sin6_addr);
                    if usize::from((*i.ifa_addr).sa_len) >= addr_off + 16 {
                        let mut a = i.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned().sin6_addr.s6_addr;
                        // The kernel keeps the interface number inside link-local addresses. Packets do not have it.
                        if a[0] == 0xfe && a[1] & 0xc0 == 0x80 {
                            a[2] = 0;
                            a[3] = 0;
                        }
                        own.insert(Ipv6Addr::from(a).into());
                        let name = CStr::from_ptr(i.ifa_name).to_string_lossy();
                        if !["awdl", "llw", "nan", "anpi"].iter().any(|p| name.starts_with(p)) {
                            names.insert(name.into_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        libc::freeifaddrs(list);
    }
    InterfaceSnapshot { own, cards, networks, interfaces: names.into_iter().collect() }
}

/// Those that are up, have an address and lead somewhere else than to this computer.
pub fn interfaces() -> Vec<String> {
    interface_snapshot().interfaces
}

/// The network cards of this computer, and the IPv4 networks it is on.
#[cfg(test)]
pub fn network() -> (HashSet<[u8; 6]>, Vec<(u32, u32)>) {
    let snap = interface_snapshot();
    (snap.cards, snap.networks)
}

#[cfg(test)]
pub fn addresses() -> HashSet<IpAddr> {
    interface_snapshot().own
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same as `serve` does, but with no Mother at the other end.
    #[test]
    #[ignore = "needs administrator rights, and is run by itself by the checks on GitHub"]
    fn reads_packets_from_inside_the_sandbox() {
        let names = interfaces();
        let devices: Vec<OwnedFd> = names.iter().map(|_| open_device().unwrap()).collect();
        let mut asking = std::process::Command::new("/bin/sh").args(["-c", "for i in 1 2 3 4 5; do sleep 1; nslookup -timeout=1 example.com 1.1.1.1; done"]).spawn().unwrap();
        give_up_rights().unwrap();
        sandbox::enter().unwrap();
        // As when a VPN is turned on later.
        let sources: Vec<Source> = devices.into_iter().zip(names).filter_map(|(device, name)| {
            attach(&device, &name).unwrap();
            prepare(device, name).ok()
        }).collect();
        assert!(!sources.is_empty());
        let (mut buffer, mut length) = (vec![0u8; BUFFER as usize], 0);
        for _ in 0..100 {
            for source in &sources {
                let mut size = BUFFER;
                control(&source.device, BIOCGBLEN, &mut size).unwrap();
                // SAFETY: the buffer is as long as the kernel wants, and never shorter than we say.
                length = length.max(unsafe {
                    libc::fcntl(source.device.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
                    libc::read(source.device.as_raw_fd(), buffer.as_mut_ptr().cast::<c_void>(), (size as usize).min(buffer.len()))
                });
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = asking.wait();
        assert!(length > 0, "Nothing was read");
    }

    #[test]
    fn codes_match_the_system_headers() {
        assert_eq!(BIOCSBLEN, 0xc004_4266);
        assert_eq!(BIOCGBLEN, 0x4004_4266);
        assert_eq!(BIOCSETF, 0x8010_4267);
        assert_eq!(BIOCGDLT, 0x4004_426a);
        assert_eq!(BIOCSETIF, 0x8020_426c);
        assert_eq!(BIOCIMMEDIATE, 0x8004_4270);
    }

    #[test]
    fn splits_records() {
        let record = |bytes: &[u8], wire: u32| {
            let mut r = vec![0u8; 8];
            r.extend((bytes.len() as u32).to_ne_bytes());
            r.extend(wire.to_ne_bytes());
            r.extend([18, 0]);
            r.extend(bytes);
            r.resize(r.len().next_multiple_of(4), 0);
            r
        };
        let all = [record(b"one", 3), record(b"seven", 500), record(b"", 0)].concat();
        let mut seen = vec![];
        records(&all, |f, wire| seen.push((f.to_vec(), wire)));
        assert_eq!(seen, [(b"one".to_vec(), 3), (b"seven".to_vec(), 500), (vec![], 0)]);
        for end in 0..all.len() {
            records(&all[..end], |_, _| {});
        }
    }

    #[test]
    fn finds_interfaces() {
        assert!(!interfaces().iter().any(|n| n == "lo0"));
        let (cards, networks) = network();
        assert!(!cards.contains(&[0; 6]));
        assert!(networks.iter().all(|(_, mask)| mask.leading_ones() + mask.trailing_zeros() == 32));
    }

    #[test]
    fn sync_prunes_vanished_interfaces_and_recycles_spares_before_attaching() {
        let mk = |device: usize, name: &str| Source { device, interface: name.to_owned(), link: 4, buf_len: 1024 };
        let mut sources = vec![mk(1, "en0"), mk(2, "utun4")];
        let mut spares: Vec<usize> = vec![]; // No spares left when utun4 swaps to utun5.
        let mut unknown = vec![];

        let changed = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["en0".into(), "utun5".into()], |dev, name| Ok(mk(dev, name)));
        assert!(changed);
        assert_eq!(sources.iter().map(|s| s.interface.as_str()).collect::<Vec<_>>(), ["en0", "utun5"]);
        assert_eq!(sources[1].device, 2);
        assert!(spares.is_empty());

        // No-op tick reports unchanged.
        let again = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["en0".into(), "utun5".into()], |dev, name| Ok(mk(dev, name)));
        assert!(!again);

        // Removing utun5 recycles its fd to spares.
        let pruned = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["en0".into()], |dev, name| Ok(mk(dev, name)));
        assert!(pruned);
        assert_eq!(sources.iter().map(|s| s.interface.as_str()).collect::<Vec<_>>(), ["en0"]);
        assert_eq!(spares, [2]);
    }

    #[test]
    fn sync_retries_transient_errors_and_prunes_unknown_link_types() {
        let mk = |device: usize, name: &str| Source { device, interface: name.to_owned(), link: 4, buf_len: 1024 };
        let mut sources = vec![];
        let mut spares = vec![10, 11];
        let mut unknown = vec![];

        // Transient ioctl error during WireGuard bring-up must NOT blacklist the interface.
        let changed = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["utun6".into()], |dev, _| Err(AttachError::Transient(dev)));
        assert!(!changed);
        assert!(sources.is_empty());
        assert!(unknown.is_empty());
        assert_eq!(spares.len(), 2);

        // Next tick succeeds once the interface is ready.
        let changed = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["utun6".into()], |dev, name| Ok(mk(dev, name)));
        assert!(changed);
        assert_eq!(sources.len(), 1);
        assert_eq!(spares.len(), 1);

        // Unsupported BIOCGDLT link type enters unknown and is not retried while present.
        let mut tries = 0;
        let changed = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["utun6".into(), "mystery0".into()], |dev, _| {
            tries += 1;
            Err(AttachError::UnsupportedLink(dev))
        });
        assert!(!changed);
        assert_eq!(tries, 1);
        assert_eq!(unknown, ["mystery0"]);
        assert_eq!(spares.len(), 1);

        let _ = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["utun6".into(), "mystery0".into()], |dev, _| {
            tries += 1;
            Err(AttachError::UnsupportedLink(dev))
        });
        assert_eq!(tries, 1, "unknown link type should not be retried while still present");

        // Once mystery0 disappears, it is pruned from unknown; if reused later with a supported link, it attaches.
        let _ = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["utun6".into()], |dev, name| Ok(mk(dev, name)));
        assert!(unknown.is_empty());
        let changed = sync_interfaces(&mut sources, &mut spares, &mut unknown, &["utun6".into(), "mystery0".into()], |dev, name| Ok(mk(dev, name)));
        assert!(changed);
        assert_eq!(sources.iter().map(|s| s.interface.as_str()).collect::<Vec<_>>(), ["utun6", "mystery0"]);
    }

    #[test]
    fn spares_cover_multiple_dynamic_interfaces() {
        const { assert!(SPARES >= 8) };
        let mk = |device: usize, name: &str| Source { device, interface: name.to_owned(), link: 4, buf_len: 1024 };
        let mut sources = vec![];
        let mut spares: Vec<usize> = (0..SPARES).collect();
        let mut unknown = vec![];
        let names: Vec<String> = (0..SPARES + 2).map(|i| format!("utun{i}")).collect();
        let changed = sync_interfaces(&mut sources, &mut spares, &mut unknown, &names, |dev, name| Ok(mk(dev, name)));
        assert!(changed);
        assert_eq!(sources.len(), SPARES);
        assert!(spares.is_empty());
    }

    #[test]
    fn dispatches_vlan_tagged_ethernet_frames() {
        use crate::testing::{PUSH, client_hello, tcp};
        let mut a = Analysis::default();
        let hello = tcp(false, 50000, 443, 1, PUSH, &client_hello("vlan-inner.example", 0));
        let frame = [&[0xaa; 6][..], &[0xbb; 6], &[0x81, 0x00, 0x00, 0x2a], &[0x08, 0x00], &hello].concat();
        dispatch_frame(&mut a, 14, "en0", &frame, frame.len(), 1.0);
        assert!(a.lines.iter().any(|l| l == "name\ttcp\t10.0.0.2\t50000\t9.9.9.9\t443\tvlan-inner.example\ttls"), "{:?}", a.lines);
    }
}
