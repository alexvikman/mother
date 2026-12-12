//! Reading packets from the kernel through BPF.
//!
//! Only opening a BPF device needs administrator rights. `serve` is started by launchd as root when Mother connects. It
//! opens the devices, gives up its rights for good and only then looks at what strangers send.

use crate::{analysis::Analysis, filter};
use std::collections::BTreeSet;
use std::ffi::{CStr, c_int, c_ulong, c_void};
use std::fs::OpenOptions;
use std::io::{self, Error, Write};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

/// Devices without an interface, for those that appear later, such as a VPN.
const SPARES: usize = 6;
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

/// Talks to Mother on stdin and stdout, which launchd has made the two ends of one connection. Only `owner` is let in.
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

    // Without a network there is nothing to read yet, but one may come.
    run(opened.into_iter().filter_map(|(device, name)| prepare(device, name)).collect(), spares)
}

/// Becomes `nobody`, who owns nothing and whom the user's other programs cannot look into.
fn give_up_rights() -> io::Result<()> {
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

struct Source {
    device: OwnedFd,
    interface: String,
    link: usize,
}

fn attach(device: &OwnedFd, interface: &str) -> io::Result<()> {
    // SAFETY: all zeroes is a valid ifreq.
    let mut request: libc::ifreq = unsafe { zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(interface.bytes().take(15)) {
        *to = from as _;
    }
    control(device, BIOCSETIF, &mut request)
}

/// Sets the filter that fits the kind of network. `None` for kinds we do not know.
fn prepare(device: OwnedFd, interface: String) -> Option<Source> {
    let mut kind = 0u32;
    control(&device, BIOCGDLT, &mut kind).ok()?;
    let link = match kind {
        0 => 4,    // Tunnels
        1 => 14,   // Ethernet and Wi-Fi
        12 => 0,   // Bare IP
        _ => return None,
    };
    let mut instructions = filter::program(link as u32);
    let mut program = libc::bpf_program { bf_len: instructions.len() as u32, bf_insns: instructions.as_mut_ptr() };
    control(&device, BIOCSETF, &mut program).ok()?;
    control(&device, BIOCIMMEDIATE, &mut 1u32).ok()?;
    Some(Source { device, interface, link })
}

fn run(mut sources: Vec<Source>, mut spares: Vec<OwnedFd>) -> io::Result<()> {
    let start = Instant::now();
    let mut analysis = Analysis::default();
    let mut buffer = vec![0u8; BUFFER as usize];
    let (mut names, mut checked) = (None, f64::NEG_INFINITY);
    // Kinds of networks we cannot read. Trying again would only use up the spares.
    let mut unknown: Vec<String> = vec![];
    loop {
        let now = start.elapsed().as_secs_f64();
        if now - checked >= 2.0 {
            checked = now;
            analysis.clean_up(now);
            analysis.set_own(addresses().into_iter().map(|(_, address)| address).collect());
            let present = interfaces();
            for name in &present {
                if unknown.contains(name) || sources.iter().any(|s| s.interface == *name) {
                    continue;
                }
                let Some(device) = spares.pop() else { break };
                if attach(&device, name).is_ok() {
                    match prepare(device, name.clone()) {
                        Some(source) => sources.push(source),
                        None => unknown.push(name.clone()),
                    }
                } else {
                    spares.push(device);
                }
            }
        }
        let current = sources.iter().map(|s| s.interface.as_str()).collect::<Vec<_>>().join(",");
        if names.as_ref() != Some(&current) {
            say(&format!("reading\t{current}"))?;
            names = Some(current);
        }

        let devices: Vec<RawFd> = sources.iter().map(|s| s.device.as_raw_fd()).collect();
        let active = ready(&devices, Some(Duration::from_secs(2)))?;
        let mut gone = vec![];
        for (i, source) in sources.iter().enumerate().filter(|(i, _)| active.contains(&devices[*i])) {
            let mut size = BUFFER;
            let _ = control(&source.device, BIOCGBLEN, &mut size);
            buffer.resize(size as usize, 0); // The kernel insists on exactly its own size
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
            records(&buffer[..length as usize], |frame| {
                let Some(packet) = frame.get(source.link..) else { return };
                if source.link == 14 && frame[12..14] == [8, 6] { analysis.arp(packet, time) } else { analysis.take(packet, time) }
            });
        }
        // A VPN that is turned off takes its interface with it. The device can be used again.
        for i in gone.into_iter().rev() {
            spares.push(sources.remove(i).device);
        }
        if !analysis.lines.is_empty() {
            let mut text = analysis.lines.join("\n");
            text.push('\n');
            analysis.lines.clear();
            io::stdout().write_all(text.as_bytes())?;
            io::stdout().flush()?;
        }
    }
}

/// Splits what was read into packets.
fn records(mut b: &[u8], mut each: impl FnMut(&[u8])) {
    while b.len() >= 18 {
        let number = |at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().expect("four bytes")) as usize;
        let captured = number(8);
        let header = usize::from(u16::from_ne_bytes([b[16], b[17]]));
        let Some(frame) = b.get(header..header + captured) else { return };
        each(frame);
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
fn ready(devices: &[RawFd], timeout: Option<Duration>) -> io::Result<Vec<RawFd>> {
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

/// Those that are up, have an address and lead somewhere else than to this computer.
fn interfaces() -> Vec<String> {
    let names: BTreeSet<String> = addresses().into_iter().map(|(name, _)| name).collect();
    // Apple's own links between devices. They never carry names.
    names.into_iter().filter(|n| !["awdl", "llw", "nan", "anpi"].iter().any(|p| n.starts_with(p))).collect()
}

/// Every address of this computer that others can use, with the interface it belongs to.
fn addresses() -> Vec<(String, IpAddr)> {
    let mut found = vec![];
    let mut list = std::ptr::null_mut();
    // SAFETY: the list is valid until it is freed, and is read before that. The family tells which kind of address it is.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return found;
        }
        let mut item = list;
        while let Some(i) = item.as_ref() {
            item = i.ifa_next;
            let flags = i.ifa_flags as c_int;
            if flags & libc::IFF_UP == 0 || flags & libc::IFF_LOOPBACK != 0 || i.ifa_addr.is_null() {
                continue;
            }
            let address: IpAddr = match c_int::from((*i.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let a = i.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                    Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()).into()
                }
                libc::AF_INET6 => {
                    let mut a = i.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned().sin6_addr.s6_addr;
                    // The kernel keeps the interface number inside link-local addresses. Packets do not have it.
                    if a[0] == 0xfe && a[1] & 0xc0 == 0x80 {
                        a[2] = 0;
                        a[3] = 0;
                    }
                    Ipv6Addr::from(a).into()
                }
                _ => continue,
            };
            found.push((CStr::from_ptr(i.ifa_name).to_string_lossy().into_owned(), address));
        }
        libc::freeifaddrs(list);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let record = |bytes: &[u8]| {
            let mut r = vec![0u8; 8];
            r.extend((bytes.len() as u32).to_ne_bytes());
            r.extend((bytes.len() as u32).to_ne_bytes());
            r.extend([18, 0]);
            r.extend(bytes);
            r.resize(r.len().next_multiple_of(4), 0);
            r
        };
        let all = [record(b"one"), record(b"seven"), record(b"")].concat();
        let mut seen = vec![];
        records(&all, |f| seen.push(f.to_vec()));
        assert_eq!(seen, [b"one".to_vec(), b"seven".to_vec(), vec![]]);
        for end in 0..all.len() {
            records(&all[..end], |_| {});
        }
    }

    #[test]
    fn finds_interfaces() {
        assert!(!interfaces().iter().any(|n| n == "lo0"));
    }
}
