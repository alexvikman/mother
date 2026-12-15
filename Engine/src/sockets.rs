//! Tells Mother about every socket on the Mac.
//!
//! macOS only shows a program the sockets of the user who runs it. Those of the system and of programs that run with all
//! rights are kept from everyone but root. The kernel decides that once, when someone connects to its statistics, and goes by
//! it for as long as the connection lasts. So the rights are only needed to connect, and can be given up right after.
//!
//! This never runs in the process that reads packets. What comes from here is written by the kernel, not by strangers.

use crate::capture::{ready, say};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt::Write as _;
use std::io::{self, BufWriter, Error, Write};
use std::mem::transmute;
use std::ptr::null;
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

/// What is told about each, in this order. `SystemSockets.keys` in Swift has to be the same.
const KEYS: [&str; 19] = [
    "provider", "processID", "uniqueProcessID", "processName", "startAbsoluteTime", "localAddress", "remoteAddress", "ifLoopback", "TCPState", "interface",
    "rxBytes", "txBytes", "rxPackets", "txPackets", "txRetransmittedBytes", "rxOutOfOrderBytes", "rttAverage", "rttMinimum", "txWindow",
];
const REMOTE: usize = 6;
const LOOPBACK: usize = 7;
const STEP: Duration = Duration::from_millis(500);

type Object = *const c_void;

// The functions that Apple has not described are looked up when they are needed, as in `KernelStatistics.swift`.
type Create = unsafe extern "C" fn(Object, Object, *const Block) -> Object;
type Add = unsafe extern "C" fn(Object, i64, i64);
type Give = unsafe extern "C" fn(Object, *const Block);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(allocator: Object, text: *const c_char, encoding: u32) -> Object;
    fn CFStringGetCString(text: Object, to: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFDictionaryGetValue(dictionary: Object, key: Object) -> Object;
    fn CFGetTypeID(object: Object) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFNumberIsFloatType(number: Object) -> u8;
    fn CFNumberGetValue(number: Object, kind: isize, to: *mut c_void) -> u8;
    fn CFBooleanGetValue(boolean: Object) -> u8;
    fn CFDataGetLength(data: Object) -> isize;
    fn CFDataGetBytePtr(data: Object) -> *const u8;
}
const UTF8: u32 = 0x0800_0100;

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attributes: Object) -> Object;
    static _NSConcreteStackBlock: [Object; 32];
}

/// A function with a number to remember, in the form that Apple's frameworks take. They make copies of it, for which the size is enough,
/// as there is nothing in it that has to be freed.
#[repr(C)]
struct Block {
    class: Object,
    flags: c_int,
    reserved: c_int,
    run: Object,
    size: &'static [usize; 2],
    id: u64,
}

impl Block {
    fn new(run: Object, id: u64) -> Block {
        static SIZE: [usize; 2] = [0, size_of::<Block>()];
        Block { class: (&raw const _NSConcreteStackBlock).cast(), flags: 0, reserved: 0, run, size: &SIZE, id }
    }
}

struct Functions {
    /// `KEYS`, as the system writes them.
    keys: [Object; KEYS.len()],
    cf_number: usize,
    cf_boolean: usize,
    cf_data: usize,
    cf_string: usize,
    describe: Give,
    removed: Give,
    query: Give,
    manager: OnceLock<Pointer>,
}
struct Pointer(Object);
// SAFETY: the keys never change, the functions may be called from any thread, and so may those of the manager.
unsafe impl Send for Functions {}
unsafe impl Sync for Functions {}
unsafe impl Send for Pointer {}
unsafe impl Sync for Pointer {}
static FUNCTIONS: OnceLock<Functions> = OnceLock::new();

#[derive(Default)]
struct News {
    next: u64,
    /// What was last said about each, as only changes are worth repeating.
    said: HashMap<u64, String>,
    lines: Vec<String>,
    is_asking: bool,
}
static NEWS: OnceLock<Mutex<News>> = OnceLock::new();
static ANSWERED: Condvar = Condvar::new();

fn news() -> MutexGuard<'static, News> {
    NEWS.get_or_init(|| Mutex::new(News::default())).lock().expect("nobody panics while holding it")
}

/// Connects with the rights that the process has now. They are not needed afterwards.
pub fn open() -> io::Result<()> {
    let missing = |name: &str| Error::other(format!("{name} is missing in this version of macOS"));
    // SAFETY: the functions are what their types say, the same as in `KernelStatistics.swift`, and every text ends with a zero.
    unsafe {
        let library = libc::dlopen(c"/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics".as_ptr(), libc::RTLD_NOW);
        if library.is_null() {
            return Err(missing("NetworkStatistics"));
        }
        let find = |name: &CStr| {
            let found = libc::dlsym(library, name.as_ptr());
            if found.is_null() { Err(missing(&name.to_string_lossy())) } else { Ok(found) }
        };
        let give = |name| find(name).map(|f| transmute::<*mut c_void, Give>(f));
        let add = |name| find(name).map(|f| transmute::<*mut c_void, Add>(f));
        let create = transmute::<*mut c_void, Create>(find(c"NStatManagerCreate")?);
        let all = [add(c"NStatManagerAddAllTCPWithFilter")?, add(c"NStatManagerAddAllUDPWithFilter")?];
        let keys = KEYS.map(|key| CFStringCreateWithCString(null(), CString::new(key).expect("no zeroes").as_ptr(), UTF8));
        let functions = Functions {
            keys,
            cf_number: CFNumberGetTypeID(),
            cf_boolean: CFBooleanGetTypeID(),
            cf_data: CFDataGetTypeID(),
            cf_string: CFStringGetTypeID(),
            describe: give(c"NStatSourceSetDescriptionBlock")?, removed: give(c"NStatSourceSetRemovedBlock")?,
            query: give(c"NStatManagerQueryAllSourcesUpdate")?, manager: OnceLock::new(),
        };
        let functions = FUNCTIONS.get_or_init(|| functions);
        let queue = dispatch_queue_create(c"mother.sockets".as_ptr(), null());
        let manager = create(null(), queue, &Block::new(found as Object, 0));
        if manager.is_null() {
            return Err(Error::other("The system refused to share its network statistics."));
        }
        let _ = functions.manager.set(Pointer(manager));
        for add in all {
            add(manager, 0, 0);
        }
    }
    // Only an answer shows that it is connected.
    ask();
    let (news, _) = ANSWERED.wait_timeout_while(news(), Duration::from_secs(5), |n| n.is_asking).expect("as above");
    if news.is_asking { Err(Error::other("The system does not answer about its network statistics.")) } else { Ok(()) }
}

/// Never more than one question at a time, however slow the answer.
fn ask() {
    let Some(functions) = FUNCTIONS.get() else { return };
    let Some(manager) = functions.manager.get() else { return };
    if !std::mem::replace(&mut news().is_asking, true) {
        // SAFETY: the manager is never destroyed, and the block is copied.
        unsafe { (functions.query)(manager.0, &Block::new(answered as Object, 0)) };
    }
}

// What the system calls, one at a time on its own queue.

extern "C" fn answered(_: *const Block) {
    news().is_asking = false;
    ANSWERED.notify_all();
}

extern "C" fn found(_: *const Block, source: Object, _: Object) {
    let id = {
        let mut news = news();
        news.next += 1;
        news.next
    };
    let functions = FUNCTIONS.get().expect("set before this is given to the system");
    // SAFETY: the source is valid during the call, and the blocks are copied.
    unsafe {
        (functions.describe)(source, &Block::new(described as Object, id));
        (functions.removed)(source, &Block::new(gone as Object, id));
    }
}

thread_local! {
    static SCRATCH: RefCell<String> = RefCell::new(String::with_capacity(256));
}

extern "C" fn described(block: *const Block, about: Object) {
    let functions = FUNCTIONS.get().expect("as above");
    // SAFETY: both are valid during the call, and the dictionary has texts as keys.
    unsafe {
        let id = (*block).id;
        let loopback = is_loopback_value(CFDictionaryGetValue(about, functions.keys[LOOPBACK]), functions);
        let has_remote = loopback && has_raw_address_value(CFDictionaryGetValue(about, functions.keys[REMOTE]), functions);
        if has_remote {
            let news = news();
            if !news.said.contains_key(&id) {
                return;
            }
        }
        SCRATCH.with(|cell| {
            let mut line = cell.borrow_mut();
            line.clear();
            for (i, &key) in functions.keys.iter().enumerate() {
                if i > 0 {
                    line.push('\t');
                }
                write_value(CFDictionaryGetValue(about, key), functions, &mut line);
            }
            news().take_line(id, has_remote, &line);
        });
    }
}

extern "C" fn gone(block: *const Block) {
    // SAFETY: valid during the call.
    let id = unsafe { (*block).id };
    news().end(id);
}

impl News {
    #[cfg(test)]
    fn take(&mut self, id: u64, values: &[String; KEYS.len()]) {
        let is_local_pair = values[LOOPBACK] == "1" && has_address(&values[REMOTE]);
        if is_local_pair && !self.said.contains_key(&id) {
            return;
        }
        let line = values.join("\t");
        self.take_line(id, is_local_pair, &line);
    }

    fn take_line(&mut self, id: u64, is_local_pair: bool, line: &str) {
        // Mother does not show what programs on the Mac say to each other, but has to know if a port it has been told about is used for that.
        if let Some(existing) = self.said.get_mut(&id) {
            if existing == line {
                return;
            }
            existing.clear();
            existing.push_str(line);
        } else {
            if is_local_pair {
                return;
            }
            self.said.insert(id, line.to_owned());
        }
        let mut out = String::with_capacity(8 + 20 + line.len());
        let _ = write!(out, "socket\t{id}\t{line}");
        self.lines.push(out);
    }

    fn end(&mut self, id: u64) {
        if self.said.remove(&id).is_some() {
            self.lines.push(format!("gone\t{id}"));
        }
    }
}

/// Whether the address in a `sockaddr`, written as hex, is anything but zeroes.
#[cfg(test)]
fn has_address(hex: &str) -> bool {
    let part = if hex.get(2..4) == Some("1e") { hex.get(16..48) } else { hex.get(8..16) };
    part.is_some_and(|p| p.bytes().any(|b| b != b'0'))
}

unsafe fn is_loopback_value(value: Object, f: &Functions) -> bool {
    if value.is_null() {
        return false;
    }
    // SAFETY: valid CF object checked by type ID before reading.
    unsafe {
        let kind = CFGetTypeID(value);
        if kind == f.cf_boolean {
            CFBooleanGetValue(value) != 0
        } else if kind == f.cf_number {
            let mut number = 0i64;
            CFNumberGetValue(value, 4, (&raw mut number).cast());
            number == 1
        } else {
            false
        }
    }
}

unsafe fn has_raw_address_value(value: Object, f: &Functions) -> bool {
    if value.is_null() {
        return false;
    }
    // SAFETY: valid CF object checked to be CFData before reading bytes.
    unsafe {
        if CFGetTypeID(value) != f.cf_data {
            return false;
        }
        let length = CFDataGetLength(value).clamp(0, 128) as usize;
        let ptr = CFDataGetBytePtr(value);
        if ptr.is_null() {
            return false;
        }
        let bytes = std::slice::from_raw_parts(ptr, length);
        let part = if bytes.get(1) == Some(&0x1e) { bytes.get(8..24) } else { bytes.get(4..8) };
        part.is_some_and(|p| p.iter().any(|&b| b != 0))
    }
}

/// Appends a value in one word into `out`. Writes nothing when missing or of another kind than any we know.
unsafe fn write_value(value: Object, f: &Functions, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if value.is_null() {
        return;
    }
    // SAFETY: the caller has a valid object, which is only read as what it says that it is.
    unsafe {
        let kind = CFGetTypeID(value);
        if kind == f.cf_number {
            const SIGNED: isize = 4;
            const DOUBLE: isize = 13;
            if CFNumberIsFloatType(value) != 0 {
                let mut number = 0f64;
                CFNumberGetValue(value, DOUBLE, (&raw mut number).cast());
                let _ = write!(out, "{number}");
                return;
            }
            let mut number = 0i64;
            CFNumberGetValue(value, SIGNED, (&raw mut number).cast());
            let _ = write!(out, "{number}");
            return;
        }
        if kind == f.cf_boolean {
            out.push(if CFBooleanGetValue(value) != 0 { '1' } else { '0' });
            return;
        }
        if kind == f.cf_data {
            // No address is longer.
            let length = CFDataGetLength(value).clamp(0, 128) as usize;
            let bytes = CFDataGetBytePtr(value);
            if !bytes.is_null() {
                out.reserve(length * 2);
                for &b in std::slice::from_raw_parts(bytes, length) {
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0xf) as usize] as char);
                }
            }
            return;
        }
        let mut letters = [0 as c_char; 256];
        if kind == f.cf_string && CFStringGetCString(value, letters.as_mut_ptr(), letters.len() as isize, UTF8) != 0 {
            // Programs choose their own names.
            for c in CStr::from_ptr(letters.as_ptr()).to_string_lossy().chars() {
                out.push(if c.is_control() { '?' } else { c });
            }
        }
    }
}

/// Tells what there is and then what changes, until Mother hangs up.
pub fn run() -> io::Result<()> {
    say("watching")?;
    let mut lines = Vec::new();
    loop {
        std::mem::swap(&mut lines, &mut news().lines);
        if !lines.is_empty() {
            let stdout = io::stdout();
            let mut out = BufWriter::new(stdout.lock());
            for line in &lines {
                out.write_all(line.as_bytes())?;
                out.write_all(b"\n")?;
            }
            out.flush()?;
            lines.clear();
        }
        ready(&[], Some(STEP))?;
        ask();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{capture::give_up_rights, sandbox, testing::alone};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::time::Instant;

    /// Asks until something is as it should be, and gives all that has been told so far.
    fn until(all: &mut Vec<String>, what: &str, is_right: impl Fn(&[String]) -> bool) {
        let end = Instant::now() + Duration::from_secs(8);
        while !is_right(all) {
            assert!(Instant::now() < end, "{what}: {all:#?}");
            ask();
            std::thread::sleep(Duration::from_millis(50));
            all.append(&mut news().lines);
        }
    }

    fn port(address: std::net::SocketAddr) -> String {
        format!("{:04x}", address.port())
    }

    #[test]
    fn tells_about_sockets_from_inside_the_sandbox() {
        alone("sockets::tests::inside");
    }

    #[test]
    #[ignore = "run by the test above"]
    fn inside() {
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let (waiting, talking) = (UdpSocket::bind("127.0.0.1:0").unwrap(), TcpStream::connect(door.local_addr().unwrap()).unwrap());
        open().unwrap();
        sandbox::enter().unwrap();
        let (mut all, me) = (vec![], std::process::id().to_string());
        let of = |line: &str, port: &str| {
            let parts: Vec<&str> = line.split('\t').collect();
            parts[0] == "socket" && parts.len() == KEYS.len() + 2 && parts[3] == me && parts[7].get(4..8) == Some(port)
        };
        let (a, b, c) = (port(door.local_addr().unwrap()), port(waiting.local_addr().unwrap()), port(talking.local_addr().unwrap()));
        until(&mut all, "Both are told", |all| all.iter().any(|l| of(l, &a) && l.contains("\tListen\t")) && all.iter().any(|l| of(l, &b) && l.contains("\tUDP\t")));
        assert!(!all.iter().any(|l| of(l, &c)), "What stays on the Mac is left out");
        let count = all.iter().filter(|l| of(l, &a)).count();
        assert_eq!(count, 1, "Nothing is repeated");
        let id = all.iter().find(|l| of(l, &a)).unwrap().split('\t').nth(1).unwrap().to_string();
        drop(door);
        until(&mut all, "It ends", |all| all.contains(&format!("gone\t{id}")));
    }

    /// The same as `serve` does, but with no Mother at the other end.
    #[test]
    #[ignore = "needs administrator rights, and is run by itself by the checks on GitHub"]
    fn sees_the_system_after_giving_up_its_rights() {
        open().unwrap();
        give_up_rights().unwrap();
        sandbox::enter().unwrap();
        // Opened when there are no rights left, by a program that has them.
        news().lines.clear();
        news().said.clear();
        let mut all = vec![];
        until(&mut all, "The system's own", |all| all.iter().any(|l| l.contains("\tmDNSResponder\t") && l.contains("14e9")));
    }

    #[test]
    fn says_what_has_changed() {
        let mut news = News::default();
        let mut values = KEYS.map(String::from);
        values[LOOPBACK] = "1".into();
        values[REMOTE] = "10020016010203040000000000000000".into();
        news.take(1, &values);
        news.end(1);
        assert!(news.lines.is_empty(), "Never told about, so nothing has ended");
        values[REMOTE] = "10020000000000000000000000000000".into();
        news.take(1, &values);
        news.take(1, &values);
        assert_eq!(news.lines.len(), 1);
        values[REMOTE] = "10020016010203040000000000000000".into();
        news.take(1, &values);
        news.end(1);
        news.end(1);
        assert_eq!((news.lines.len(), news.lines.last().map(String::as_str)), (3, Some("gone\t1")));
        assert!(news.said.is_empty());
    }

    #[test]
    fn tells_addresses_from_zeroes() {
        assert!(has_address("1002005016c9b00100000000000000000"));
        assert!(!has_address("10020050000000000000000000000000"));
        assert!(has_address(&format!("1c1e0050000000000{:0>31}00000000", "1")));
        assert!(!has_address(&format!("1c1e0050{:0>48}", "")));
        assert!(!has_address("") && !has_address("10"));
    }
}
