//! What the helper cannot do, even if someone finds a way to take it over with a packet.
//!
//! When the devices are open, all that is left is to read them, ask which interfaces there are and write to Mother. The
//! kernel turns everything else down until the process ends: files, the network, other programs and the system's services.

use std::ffi::{CStr, CString, c_char, c_int};
use std::io::{self, Error, ErrorKind};
use std::ptr::null_mut;

/// What is already open can be used as before. Devices get their interface and their filter later, when a VPN is turned on.
const PROFILE: &CStr = cr#"(version 1)
(deny default)
(allow sysctl-read (sysctl-name-prefix "net.routetable"))
(allow file-ioctl (regex #"^/dev/bpf[0-9]+$"))"#;

// In the system library. Without flags, the profile is the rules themselves. Apple calls it deprecated, but has nothing else for
// programs that are not apps, and browsers count on it.
unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

/// Cannot be undone. Nothing that strangers have sent may be read if it fails.
pub fn enter() -> io::Result<()> {
    apply(PROFILE)?;
    // Anyone may read this folder, so a no can only come from the sandbox.
    match std::fs::read_dir("/") {
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Ok(()),
        _ => Err(Error::other("the sandbox does not keep anything out")),
    }
}

fn apply(profile: &CStr) -> io::Result<()> {
    let mut error = null_mut();
    // SAFETY: the profile ends with a zero, and the error is copied before it is freed.
    unsafe {
        if sandbox_init(profile.as_ptr(), 0, &mut error) != 0 {
            let why = if error.is_null() { CString::default() } else { CStr::from_ptr(error).to_owned() };
            if !error.is_null() {
                sandbox_free_error(error);
            }
            return Err(Error::other(format!("the sandbox could not be used: {}", why.to_string_lossy().trim())));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::capture;
    use std::fs::File;
    use std::io::{ErrorKind, Read};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::unix::net::UnixStream;
    use std::process::Command;

    /// Runs one of the tests below in a process of its own, as there is no way out of the sandbox.
    fn alone(name: &str) {
        let output = Command::new(std::env::current_exe().unwrap()).args(["--exact", name, "--ignored", "--nocapture"]).output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success() && text.contains("1 passed"), "{text}");
    }

    #[test]
    fn keeps_everything_else_out() {
        alone("sandbox::tests::inside");
    }

    #[test]
    #[ignore = "run by the test above"]
    fn inside() {
        let refused = |what: &str, error: Option<std::io::Error>| {
            assert_eq!(error.map(|e| e.kind()), Some(ErrorKind::PermissionDenied), "{what}");
        };
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let (address, mut open) = (server.local_addr().unwrap(), File::open("/etc/hosts").unwrap());
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let temporary = std::env::temp_dir().join(format!("mother-sandbox-{}", std::process::id()));
        // All of this works outside.
        assert!(TcpStream::connect(address).is_ok() && UnixStream::connect("/var/run/mDNSResponder").is_ok());
        assert!(Command::new("/usr/bin/true").status().unwrap().success());
        let before = (capture::interfaces(), capture::addresses(), capture::network());

        super::enter().unwrap();

        refused("reading", File::open("/etc/hosts").err());
        refused("reading a device", File::open("/dev/bpf0").err());
        refused("writing", File::create(&temporary).err());
        refused("connecting", TcpStream::connect(address).err());
        refused("listening", TcpListener::bind("127.0.0.1:0").err());
        refused("sending", socket.send_to(b"a", address).err());
        refused("the system's services", UnixStream::connect("/var/run/mDNSResponder").err());
        refused("starting programs", Command::new("/usr/bin/true").status().err());
        // SAFETY: a plain call, which only asks whether it would be allowed.
        assert_ne!(unsafe { libc::kill(libc::getppid(), 0) }, 0, "other programs");
        // What is needed still works.
        assert_eq!(before, (capture::interfaces(), capture::addresses(), capture::network()));
        let mut text = String::new();
        assert!(open.read_to_string(&mut text).is_ok() && text.contains("localhost"));
        // Another set of rules comes on top and lets nothing out.
        let _ = super::apply(c"(version 1)(allow default)");
        refused("reading after asking for more", File::open("/etc/hosts").err());
    }
}
