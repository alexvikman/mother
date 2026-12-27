//! Reads the few packets that tell what connections are about, and which sockets the system has, and reports to Mother.
//!
//!     mother-engine serve <user id>   started by launchd when Mother connects

mod analysis;
mod capture;
mod dns;
mod filter;
mod identity;
mod packet;
#[cfg(feature = "probe")]
mod pcap;
#[cfg(feature = "probe")]
mod probe;
mod protocols;
mod quic;
mod sandbox;
mod sockets;
#[cfg(any(test, feature = "probe"))]
mod testing;
mod tls;

/// Goes up when Mother needs a newer helper than the one installed, as that takes the password again.
/// `Helper.version` in Swift has to be the same.
pub const VERSION: u32 = 11;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(feature = "probe")]
    if arguments.first().is_some_and(|a| a == "--probe") {
        std::process::exit(probe::run_cli(&arguments[1..]));
    }
    let owner = match &arguments[..] {
        [verb, owner] if verb == "serve" => owner.parse().ok(),
        _ => None,
    };
    let Some(owner) = owner else {
        eprintln!("This program is started by launchd for Mother.");
        std::process::exit(2);
    };
    if let Err(error) = capture::serve(owner) {
        // Mother may already have hung up.
        let _ = capture::say(&format!("failed\t{error}"));
        std::process::exit(1);
    }
}
