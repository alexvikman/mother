//! Reads the few packets that tell what connections are about, and reports to Mother.
//!
//!     mother-engine listen <socket>   as the ordinary user, started by Mother
//!     mother-engine grant <socket>    as root, for a moment

mod analysis;
mod capture;
mod dns;
mod filter;
mod packet;
mod quic;
#[cfg(test)]
mod testing;
mod tls;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["listen", path] => capture::listen(path),
        ["grant", path] => capture::grant(path),
        _ => {
            eprintln!("This program is started by Mother.");
            std::process::exit(2);
        }
    };
    if let Err(error) = result {
        println!("status\tfailed\t{error}");
        eprintln!("{error}");
        std::process::exit(1);
    }
}
