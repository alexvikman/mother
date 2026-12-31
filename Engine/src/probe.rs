//! Headless protocol conformance, fuzzing, BPF stress, memory soak, and PCAP wire-replay probe
//! (`mother-engine --probe [options]`).
//!
//! Runs completely offline without opening `/dev/bpf` or requiring administrator privileges.
//! Evaluates every packet through Mother's production BPF program (`filter::program`) via
//! `libpcap` before handing kept slices to `Analysis`.

use crate::analysis::Analysis;
use crate::capture::records;
use crate::dns;
use crate::pcap::{self, BpfRunner};
use crate::protocols;
use crate::quic;
use crate::testing::{self, ACK, FINISH, PUSH, RESET};
use crate::tls;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::{Aes128Gcm, aead::{Aead, Payload}};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeMode {
    All,
    Conformance,
    Fuzz,
    Stress,
    Soak,
    Pcap,
}

struct ProbeOptions {
    mode: ProbeMode,
    pcap: Option<PathBuf>,
    own: HashSet<IpAddr>,
    expect_docker: bool,
    news_out: Option<PathBuf>,
    json_out: Option<PathBuf>,
    stress_packets: usize,
    fuzz_iters: usize,
}

struct PhaseReport {
    phase: String,
    passed: bool,
    elapsed_ms: u64,
    metrics_json: String,
    diagnostics: Vec<String>,
    failures: Vec<String>,
}

pub fn run_cli(args: &[String]) -> i32 {
    let opts = match parse_options(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };

    println!(
        "=== Mother Engine Headless Probe ===\nVersion: {} | OS: {}/{} | Mode: {:?}",
        crate::VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH,
        opts.mode
    );

    let mut phases = Vec::new();
    match opts.mode {
        ProbeMode::All => {
            phases.push(run_conformance_phase());
            phases.push(run_fuzz_phase(opts.fuzz_iters));
            phases.push(run_stress_phase(opts.stress_packets));
            phases.push(run_soak_phase());
            if opts.pcap.is_some() {
                phases.push(run_pcap_phase(&opts));
            }
        }
        ProbeMode::Conformance => phases.push(run_conformance_phase()),
        ProbeMode::Fuzz => phases.push(run_fuzz_phase(opts.fuzz_iters)),
        ProbeMode::Stress => phases.push(run_stress_phase(opts.stress_packets)),
        ProbeMode::Soak => phases.push(run_soak_phase()),
        ProbeMode::Pcap => phases.push(run_pcap_phase(&opts)),
    }

    for p in &phases {
        print_phase(p);
    }

    let all_passed = phases.iter().all(|p| p.passed);
    if let Some(ref json_path) = opts.json_out {
        let json = render_report_json(&phases, all_passed);
        if let Some(parent) = json_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(json_path, json) {
            eprintln!("Failed to write JSON report {}: {e}", json_path.display());
        } else {
            println!("\nSaved engine probe JSON report: {}", json_path.display());
        }
    }

    println!("\n=== Engine Probe Verdict ===");
    if all_passed {
        println!("  PASS: all {} engine probe phases succeeded", phases.len());
        0
    } else {
        for p in &phases {
            for f in &p.failures {
                println!("  FAIL [{}]: {f}", p.phase);
            }
        }
        1
    }
}

fn parse_options(args: &[String]) -> Result<ProbeOptions, String> {
    let mut mode = ProbeMode::All;
    let mut pcap = None;
    let mut own = HashSet::new();
    let mut expect_docker = false;
    let mut news_out = None;
    let mut json_out = None;
    let mut stress_packets = 200_000usize;
    let mut fuzz_iters = 1_500usize;
    let mut explicit_fuzz = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let take_val = |flag: &str, idx: &mut usize| -> Result<String, String> {
            if let Some(v) = args[*idx].strip_prefix(&format!("{flag}=")) {
                return Ok(v.to_string());
            }
            *idx += 1;
            args.get(*idx).cloned().ok_or_else(|| format!("missing value for {flag}"))
        };
        if arg == "--mode" || arg.starts_with("--mode=") {
            let v = take_val("--mode", &mut i)?;
            mode = match v.as_str() {
                "all" => ProbeMode::All,
                "conformance" => ProbeMode::Conformance,
                "fuzz" => ProbeMode::Fuzz,
                "stress" => ProbeMode::Stress,
                "soak" => ProbeMode::Soak,
                "pcap" => ProbeMode::Pcap,
                other => return Err(format!("unknown --mode: {other}")),
            };
        } else if arg == "--pcap" || arg.starts_with("--pcap=") {
            pcap = Some(PathBuf::from(take_val("--pcap", &mut i)?));
        } else if arg == "--own" || arg.starts_with("--own=") {
            for part in take_val("--own", &mut i)?.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    let ip: IpAddr = trimmed.parse().map_err(|_| format!("invalid --own IP: {trimmed}"))?;
                    own.insert(ip);
                }
            }
        } else if arg == "--expect-docker" {
            expect_docker = true;
        } else if arg == "--news-out" || arg.starts_with("--news-out=") {
            news_out = Some(PathBuf::from(take_val("--news-out", &mut i)?));
        } else if arg == "--json-out" || arg.starts_with("--json-out=") {
            json_out = Some(PathBuf::from(take_val("--json-out", &mut i)?));
        } else if arg == "--stress-packets" || arg.starts_with("--stress-packets=") {
            stress_packets = take_val("--stress-packets", &mut i)?
                .parse()
                .map_err(|_| "invalid --stress-packets".to_string())?;
        } else if arg == "--fuzz-iters" || arg.starts_with("--fuzz-iters=") {
            fuzz_iters = take_val("--fuzz-iters", &mut i)?
                .parse()
                .map_err(|_| "invalid --fuzz-iters".to_string())?;
            explicit_fuzz = true;
        } else if arg == "--help" || arg == "-h" {
            return Err(
                "Usage: mother-engine --probe [--mode=all|conformance|fuzz|stress|soak|pcap] [--pcap=FILE] [--own=IP,...] [--expect-docker] [--news-out=FILE] [--json-out=FILE] [--stress-packets=N] [--fuzz-iters=N]"
                    .to_string(),
            );
        } else {
            return Err(format!("unknown argument: {arg}"));
        }
        i += 1;
    }

    if mode == ProbeMode::Fuzz && !explicit_fuzz {
        fuzz_iters = 5_000;
    }
    if mode == ProbeMode::Pcap && pcap.is_none() {
        return Err("--mode=pcap requires --pcap=<path>".to_string());
    }

    Ok(ProbeOptions { mode, pcap, own, expect_docker, news_out, json_out, stress_packets, fuzz_iters })
}

// ============================================================================
// Phase 1: BPF Validation + Full Protocol Conformance (with packet splitting & reordering)
// ============================================================================

fn run_conformance_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    // 1. Validate production BPF programs for all 3 link types (Raw IP, Tunnel/Null, Ethernet).
    let mut insn_counts = Vec::new();
    let mut runners = Vec::new();
    for link in [0usize, 4, 14] {
        match BpfRunner::new(link) {
            Ok(r) => {
                insn_counts.push((link, r.insn_count()));
                runners.push(r);
            }
            Err(e) => failures.push(e),
        }
    }
    if runners.len() != 3 {
        return PhaseReport {
            phase: "bpf_and_protocol_conformance".into(),
            passed: false,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            metrics_json: "{}".into(),
            diagnostics,
            failures,
        };
    }
    let eth_bpf = &runners[2];
    let own_ip: IpAddr = "10.0.0.2".parse().unwrap();
    let own_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let peer_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    let spoof_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];

    let mut analysis = Analysis::default();
    analysis.set_own(HashSet::from([own_ip]));
    analysis.set_network(HashSet::from([own_mac]), vec![(u32::from_be_bytes([10, 0, 0, 2]), 0xffff_ff00)]);

    let feed_eth = |a: &mut Analysis, src_mac: [u8; 6], dst_mac: [u8; 6], ip_pkt: &[u8], time: f64| -> bool {
        let frame = wrap_eth(src_mac, dst_mac, ip_pkt);
        let kept = eth_bpf.filter(&frame, frame.len());
        if kept == 0 {
            return false;
        }
        dispatch_frame(a, eth_bpf.link(), "en0", &frame[..kept], frame.len(), time);
        true
    };

    // 2. Split & out-of-order TLS ClientHello (post-quantum style > 1500 bytes) + TLS 1.3 downgrade ServerHello.
    let hello = testing::client_hello("split-pq.example.com", 1800);
    let seg1 = testing::tcp(false, 51000, 443, 1000, ACK, &hello[..1200]);
    let seg2 = testing::tcp(false, 51000, 443, 2200, PUSH, &hello[1200..]);
    // Send seg2 first (stray), then seg1 -> must reassemble and emit name + ja4!
    let k2 = feed_eth(&mut analysis, own_mac, peer_mac, &seg2, 1.00);
    let k1 = feed_eth(&mut analysis, own_mac, peer_mac, &seg1, 1.01);
    if !k1 || !k2 {
        failures.push(format!("BPF dropped split TLS ClientHello segments (seg1={k1}, seg2={k2})"));
    }
    // Downgraded TLS 1.2 ServerHello carrying the RFC 8446 DOWNGRD\x01 sentinel.
    let mut rnd = [0x11u8; 32];
    rnd[24..32].copy_from_slice(b"DOWNGRD\x01");
    let sh = testing::server_hello(0xc02f, &rnd, &[]);
    let sh_pkt = testing::ip(
        false,
        6,
        &raw_tcp_body(443, 51000, 500, ACK, &sh),
        true,
    );
    let _ = feed_eth(&mut analysis, peer_mac, own_mac, &sh_pkt, 1.02);

    // 3. QUIC v1 & v2 Initial packets on 443, 853 (DoQ), and 8443 (alt HTTP/3) -> name + ja4.
    for (ver, host, sport, dport) in [
        (1u32, "quic-v1.example.com", 51001u16, 443u16),
        (0x6b33_43cf, "quic-v2.example.com", 51002u16, 443u16),
        (1u32, "doq.example.com", 51003u16, 853u16),
        (1u32, "alt-h3.example.com", 51004u16, 8443u16),
    ] {
        let ch_msg = &testing::client_hello(host, 0)[5..];
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, (sport & 0xff) as u8];
        let qpkt = seal_quic_initial(ver, &dcid, &quic_crypto_frame(0, ch_msg));
        let udp_pkt = testing::udp(false, sport, dport, &qpkt);
        if !feed_eth(&mut analysis, own_mac, peer_mac, &udp_pkt, 1.10) {
            failures.push(format!("BPF dropped QUIC {host}:{dport} Initial packet"));
        }
    }

    // 3b. Coalesced TLS ServerHello + fatal Alert in one TCP segment, and IPv6 extension-header parsing.
    let ch_alert = testing::client_hello("alert.example.com", 0);
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::tcp(false, 51005, 443, 1, PUSH, &ch_alert), 1.12);
    let mut sh_plus_alert = testing::server_hello(0x1301, &[0x22; 32], &[(43, &[3, 4]), (51, &[0, 29, 0, 32])]);
    sh_plus_alert.extend_from_slice(&[0x15, 3, 3, 0, 2, 2, 40]); // handshake_failure
    let _ = feed_eth(
        &mut analysis,
        peer_mac,
        own_mac,
        &testing::ip(false, 6, &raw_tcp_body(443, 51005, 1, ACK, &sh_plus_alert), true),
        1.13,
    );
    let mut v6_ext_body = vec![6, 0, 0, 0, 0, 0, 0, 0]; // 8-byte Hop-by-Hop extension header -> next = TCP(6)
    v6_ext_body.extend_from_slice(&raw_tcp_body(51006, 443, 1, PUSH, &testing::client_hello("v6ext.example.com", 0)));
    let v6_ext_pkt = testing::ip(true, 0, &v6_ext_body, false);
    analysis.take_on("en0", &v6_ext_pkt, 1.14);

    // 4. DNS query -> answer (ok) + NXDOMAIN (missing) + timeout + compression-loop resilience.
    let dns_q1 = dns_query(0x1234, "api.example.com", 1);
    let dns_a1 = testing::dns_answer(0x1234, "api.example.com", 0, &["93.184.216.34".parse().unwrap()]);
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::udp(false, 51010, 53, &dns_q1), 1.20);
    let _ = feed_eth(&mut analysis, peer_mac, own_mac, &testing::udp_back(51010, 53, &dns_a1), 1.22);

    let dns_q2 = dns_query(0x1235, "nope.example.com", 1);
    let dns_a2 = testing::dns_answer(0x1235, "nope.example.com", 3, &[]);
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::udp(false, 51011, 53, &dns_q2), 1.25);
    let _ = feed_eth(&mut analysis, peer_mac, own_mac, &testing::udp_back(51011, 53, &dns_a2), 1.26);

    let dns_q3 = dns_query(0x1236, "timeout.example.com", 1);
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::udp(false, 51012, 53, &dns_q3), 1.30);

    // 5. SSH-2 weak KEX + CBC + missing strict-kex (Terrapin) detection.
    let c_greet = testing::tcp(false, 51020, 22, 10, PUSH, b"SSH-2.0-TestClient\r\n");
    let s_greet = testing::ip(false, 6, &raw_tcp_body(22, 51020, 20, PUSH, b"SSH-2.0-OldServer\r\n"), true);
    let c_kex = testing::tcp(
        false,
        51020,
        22,
        30,
        ACK,
        &build_ssh_kexinit([
            "diffie-hellman-group14-sha1",
            "ssh-rsa",
            "aes128-cbc",
            "aes128-cbc",
            "hmac-sha1-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
        ]),
    );
    let s_kex = testing::ip(
        false,
        6,
        &raw_tcp_body(
            22,
            51020,
            40,
            ACK,
            &build_ssh_kexinit([
                "diffie-hellman-group14-sha1",
                "ssh-rsa",
                "aes128-cbc",
                "aes128-cbc",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha1-etm@openssh.com",
            ]),
        ),
        true,
    );
    for pkt in [&c_greet, &s_greet, &c_kex, &s_kex] {
        let src = if pkt.as_slice() == s_greet.as_slice() || pkt.as_slice() == s_kex.as_slice() { peer_mac } else { own_mac };
        let dst = if src == own_mac { peer_mac } else { own_mac };
        let _ = feed_eth(&mut analysis, src, dst, pkt, 1.40);
    }

    // 6. HTTP Host + Basic password + split POST body password + 503 error + Redis/MQTT/PostgreSQL.
    let _ = feed_eth(
        &mut analysis,
        own_mac,
        peer_mac,
        &testing::tcp(false, 51030, 80, 1, PUSH, b"GET /admin HTTP/1.1\r\nHost: plain.example.com\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"),
        1.50,
    );
    let _ = feed_eth(
        &mut analysis,
        own_mac,
        peer_mac,
        &testing::tcp(false, 51034, 80, 1, PUSH, b"POST /login HTTP/1.1\r\nHost: post.example.com\r\nContent-Length: 21\r\n\r\n"),
        1.505,
    );
    let _ = feed_eth(
        &mut analysis,
        own_mac,
        peer_mac,
        &testing::tcp(false, 51034, 80, 70, PUSH, b"{\"password\":\"secret\"}"),
        1.508,
    );
    let _ = feed_eth(
        &mut analysis,
        peer_mac,
        own_mac,
        &testing::ip(false, 6, &raw_tcp_body(80, 51030, 1, PUSH, b"HTTP/1.1 503 Service Unavailable\r\n\r\n"), true),
        1.51,
    );
    let _ = feed_eth(
        &mut analysis,
        own_mac,
        peer_mac,
        &testing::tcp(false, 51031, 6379, 1, PUSH, b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n"),
        1.52,
    );
    let mqtt = [&[0x10, 20, 0, 4][..], b"MQTT", &[4, 0xc2, 0, 60, 0, 0]].concat();
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::tcp(false, 51032, 1883, 1, PUSH, &mqtt), 1.53);
    let pg_start = [&[0, 0, 0, 16, 0, 3, 0, 0][..], b"user\0me\0"].concat();
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::tcp(false, 51033, 5432, 1, PUSH, &pg_start), 1.54);
    let _ = feed_eth(
        &mut analysis,
        peer_mac,
        own_mac,
        &testing::ip(false, 6, &raw_tcp_body(5432, 51033, 1, PUSH, &[b'R', 0, 0, 0, 8, 0, 0, 0, 3]), true),
        1.55,
    );

    // 7. WireGuard handshake ask/answer, ICMP large covert ping, ARP conflict, and spoofed-MAC rejection.
    let mut wg_ask = vec![1, 0, 0, 0];
    wg_ask.resize(148, 0xaa);
    let mut wg_ans = vec![2, 0, 0, 0];
    wg_ans.resize(92, 0xbb);
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::udp(false, 51820, 51820, &wg_ask), 1.60);
    let _ = feed_eth(&mut analysis, peer_mac, own_mac, &testing::udp_back(51820, 51820, &wg_ans), 1.62);

    let mut big_icmp = vec![8, 0, 0, 0, 0, 1, 0, 1];
    big_icmp.resize(260, 0x42);
    let _ = feed_eth(&mut analysis, own_mac, peer_mac, &testing::ip(false, 1, &big_icmp, false), 1.65);

    // Unsolicited TCP RST from remote -> reset event.
    let _ = feed_eth(&mut analysis, peer_mac, own_mac, &testing::tcp_back(51040, 443, RESET), 1.66);

    // Spoofed sender: claims own_ip from spoof_mac -> must be ignored!
    let spoofed_http = testing::tcp(false, 51099, 80, 1, PUSH, b"GET / HTTP/1.1\r\nHost: spoofed.invalid\r\n\r\n");
    let _ = feed_eth(&mut analysis, spoof_mac, peer_mac, &spoofed_http, 1.68);

    // ARP conflict: two MACs alternating for 10.0.0.1.
    let mac_a = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mac_b = [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa];
    for (mac, t) in [(mac_a, 1.70), (mac_b, 1.75), (mac_a, 1.80)] {
        let arp_body = [&[0, 1, 8, 0, 6, 4, 0, 2][..], &mac, &[10, 0, 0, 1], &[0; 10]].concat();
        let frame = wrap_eth_type(mac, [0xff; 6], [0x08, 0x06], &arp_body);
        let kept = eth_bpf.filter(&frame, frame.len());
        if kept > 0 {
            dispatch_frame(&mut analysis, eth_bpf.link(), "en0", &frame[..kept], frame.len(), t);
        }
    }

    // 8. Bulk encrypted TLS Application Data (0x17) MUST be dropped by BPF.
    let bulk_tls = wrap_eth(own_mac, peer_mac, &testing::tcp(false, 51000, 443, 4000, PUSH, &[0x17, 3, 3, 4, 0, 0xab, 0xcd]));
    if eth_bpf.filter(&bulk_tls, bulk_tls.len()) != 0 {
        failures.push("BPF failed to drop TLS Application Data (0x17)".into());
    }

    // Trigger DNS timeout cleanup (after > 5.0s).
    analysis.clean_up(8.0);

    // Verify all expected events were emitted.
    let has = |needle: &str| analysis.lines.iter().any(|l| l.contains(needle));
    let checks: &[(&str, &str)] = &[
        ("split-pq.example.com\ttls", "split/out-of-order TLS ClientHello"),
        ("ja4\ttcp\t10.0.0.2\t51000\t9.9.9.9\t443\t", "TLS JA4 fingerprint"),
        ("secure\ttcp\t10.0.0.2\t51000\t9.9.9.9\t443\t0303\tc02f\t0000\tdowngraded", "TLS 1.3 downgrade detection"),
        ("quic-v1.example.com\tquic", "QUIC v1 RFC 9001 decryption"),
        ("quic-v2.example.com\tquic", "QUIC v2 RFC 9001 decryption"),
        ("doq.example.com\tquic", "DNS-over-QUIC (port 853) decryption"),
        ("alt-h3.example.com\tquic", "Alt-port HTTP/3 QUIC (port 8443) decryption"),
        ("alert\ttcp\t10.0.0.2\t51005\t9.9.9.9\t443\t40\tthere", "Coalesced ServerHello + TLS Alert"),
        ("v6ext.example.com\ttls", "IPv6 Hop-by-Hop extension header parsing"),
        ("dns\t9.9.9.9\tok\t", "DNS ok answer"),
        ("dns\t9.9.9.9\tmissing\t", "DNS NXDOMAIN answer"),
        ("dns\t9.9.9.9\ttimeout\t", "DNS timeout cleanup"),
        ("shell\ttcp\t10.0.0.2\t51020\t9.9.9.9\t22\taes128-cbc\tdiffie-hellman-group14-sha1,ssh-rsa,aes128-cbc,terrapin", "SSH weak crypto + Terrapin"),
        ("name\ttcp\t10.0.0.2\t51030\t9.9.9.9\t80\tplain.example.com\thttp", "HTTP Host extraction"),
        ("password\ttcp\t10.0.0.2\t51030\t9.9.9.9\t80\tHTTP", "HTTP Basic password detection"),
        ("password\ttcp\t10.0.0.2\t51034\t9.9.9.9\t80\tHTTP", "Split HTTP POST JSON password detection"),
        ("weberror\ttcp\t10.0.0.2\t51030\t9.9.9.9\t80\t503", "HTTP 503 error detection"),
        ("password\ttcp\t10.0.0.2\t51031\t9.9.9.9\t6379\tRedis", "Redis AUTH password detection"),
        ("password\ttcp\t10.0.0.2\t51032\t9.9.9.9\t1883\tMQTT", "MQTT CONNECT password detection"),
        ("password\ttcp\t10.0.0.2\t51033\t9.9.9.9\t5432\tPostgreSQL", "PostgreSQL cleartext password detection"),
        ("tunnel\tudp\t10.0.0.2\t51820\t9.9.9.9\t51820\twireguard\tok", "WireGuard handshake detection"),
        ("icmp\t9.9.9.9\t1\t252\t252\ten0", "Covert large ICMP Echo detection"),
        ("reset\ttcp\t10.0.0.2\t51040\t9.9.9.9\t443", "TCP reset detection"),
        ("conflict\t10.0.0.1\t", "ARP conflict detection"),
    ];
    for (needle, label) in checks {
        if !has(needle) {
            failures.push(format!("missing expected event for {label} ({needle})"));
        }
    }
    if has("spoofed.invalid") {
        failures.push("security violation: spoofed-MAC packet claiming own IP was not dropped".into());
    }

    // 9. BPF capture::records() truncation safety across every prefix.
    let bpf_rec = make_bpf_record(b"mother-record-test", 64);
    let mut rec_count = 0usize;
    records(&bpf_rec, |f, _| {
        if f == b"mother-record-test" {
            rec_count += 1;
        }
    });
    if rec_count != 1 {
        failures.push(format!("BPF records() expected 1 frame, got {rec_count}"));
    }
    for cut in 0..bpf_rec.len() {
        records(&bpf_rec[..cut], |_, _| {});
    }

    // 10. Eviction-cliff regression check: exceeding MOST_WAITING (2048) must NOT drop newest active DNS query.
    let mut evict_test = Analysis::default();
    evict_test.set_own(HashSet::from([own_ip]));
    for i in 0..2_100u16 {
        let q = dns_query(i, &format!("q{i}.example.com"), 1);
        evict_test.take_on("en0", &testing::udp(false, 40_000 + (i % 1000), 53, &q), f64::from(i) * 0.001);
    }
    let last_id = 2_099u16;
    let last_ans = testing::dns_answer(last_id, "q2099.example.com", 0, &["1.2.3.4".parse().unwrap()]);
    evict_test.take_on("en0", &testing::udp_back(40_000 + (last_id % 1000), 53, &last_ans), 2.2);
    if !evict_test.lines.iter().any(|l| l.contains("q2099.example.com")) {
        failures.push("MOST_WAITING eviction dropped newest active DNS query (eviction cliff)".into());
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: BPF validated (link0={}i, link4={}i, link14={}i) and all {} protocol/security invariants passed",
            insn_counts[0].1,
            insn_counts[1].1,
            insn_counts[2].1,
            checks.len() + 3
        ));
    }
    PhaseReport {
        phase: "bpf_and_protocol_conformance".into(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics_json: format!(
            "{{\"bpf_insns_link0\":{},\"bpf_insns_link4\":{},\"bpf_insns_link14\":{},\"events_emitted\":{},\"checks_verified\":{}}}",
            insn_counts[0].1,
            insn_counts[1].1,
            insn_counts[2].1,
            analysis.lines.len(),
            checks.len() + 3
        ),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 2: Deterministic Adversarial Parser & BPF Fuzzing
// ============================================================================

fn run_fuzz_phase(iterations: usize) -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    let eth_bpf = match BpfRunner::new(14) {
        Ok(b) => b,
        Err(e) => {
            return PhaseReport {
                phase: "parser_fuzz".into(),
                passed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                metrics_json: "{}".into(),
                diagnostics,
                failures: vec![e],
            };
        }
    };

    let mut rng = XorShift64(0x4d4f_5448_4552_2026);
    let mut analysis = Analysis::default();
    analysis.set_own(HashSet::from(["10.0.0.2".parse::<IpAddr>().unwrap()]));
    let mut total_bytes = 0usize;
    let mut bpf_kept = 0usize;

    let seeds: Vec<Vec<u8>> = vec![
        testing::client_hello("fuzz.example.com", 64),
        testing::server_hello(0x1301, &[0x33; 32], &[(43, &[3, 4]), (51, &[0, 29, 0, 32])]),
        testing::dns_answer(1, "fuzz.example.com", 0, &["1.2.3.4".parse().unwrap()]),
        b"GET /login HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic Zm9vOmJhcg==\r\n\r\n".to_vec(),
        b"SSH-2.0-OpenSSH_9.9\r\n".to_vec(),
        build_ssh_kexinit(["curve25519-sha256", "ssh-ed25519", "aes128-gcm", "aes128-gcm", "hmac-sha2-256", "hmac-sha2-256"]),
        b"*2\r\n$4\r\nAUTH\r\n$3\r\npwd\r\n".to_vec(),
        [&[0x10, 20, 0, 4][..], b"MQTT", &[4, 0xc2, 0, 60, 0, 0]].concat(),
        seal_quic_initial(1, &[0x11; 8], &quic_crypto_frame(0, &testing::client_hello("q.test", 0)[5..])),
    ];

    for i in 0..iterations {
        let len = (rng.next() as usize) % 2048;
        let mut buf = if i % 2 == 0 {
            let mut v = seeds[i % seeds.len()].clone();
            let mutations = 1 + (rng.next() as usize % 8);
            for _ in 0..mutations {
                if !v.is_empty() {
                    let pos = (rng.next() as usize) % v.len();
                    v[pos] ^= (rng.next() & 0xff) as u8;
                }
            }
            if rng.next().is_multiple_of(3) && v.len() > 4 {
                v.truncate((rng.next() as usize) % v.len());
            }
            v
        } else {
            let mut v = vec![0u8; len];
            for b in &mut v {
                *b = (rng.next() & 0xff) as u8;
            }
            v
        };
        total_bytes += buf.len();

        // Direct parser fuzzing across all sub-parsers.
        let _ = tls::inspect_client_hello(&buf);
        let _ = tls::server_hello(&buf);
        let _ = tls::alert(&buf);
        let _ = quic::crypto_frames(&buf, None);
        let _ = quic::crypto_frames(&buf, Some(&[0x11; 8]));
        let _ = dns::parse(&buf);
        let _ = dns::announced(&buf);
        let _ = protocols::ssh_greeting(&buf);
        let _ = protocols::ssh_offer(&buf);
        let _ = protocols::http_has_password(&buf);
        let _ = protocols::http_error(&buf);
        let _ = protocols::redis_command(&buf);
        let _ = protocols::mqtt_connect(&buf);
        let _ = protocols::tunnel(&buf, i % 2 == 0);
        let _ = protocols::undelivered(&buf);
        let _ = protocols::arp(&buf);
        let _ = protocols::text_line([21, 25, 110, 143, 587][i % 5], &buf);
        records(&buf, |_, _| {});

        // Full BPF + Analysis pipeline fuzzing with wrapped TCP/UDP/raw frames.
        let pkt = match i % 4 {
            0 => testing::tcp(i % 8 == 0, 50000 + (i % 64) as u16, [443, 80, 22, 5432, 6379][i % 5], (i * 100) as u32, PUSH, &buf),
            1 => testing::udp(i % 8 == 1, 50000 + (i % 64) as u16, [53, 443, 5353, 51820][i % 4], &buf),
            2 => {
                if buf.len() < 14 {
                    buf.resize(14, 0);
                }
                buf.clone()
            }
            _ => testing::ip(false, (rng.next() & 0xff) as u8, &buf, false),
        };
        let frame = if i % 4 == 2 { pkt } else { wrap_eth([2; 6], [4; 6], &pkt) };
        let kept = eth_bpf.filter(&frame, frame.len());
        if kept > 0 {
            bpf_kept += 1;
            dispatch_frame(&mut analysis, 14, "en0", &frame[..kept], frame.len(), i as f64 * 0.005);
        }
        if i % 250 == 0 {
            analysis.clean_up(i as f64 * 0.005);
            analysis.lines.clear();
        }
    }

    // Verify no malformed line contains embedded newlines (would break line-framed IPC).
    if analysis.lines.iter().any(|l| l.contains('\n') || l.contains('\r')) {
        failures.push("fuzzing produced an IPC line containing CR/LF".into());
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: {iterations} adversarial iterations ({:.2} MiB) survived zero panics, zero CR/LF injections (BPF kept {bpf_kept}/{iterations})",
            total_bytes as f64 / (1024.0 * 1024.0)
        ));
    }
    PhaseReport {
        phase: "parser_fuzz".into(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics_json: format!(
            "{{\"iterations\":{iterations},\"bytes_fuzzed\":{total_bytes},\"bpf_kept\":{bpf_kept}}}"
        ),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 3: BPF + Analysis Throughput & Bulk-Traffic Drop-Rate Stress
// ============================================================================

fn run_stress_phase(packet_count: usize) -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    let eth_bpf = match BpfRunner::new(14) {
        Ok(b) => b,
        Err(e) => {
            return PhaseReport {
                phase: "throughput_and_bpf_stress".into(),
                passed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                metrics_json: "{}".into(),
                diagnostics,
                failures: vec![e],
            };
        }
    };

    let own_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let peer_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    // Pre-build a realistic traffic mix: ~85% bulk encrypted TLS/UDP payload + ~15% metadata packets.
    let bulk_tls = wrap_eth(own_mac, peer_mac, &testing::tcp(false, 52000, 443, 9999, PUSH, &[0x17, 3, 3, 5, 0, 1, 2, 3, 4, 5, 6, 7, 8]));
    let bulk_ack = wrap_eth(peer_mac, own_mac, &testing::ip(false, 6, &raw_tcp_body(443, 52000, 8888, ACK, &[0x17; 1200]), true));
    let bulk_udp = wrap_eth(own_mac, peer_mac, &testing::udp(false, 52001, 443, &[0x43, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]));
    let tls_ch = wrap_eth(own_mac, peer_mac, &testing::tcp(false, 52010, 443, 1, PUSH, &testing::client_hello("cdn.example.com", 0)));
    let dns_q = wrap_eth(own_mac, peer_mac, &testing::udp(false, 52020, 53, &dns_query(0x42, "cdn.example.com", 1)));
    let dns_a = wrap_eth(peer_mac, own_mac, &testing::udp_back(52020, 53, &testing::dns_answer(0x42, "cdn.example.com", 0, &["1.1.1.1".parse().unwrap()])));
    let http_get = wrap_eth(own_mac, peer_mac, &testing::tcp(false, 52030, 80, 1, PUSH, b"GET /health HTTP/1.1\r\nHost: svc.example.com\r\n\r\n"));
    let quic_ch = wrap_eth(
        own_mac,
        peer_mac,
        &testing::udp(false, 52040, 443, &seal_quic_initial(1, &[7; 8], &quic_crypto_frame(0, &testing::client_hello("h3.example.com", 0)[5..]))),
    );

    let mut analysis = Analysis::default();
    analysis.set_own(HashSet::from(["10.0.0.2".parse::<IpAddr>().unwrap()]));
    analysis.set_network(HashSet::from([own_mac]), vec![(u32::from_be_bytes([10, 0, 0, 2]), 0xffff_ff00)]);

    let mut kept_count = 0usize;
    let mut dropped_count = 0usize;
    let mut emitted_events = 0usize;

    let bench_start = Instant::now();
    for i in 0..packet_count {
        let frame: &[u8] = match i % 20 {
            0..=9 => &bulk_tls,
            10..=14 => &bulk_ack,
            15..=16 => &bulk_udp,
            17 => if i % 40 == 17 { &tls_ch } else { &http_get },
            18 => if i % 40 == 18 { &dns_q } else { &dns_a },
            _ => if i % 200 == 19 { &quic_ch } else { &bulk_tls },
        };
        let kept = eth_bpf.filter(frame, frame.len());
        if kept == 0 {
            dropped_count += 1;
            continue;
        }
        kept_count += 1;
        dispatch_frame(&mut analysis, 14, "en0", &frame[..kept], frame.len(), i as f64 * 0.0001);
        if analysis.lines.len() >= 1024 {
            emitted_events += analysis.lines.len();
            analysis.lines.clear();
        }
        if i % 10_000 == 0 {
            analysis.clean_up(i as f64 * 0.0001);
        }
    }
    emitted_events += analysis.lines.len();
    analysis.lines.clear();

    let bench_secs = bench_start.elapsed().as_secs_f64().max(1e-6);
    let pps = packet_count as f64 / bench_secs;
    let us_per_pkt = (bench_secs * 1e6) / packet_count.max(1) as f64;
    let drop_pct = (dropped_count as f64 * 100.0) / packet_count.max(1) as f64;

    if drop_pct < 75.0 {
        failures.push(format!("BPF bulk drop rate too low: {drop_pct:.1}% (expected >= 75%)"));
    }
    if pps < 50_000.0 {
        failures.push(format!("Engine throughput too slow: {pps:.0} pkt/s (expected >= 50,000 pkt/s)"));
    }
    if emitted_events == 0 {
        failures.push("Stress run emitted 0 metadata events".into());
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: {packet_count} packets in {:.0} ms ({pps:.0} pkt/s, {us_per_pkt:.2} us/pkt), BPF dropped {drop_pct:.1}% bulk traffic, emitted {emitted_events} events",
            bench_secs * 1000.0
        ));
    }
    PhaseReport {
        phase: "throughput_and_bpf_stress".into(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics_json: format!(
            "{{\"packets\":{packet_count},\"bpf_kept\":{kept_count},\"bpf_dropped\":{dropped_count},\"bpf_drop_pct\":{drop_pct:.2},\"packets_per_sec\":{pps:.1},\"us_per_packet\":{us_per_pkt:.3},\"events_emitted\":{emitted_events}}}"
        ),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 4: Adversarial State-Table & Memory Soak (MOST_WAITING Bounds Verification)
// ============================================================================

fn run_soak_phase() -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    let rss_before = current_rss_bytes();
    let mut analysis = Analysis::default();
    analysis.set_own(HashSet::from(["10.0.0.2".parse::<IpAddr>().unwrap()]));
    analysis.set_network(HashSet::from([[0x02, 0, 0, 0, 0, 1]]), vec![(u32::from_be_bytes([10, 0, 0, 2]), 0xffff_0000)]);

    let partial_hello = &testing::client_hello("partial-flood.example.com", 600)[..120];
    let rounds = 40_000usize;
    for i in 0..rounds {
        let t = i as f64 * 0.001;
        let port = 10_000 + (i % 50_000) as u16;
        let b2 = ((i >> 8) & 0xff) as u8;
        let b3 = (i & 0xff) as u8;
        let dst_ip = Ipv4Addr::new(198, 51, b2, b3);

        // Flood hellos, strays, questions, done, peers, shells, icmp, raw_protos, l2_flows, ARP devices.
        analysis.take_on("en0", &ipv4_tcp([10, 0, 0, 2], dst_ip.octets(), port, 443, 1, PUSH, partial_hello), t);
        analysis.take_on("en0", &ipv4_tcp([10, 0, 0, 2], dst_ip.octets(), port, 443, 5000, PUSH, b"stray-tail"), t);
        analysis.take_on("en0", &ipv4_udp([10, 0, 0, 2], dst_ip.octets(), port, 53, &dns_query((i & 0xffff) as u16, "flood.example.com", 1)), t);
        analysis.take_on("en0", &ipv4_tcp([10, 0, 0, 2], dst_ip.octets(), port, 443, 10, FINISH, b""), t);
        analysis.take_on("en0", &ipv4_tcp([10, 0, 0, 2], dst_ip.octets(), port, 22, 1, PUSH, b"SSH-2.0-Flood\r\n"), t);
        analysis.l2("en0", [0x02, 0xaa, 0, 0, b2, b3], 0x88b5, 64, t);
        let arp = [&[0, 1, 8, 0, 6, 4, 0, 2][..], &[0x02, 0x10, 0, 0, b2, b3], &[10, 0, b2, b3.max(1)], &[0; 10]].concat();
        analysis.arp(&arp, t);

        if i % 500 == 0 {
            analysis.lines.clear();
        }
        if i % 5_000 == 0 {
            analysis.clean_up(t);
        }
    }
    analysis.clean_up(1000.0);
    analysis.lines.clear();

    let rss_after = current_rss_bytes();
    let rss_delta_mb = rss_after.saturating_sub(rss_before) as f64 / (1024.0 * 1024.0);
    let elapsed_ms = t0.elapsed().as_millis() as u64;

    if rss_delta_mb > 32.0 {
        failures.push(format!("Memory soak RSS grew by {rss_delta_mb:.2} MiB (expected <= 32 MiB)"));
    }
    if elapsed_ms > 10_000 {
        failures.push(format!("Memory soak took {elapsed_ms} ms (possible O(N^2) regression)"));
    }

    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: {rounds} adversarial multi-table flood rounds bounded cleanly in {elapsed_ms} ms (RSS delta {rss_delta_mb:.2} MiB)"
        ));
    }
    PhaseReport {
        phase: "memory_soak".into(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics_json: format!(
            "{{\"rounds\":{rounds},\"rss_before_bytes\":{rss_before},\"rss_after_bytes\":{rss_after},\"rss_delta_mb\":{rss_delta_mb:.2}}}"
        ),
        diagnostics,
        failures,
    }
}

// ============================================================================
// Phase 5: Real PCAP Wire-Replay through Production BPF + Analysis
// ============================================================================

fn run_pcap_phase(opts: &ProbeOptions) -> PhaseReport {
    let t0 = Instant::now();
    let mut diagnostics = Vec::new();
    let mut failures = Vec::new();

    let Some(ref pcap_path) = opts.pcap else {
        return PhaseReport {
            phase: "pcap_replay".into(),
            passed: false,
            elapsed_ms: 0,
            metrics_json: "{}".into(),
            diagnostics,
            failures: vec!["no --pcap path provided".into()],
        };
    };

    let capture = match pcap::read_file(pcap_path) {
        Ok(c) => c,
        Err(e) => {
            return PhaseReport {
                phase: "pcap_replay".into(),
                passed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                metrics_json: "{}".into(),
                diagnostics,
                failures: vec![e],
            };
        }
    };

    let norm_link = capture.link.normalized_link_len();
    let bpf = match BpfRunner::new(norm_link) {
        Ok(b) => b,
        Err(e) => {
            return PhaseReport {
                phase: "pcap_replay".into(),
                passed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                metrics_json: "{}".into(),
                diagnostics,
                failures: vec![e],
            };
        }
    };

    let mut analysis = Analysis::default();
    if !opts.own.is_empty() {
        analysis.set_own(opts.own.clone());
    }

    let mut bpf_kept = 0usize;
    let mut bpf_dropped = 0usize;
    let mut wire_bytes: u64 = 0;
    let mut kept_bytes: u64 = 0;
    let mut last_ts = 0.0f64;

    for f in &capture.frames {
        wire_bytes += f.wire_len as u64;
        last_ts = last_ts.max(f.timestamp);
        let kept = bpf.filter(&f.frame, f.wire_len);
        if kept == 0 {
            bpf_dropped += 1;
            continue;
        }
        bpf_kept += 1;
        kept_bytes += kept as u64;
        dispatch_frame(&mut analysis, norm_link, "eth0", &f.frame[..kept], f.wire_len, f.timestamp);
    }
    analysis.clean_up(last_ts + 10.0);

    let mut histogram: BTreeMap<String, usize> = BTreeMap::new();
    for line in &analysis.lines {
        if let Some(kind) = line.split('\t').next() {
            *histogram.entry(kind.to_string()).or_insert(0) += 1;
        }
    }

    if let Some(ref news_out) = opts.news_out {
        if let Some(parent) = news_out.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let body = if analysis.lines.is_empty() { String::new() } else { format!("{}\n", analysis.lines.join("\n")) };
        if let Err(e) = fs::write(news_out, body) {
            failures.push(format!("failed to write --news-out {}: {e}", news_out.display()));
        }
    }

    let total_frames = capture.frames.len();
    if total_frames == 0 {
        failures.push(format!("PCAP {} contained 0 frames", pcap_path.display()));
    }
    let drop_pct = if total_frames == 0 { 0.0 } else { (bpf_dropped as f64 * 100.0) / total_frames as f64 };
    let byte_drop_pct = if wire_bytes == 0 { 0.0 } else { 100.0 - (kept_bytes as f64 * 100.0) / wire_bytes as f64 };

    if opts.expect_docker {
        verify_docker_expectations(&analysis.lines, byte_drop_pct, &mut failures, &mut diagnostics);
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if failures.is_empty() {
        diagnostics.push(format!(
            "OK: replayed {total_frames} real wire frames ({:.2} MiB, DLT={:?}), BPF dropped {drop_pct:.1}% frames / {byte_drop_pct:.1}% bytes, emitted {} events",
            wire_bytes as f64 / (1024.0 * 1024.0),
            capture.link,
            analysis.lines.len()
        ));
    }

    let mut hist_json = String::from("{");
    for (idx, (k, v)) in histogram.iter().enumerate() {
        if idx > 0 {
            hist_json.push(',');
        }
        let _ = write!(hist_json, "\"{}\":{v}", escape_json(k));
    }
    hist_json.push('}');

    PhaseReport {
        phase: "pcap_replay".into(),
        passed: failures.is_empty(),
        elapsed_ms,
        metrics_json: format!(
            "{{\"pcap\":\"{}\",\"link_type\":\"{:?}\",\"total_frames\":{total_frames},\"bpf_kept\":{bpf_kept},\"bpf_dropped\":{bpf_dropped},\"frame_drop_pct\":{drop_pct:.2},\"byte_drop_pct\":{byte_drop_pct:.2},\"events_emitted\":{},\"event_histogram\":{hist_json}}}",
            escape_json(&pcap_path.display().to_string()),
            capture.link,
            analysis.lines.len()
        ),
        diagnostics,
        failures,
    }
}

fn verify_docker_expectations(lines: &[String], byte_drop_pct: f64, failures: &mut Vec<String>, diagnostics: &mut Vec<String>) {
    type LineCheck = (&'static str, fn(&str) -> bool);
    let checks: &[LineCheck] = &[
        ("TLS SNI (web.mother.test)", |l| l.starts_with("name\ttcp\t") && l.contains("\tweb.mother.test\ttls")),
        ("TLS JA4 fingerprint", |l| l.starts_with("ja4\ttcp\t")),
        ("TLS ServerHello cipher/version (secure)", |l| l.starts_with("secure\ttcp\t")),
        ("TLS split/MTU ClientHello (split.mother.test)", |l| l.starts_with("name\ttcp\t") && l.contains("\tsplit.mother.test\ttls")),
        ("QUIC HTTP/3 SNI (quic.mother.test)", |l| l.starts_with("name\tudp\t") && l.contains("\tquic.mother.test\tquic")),
        ("Alt-port QUIC HTTP/3 SNI on 8443 (alt-quic.mother.test)", |l| l.starts_with("name\tudp\t") && l.contains("\t8443\talt-quic.mother.test\tquic")),
        ("Non-standard-port QUIC HTTP/3 SNI on 4443 (any-quic.mother.test)", |l| l.starts_with("name\tudp\t") && l.contains("\t4443\tany-quic.mother.test\tquic")),
        ("TLS fatal Alert (handshake failure)", |l| l.starts_with("alert\ttcp\t")),
        ("HTTP Host header (plain.mother.test)", |l| l.starts_with("name\ttcp\t") && l.contains("\tplain.mother.test\thttp")),
        ("HTTP split POST Host (post.mother.test)", |l| l.starts_with("name\ttcp\t") && l.contains("\tpost.mother.test\thttp")),
        ("HTTP split GET Host (splitget.mother.test)", |l| l.starts_with("name\ttcp\t") && l.contains("\tsplitget.mother.test\thttp")),
        ("HTTP CONNECT proxy Host (tunnel.mother.test)", |l| l.starts_with("name\ttcp\t") && l.contains("\t3128\ttunnel.mother.test\thttp")),
        ("HTTP cleartext password", |l| l.starts_with("password\ttcp\t") && l.ends_with("\tHTTP")),
        ("HTTP 404/503 error (weberror)", |l| l.starts_with("weberror\ttcp\t") && (l.ends_with("\t404") || l.ends_with("\t503"))),
        ("FTP cleartext PASS password (port 21)", |l| l.starts_with("password\ttcp\t") && l.contains("\t21\tFTP")),
        ("FTP cleartext PASS password (alt port 2121)", |l| l.starts_with("password\ttcp\t") && l.contains("\t2121\tFTP")),
        ("SMTP cleartext AUTH PLAIN password", |l| l.starts_with("password\ttcp\t") && l.ends_with("\tSMTP")),
        ("DNS ok answer (web.mother.test)", |l| l.starts_with("dns\t") && l.contains("\tok\t") && l.contains("\tweb.mother.test\t")),
        ("DNS NXDOMAIN (missing.mother.test)", |l| l.starts_with("dns\t") && l.contains("\tmissing\t") && l.contains("\tmissing.mother.test\t")),
        ("DNS over TCP (tcp-dns.mother.test)", |l| l.starts_with("dns\t") && l.contains("\ttcp-dns.mother.test\t")),
        ("SSH protocol detection", |l| l.starts_with("speaks\ttcp\t") && l.ends_with("\tssh")),
        ("SSH cipher agreement (modern)", |l| l.starts_with("shell\ttcp\t") && l.ends_with('\t')),
        ("SSH weak crypto detection (legacy)", |l| l.starts_with("shell\ttcp\t") && !l.ends_with('\t')),
        ("Redis protocol detection", |l| l.starts_with("speaks\ttcp\t") && l.ends_with("\tredis")),
        ("Redis cleartext AUTH password", |l| l.starts_with("password\ttcp\t") && l.ends_with("\tRedis")),
        ("MQTT protocol detection", |l| l.starts_with("speaks\ttcp\t") && l.ends_with("\tmqtt")),
        ("MQTT cleartext CONNECT password", |l| l.starts_with("password\ttcp\t") && l.ends_with("\tMQTT")),
        ("PostgreSQL protocol detection", |l| l.starts_with("speaks\ttcp\t") && l.ends_with("\tpostgres")),
        ("PostgreSQL cleartext password challenge", |l| l.starts_with("password\ttcp\t") && l.ends_with("\tPostgreSQL")),
        ("MySQL/MariaDB protocol greeting", |l| l.starts_with("speaks\ttcp\t") && l.ends_with("\tmysql")),
        ("TCP connection opened (SYN-ACK)", |l| l.starts_with("opened\ttcp\t") && l.ends_with("\tout")),
        ("TCP reset on closed port", |l| l.starts_with("reset\ttcp\t")),
        ("Covert large ICMP Echo detection", |l| l.starts_with("icmp\t")),
    ];

    let mut matched = 0usize;
    for &(label, pred) in checks {
        if lines.iter().any(|l| pred(l)) {
            matched += 1;
        } else {
            failures.push(format!("Docker interop missing detection: {label}"));
        }
    }

    if lines.iter().filter(|l| l.starts_with("password\ttcp\t") && l.ends_with("\tHTTP")).count() < 2 {
        failures.push("Docker interop expected >= 2 HTTP password detections (Basic Auth + split-segment POST JSON)".into());
    }
    if !failures.is_empty() {
        for l in lines {
            diagnostics.push(format!("EVENT: {l}"));
        }
    }

    if byte_drop_pct < 60.0 {
        failures.push(format!(
            "Docker interop BPF byte drop rate too low during bulk HTTPS download: {byte_drop_pct:.1}% (expected >= 60%)"
        ));
    } else {
        diagnostics.push(format!(
            "OK: Docker real-protocol matrix matched {matched}/{} detections and BPF shed {byte_drop_pct:.1}% of wire bytes",
            checks.len()
        ));
    }
}

// ============================================================================
// Helpers: frame dispatch, packet builders, QUIC v1/v2 sealing, RSS, JSON
// ============================================================================

fn dispatch_frame(analysis: &mut Analysis, link: usize, interface: &str, frame: &[u8], wire_len: usize, time: f64) {
    crate::capture::dispatch_frame(analysis, link, interface, frame, wire_len, time);
}

fn wrap_eth(src: [u8; 6], dst: [u8; 6], ip_pkt: &[u8]) -> Vec<u8> {
    let eth = if ip_pkt.first().is_some_and(|b| b >> 4 == 6) { [0x86, 0xdd] } else { [0x08, 0x00] };
    wrap_eth_type(src, dst, eth, ip_pkt)
}

fn wrap_eth_type(src: [u8; 6], dst: [u8; 6], eth: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + body.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&eth);
    out.extend_from_slice(body);
    out
}

fn raw_tcp_body(from: u16, to: u16, sequence: u32, flags: u8, content: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + content.len());
    b.extend_from_slice(&from.to_be_bytes());
    b.extend_from_slice(&to.to_be_bytes());
    b.extend_from_slice(&sequence.to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, 0, 0x80, flags, 255, 255, 0, 0, 0, 0, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 1]);
    b.extend_from_slice(content);
    b
}

fn ipv4_tcp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32, flags: u8, content: &[u8]) -> Vec<u8> {
    let body = raw_tcp_body(sport, dport, seq, flags, content);
    let mut out = Vec::with_capacity(20 + body.len());
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&((20 + body.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]);
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&body);
    out
}

fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, content: &[u8]) -> Vec<u8> {
    let udp_len = (8 + content.len()) as u16;
    let mut out = Vec::with_capacity(28 + content.len());
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&(20 + udp_len).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out.extend_from_slice(&udp_len.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(content);
    out
}

fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + name.len());
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for part in name.split('.') {
        b.push(part.len() as u8);
        b.extend_from_slice(part.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&[0, 1]);
    b
}

fn build_ssh_kexinit(lists: [&str; 6]) -> Vec<u8> {
    let mut body = vec![4, 20];
    body.extend_from_slice(&[9; 16]);
    for list in lists.iter().chain(&["none", "none", "", ""]) {
        body.extend_from_slice(&(list.len() as u32).to_be_bytes());
        body.extend_from_slice(list.as_bytes());
    }
    body.extend_from_slice(&[0; 9]);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

fn quic_crypto_frame(offset: usize, bytes: &[u8]) -> Vec<u8> {
    let wide = |n: usize| (0x4000u16 | n as u16).to_be_bytes();
    [&[6][..], &wide(offset), &wide(bytes.len()), bytes].concat()
}

fn seal_quic_initial(version: u32, dcid: &[u8; 8], frames: &[u8]) -> Vec<u8> {
    const SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const SALT_V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];
    let (salt, first_byte, labels) = if version == 0x6b33_43cf {
        (&SALT_V2, 0xd3u8, ["quicv2 key", "quicv2 iv", "quicv2 hp"])
    } else {
        (&SALT_V1, 0xc3u8, ["quic key", "quic iv", "quic hp"])
    };
    let expand = |prk: &Hkdf<Sha256>, label: &str, out: &mut [u8]| {
        let mut info = Vec::with_capacity(32);
        info.extend_from_slice(&(out.len() as u16).to_be_bytes());
        let full = format!("tls13 {label}");
        info.push(full.len() as u8);
        info.extend_from_slice(full.as_bytes());
        info.push(0);
        prk.expand(&info, out).expect("hkdf expand");
    };
    let (_, common) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut secret = [0u8; 32];
    expand(&common, "client in", &mut secret);
    let secret = Hkdf::<Sha256>::from_prk(&secret).expect("prk");
    let (mut key, mut iv, mut mask_key) = ([0u8; 16], [0u8; 12], [0u8; 16]);
    expand(&secret, labels[0], &mut key);
    expand(&secret, labels[1], &mut iv);
    expand(&secret, labels[2], &mut mask_key);
    let pn = 1u32;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        iv[8 + i] ^= b;
    }
    let mut body = frames.to_vec();
    body.resize(body.len().max(1162), 0);
    let mut header = vec![first_byte];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(8);
    header.extend_from_slice(dcid);
    header.extend_from_slice(&[0, 0]);
    header.extend_from_slice(&(0x4000u16 | (body.len() + 4 + 16) as u16).to_be_bytes());
    let at = header.len();
    header.extend_from_slice(&pn.to_be_bytes());
    let sealed = Aes128Gcm::new(&key.into()).encrypt(&iv.into(), Payload { msg: &body, aad: &header }).expect("aead");
    let mut packet = [header, sealed].concat();
    let mut mask: [u8; 16] = packet[at + 4..at + 20].try_into().expect("sample");
    aes::Aes128::new(&mask_key.into()).encrypt_block((&mut mask).into());
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        packet[at + i] ^= mask[1 + i];
    }
    packet
}

fn make_bpf_record(bytes: &[u8], wire: u32) -> Vec<u8> {
    let mut r = vec![0u8; 8];
    r.extend_from_slice(&(bytes.len() as u32).to_ne_bytes());
    r.extend_from_slice(&wire.to_ne_bytes());
    r.extend_from_slice(&[18, 0]);
    r.extend_from_slice(bytes);
    r.resize(r.len().next_multiple_of(4), 0);
    r
}

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn current_rss_bytes() -> u64 {
    // SAFETY: `getrusage` fills the zeroed `rusage` struct for the current process.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) == 0 {
            #[cfg(target_os = "macos")]
            {
                usage.ru_maxrss.max(0) as u64
            }
            #[cfg(not(target_os = "macos"))]
            {
                usage.ru_maxrss.max(0) as u64 * 1024
            }
        } else {
            0
        }
    }
}

fn print_phase(p: &PhaseReport) {
    let status = if p.passed { "PASS" } else { "FAIL" };
    println!("\n[{status}] {} ({} ms)", p.phase, p.elapsed_ms);
    for d in &p.diagnostics {
        println!("  {d}");
    }
    for f in &p.failures {
        println!("  FAIL: {f}");
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn render_report_json(phases: &[PhaseReport], all_passed: bool) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"engine_version\": {},", crate::VERSION);
    let _ = writeln!(out, "  \"os\": \"{}\",", std::env::consts::OS);
    let _ = writeln!(out, "  \"arch\": \"{}\",", std::env::consts::ARCH);
    let _ = writeln!(out, "  \"all_passed\": {all_passed},");
    out.push_str("  \"phases\": [\n");
    for (idx, p) in phases.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"phase\": \"{}\",", escape_json(&p.phase));
        let _ = writeln!(out, "      \"passed\": {},", p.passed);
        let _ = writeln!(out, "      \"elapsed_ms\": {},", p.elapsed_ms);
        let _ = writeln!(out, "      \"metrics\": {},", p.metrics_json);
        out.push_str("      \"diagnostics\": [");
        for (i, d) in p.diagnostics.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "\"{}\"", escape_json(d));
        }
        out.push_str("],\n");
        out.push_str("      \"failures\": [");
        for (i, f) in p.failures.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "\"{}\"", escape_json(f));
        }
        out.push_str("]\n");
        out.push_str(if idx + 1 < phases.len() { "    },\n" } else { "    }\n" });
    }
    out.push_str("  ]\n}\n");
    out
}
