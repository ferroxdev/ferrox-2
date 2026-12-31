// The census is a test-shape instrument: here its call expands to nothing, so no shipped relay carries a map, a lock or a name.
#[cfg(not(test))]
macro_rules! census {
    ($name:literal, $fd:expr, $armed:expr) => {};
}

// The counting allocator is core's and the window is one thread's: installed only for the test binary, so a shipped flow keeps the system allocator.
#[cfg(test)]
#[global_allocator]
static ALLOC_COUNT: ferrox_core::alloc_count::Counting = ferrox_core::alloc_count::Counting;

mod accesslog;
mod address_port;
mod anytls;
mod budgets;
#[cfg(test)]
#[macro_use]
mod census;
mod blackhole;
mod browser_dialer;
mod cli_util;
mod cloudflared;
mod commander;
mod config;
mod conn;
mod dnsapp;
mod dnsnet;
mod dnstt;
mod ech_dns;
mod entropy;
mod fastopen;
mod foxy;
mod foxy_account;
mod foxy_browser;
mod foxy_catalog;
mod foxy_challenge;
mod foxy_latency;
#[cfg(test)]
mod foxy_live;
mod foxy_relay;
mod geodata;
mod group;
mod grpc;
mod h2;
mod headers;
mod httpheader;
mod httpupgrade;
mod hysteria;
mod hysteria_realm;
mod hysteria_v1;
mod ikev2;
mod json;
mod juicity;
mod limit;
mod lint;
mod masque;
mod masque_h1;
mod masque_h2;
mod metrics;
mod muxpool;
mod naive;
mod noise;
mod noize;
mod observatory;
mod openconnect;
mod openvpn;
mod opera;
mod ownership;
mod policy;
mod pq_keys;
mod process;
mod proxy;
mod psiphon;
mod psiphon_box;
mod psiphon_broker;
mod psiphon_burst;
mod psiphon_cdn;
mod psiphon_dns;
mod psiphon_fragment;
mod psiphon_geoip;
mod psiphon_h3;
mod psiphon_light;
mod psiphon_meek;
mod psiphon_osl;
mod psiphon_packet_tunnel;
mod psiphon_quic;
mod psiphon_rate;
mod psiphon_replay;
mod psiphon_shadowsocks;
mod psiphon_ssh;
mod psiphon_tactics;
mod psiphon_user_agent;
mod psiphon_webrtc;
mod quic;
mod replay;
mod reverse;
mod router;
mod router_script;
mod shadowquic;
mod shadowquic_crypto;
mod shadowquic_jls;
mod shadowquic_quic;
mod shadowsocks;
mod shadowsocks2022;
mod shadowtls;
mod shutdown;
mod singmux;
mod slipstream;
mod snell;
mod sniff;
mod soar;
mod sockopt;
mod socks;
mod ssh;
mod sstp;
mod stats;
mod tailscale;
mod tls_tool;
mod transparent;
mod tuic;
mod tun;
mod tun_route;
mod tun_stack;
#[cfg(unix)]
mod tun_system;
mod tun_tap;
mod uot;
mod v2rayhttp;
mod veepn;
mod vision;
mod vlessenc;
mod vmess;
mod warp;
mod warp_scan;
mod warp_tls;
mod webhook;
mod wg;
#[cfg(target_os = "linux")]
mod wg_kernel;
mod wg_keys;
mod wg_stack;
mod wireguard;
mod ws;
mod xdns;
mod xdrive;
mod xhttp;
mod xhttp_h2;
mod xhttp_h3;
mod xmux;
mod xray_pb;
mod zerotrust;

use ferrox_core::policy::UnsafeOptIn;
use ferrox_core::transport::Support;
use std::io::Read as _;
use std::io::Write as _;
use std::time::Duration;

/// Set by `-test`, so the startup exits answer xray's way: `Failed to start:` and status 23.
static TEST_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn test_only() -> bool {
    TEST_ONLY.load(std::sync::atomic::Ordering::Relaxed)
}

fn usage() -> ! {
    eprintln!("usage:");
    eprintln!(
        "  ferrox-app check <vless://...|trojan://...> [--allow-unsafe-fp] [--allow-plaintext-public]"
    );
    eprintln!("                                parse + support + header len (no network)");
    eprintln!(
        "  ferrox-app run <vless://...|trojan://...> [same flags]   check + TCP reachability (sends nothing)"
    );
    eprintln!("  ferrox-app version                print the serving binary's version");
    eprintln!("  ferrox-app x25519                 print a fresh X25519 keypair");
    eprintln!(
        "  ferrox-app uuid [-i INPUT]        a UUIDv4, or the UUIDv5 of an input of at most 30 bytes"
    );
    eprintln!("  ferrox-app base64 encode [-gzip] <file|->   encode with xray's base64: prefix");
    eprintln!("  ferrox-app base64 decode [-gzip] <value|-> [out]   decode to out, or stdout");
    eprintln!("  ferrox-app mldsa65 [-i SEED]      the ML-DSA-65 verifying key for a 32-byte seed");
    eprintln!(
        "  ferrox-app mlkem768 [-i SEED]     the ML-KEM-768 client key and hash for a 64-byte seed"
    );
    eprintln!(
        "  ferrox-app wg [-i PRIVATE]        the WireGuard public key and hash for a base64 key"
    );
    eprintln!(
        "  ferrox-app vlessenc              the VLESS encryption decryption/encryption JSON pair"
    );
    eprintln!("  ferrox-app tls <cert|hash|ping|ech> ...   xray's tls utility group");
    eprintln!("  ferrox-app run -c <config.json>   serve inbounds until killed");
    eprintln!("  ferrox-app -config=<file|stdin:> [-format=json|pb]   same, xray's own invocation");
    eprintln!(
        "  ferrox-app -confdir <dir>        merge every config file in the directory, as xray does"
    );
    eprintln!("  ferrox-app -dump                 print the merged config and exit");
    eprintln!(
        "  ferrox-app -test -c <config.json>  build every handler and exit, as xray's -test does"
    );
    eprintln!(
        "  ferrox-app [no arguments]         serve a discovered config.json, or stdin, as xray does"
    );
    eprintln!("  ferrox-app mint-foxy-pass -c <config.json> -o <pass.json>");
    eprintln!("                                sign in once, store the proxy pass (0600)");
    eprintln!("  ferrox-app warp-register [--register masque|wg|gool|gool-classic|mim|all]");
    eprintln!(
        "        [-o|--config FILE] [--wg-config FILE] [--masque-config FILE] [--api URL] [--api-address ADDR]"
    );
    eprintln!(
        "        [--mode auto|wireguard|masque|gool|gool-classic|mim] [--gool-classic] [--wiw-outer ADDR] [--wiw-inner ADDR] [--mim-outer ADDR] [--mim-inner ADDR] [--noize off|light|firewall|balanced|gfw|aggressive] [--no-profile-retry] [--no-quic-v2]"
    );
    eprintln!(
        "        [--fragment] [--fragment-size N|A-B] [--fragment-delay N|A-B] [--tls-ciphers LIST] [--tls-groups LIST] [--disable-grease] [--ech auto|BASE64] [--ech-dns URL] [--ech-domain NAME] [--masque-sni NAME]"
    );
    eprintln!(
        "        [--team NAME] [--access-id ID] [--access-secret SECRET] [--access-token JWT] [--access-email ADDR] [--gateway]"
    );
    eprintln!(
        "                                with --register, make the kind's identities and print them; without it, register the mode's device or devices (one for a single hop; both the outer and inner device for gool, gool-classic, or mim), save the identity (0600 on Unix), print the outbound. --team enrols a managed device (name, subdomain of cloudflareaccess.com; sign-in from these flags or AETHER_* env; with --team, the AETHER_ACCESS_CLIENT_* pair applies only when AETHER_TEAM names that same team, so otherwise pass --access-id and --access-secret). --gateway sends TCP ports 80 and 443 through the organization proxy when --register is omitted; a registered slot enables it with `team: \"<team>\"` and `gateway: true` in the outbound. Both forms need a MASQUE carrier (masque, gool, mim, or auto with the MASQUE half); without one, ports 80 and 443 carry direct. A proxy that refuses or times out is retired and those flows fall back to the direct tunnel, so --gateway does not guarantee traffic stays behind the organization proxy. Gateway routing also needs a managed team identity with a published organization proxy; a personal identity routes directly"
    );
    eprintln!(
        "  ferrox-app browser-login --email ADDR --token-file PATH [--code CODE] [--no-open]"
    );
    eprintln!("                                finish the Firefox sign-in in a real browser");
    eprintln!(
        "  ferrox-app edges [--ping]         list the catalogue's edges as JSON rows; --ping adds a handshake ms (null when silent)"
    );
    eprintln!(
        "  ferrox-app psiphon-regions -c <config.json>   list the signed server list's region codes"
    );
    eprintln!(
        "  ferrox-app psiphon-tactics -c <config.json>   fetch tactics and print broker specs"
    );
    eprintln!(
        "  ferrox-app psiphon-broker -c <config.json> [--sdp <file>]  send a client offer to the first broker"
    );
    eprintln!(
        "  ferrox-app psiphon-feedback -c <config.json> --diagnostics <file> [--upload-path <path>]"
    );
    eprintln!("  ferrox-app psiphon-exchange export -c <config.json>   print an exchange payload");
    eprintln!("  ferrox-app psiphon-exchange import -c <config.json> <payload>   import one");
    std::process::exit(2);
}

/// One share link plus any out-of-band consent flags, in either order.
fn link_and_opt_in<I: Iterator<Item = String>>(args: &mut I) -> (String, UnsafeOptIn) {
    let mut link: Option<String> = None;
    let mut opt = UnsafeOptIn::none();
    for arg in args {
        match arg.as_str() {
            "--allow-unsafe-fp" => opt = opt.allow_unsafe_fingerprint(),
            "--allow-plaintext-public" => opt = opt.allow_plaintext_to_public(),
            _ if link.is_none() => link = Some(arg),
            _ => usage(),
        }
    }
    match link {
        Some(link) => (link, opt),
        None => usage(),
    }
}

enum Link {
    Vless(ferrox_core::vless::VlessLink),
    Trojan(ferrox_core::trojan::TrojanLink),
}

impl Link {
    fn parse(text: &str) -> Self {
        if text.starts_with(ferrox_core::trojan::SCHEME) {
            return ferrox_core::trojan::TrojanLink::parse(text).map_or_else(
                |e| {
                    eprintln!("bad link: {e}");
                    std::process::exit(1);
                },
                Self::Trojan,
            );
        }
        ferrox_core::vless::VlessLink::parse(text).map_or_else(
            |e| {
                eprintln!("bad link: {e}");
                std::process::exit(1);
            },
            Self::Vless,
        )
    }

    fn describe(&self, opt_in: UnsafeOptIn) -> String {
        match self {
            Self::Vless(link) => format!(
                "host={} port={} type={} security={} flow={} support=[{}]",
                link.host,
                link.port,
                link.param("type"),
                link.param("security"),
                link.flow(),
                link.support_opted(opt_in),
            ),
            Self::Trojan(link) => format!(
                "host={} port={} type={} security={} header={} support=[{}]",
                link.host,
                link.port,
                link.param("type"),
                link.param("security"),
                match link.header_type() {
                    "" => "none",
                    header => header,
                },
                link.support_opted(opt_in),
            ),
        }
    }

    fn support_opted(&self, opt_in: UnsafeOptIn) -> Support {
        match self {
            Self::Vless(link) => link.support_opted(opt_in),
            Self::Trojan(link) => link.support_opted(opt_in),
        }
    }

    fn authority(&self) -> (&str, u16) {
        match self {
            Self::Vless(link) => (&link.host, link.port),
            Self::Trojan(link) => (&link.host, link.port),
        }
    }

    /// A header for the same probe destination either way, so `check` prints one number for both schemes.
    fn header(&self) -> Vec<u8> {
        match self {
            Self::Vless(link) => link.encode_request_header("example.com", 443),
            Self::Trojan(link) => {
                link.encode_header(ferrox_core::trojan::Command::Connect, "example.com", 443)
            }
        }
    }
}

fn cmd_check(link_str: &str, opt_in: UnsafeOptIn) {
    let link = Link::parse(link_str);
    println!("{}", link.describe(opt_in));
    let hdr = link.header();
    println!("header_len={}", hdr.len());
    match link.support_opted(opt_in) {
        Support::Implemented { method } => {
            println!("diallable: {method} (run checks tcp reachability; sends nothing)");
        }
        Support::Planned { reason } => println!("not yet diallable: {reason}"),
        Support::UnsafeRequiresOptIn { reason } => {
            println!(
                "needs explicit opt-in (policy::UnsafeOptIn, or --allow-unsafe-fp / --allow-plaintext-public): {reason}"
            );
        }
    }
}

fn cmd_run(link_str: &str, opt_in: UnsafeOptIn) {
    let link = Link::parse(link_str);
    println!("{}", link.describe(opt_in));
    match link.support_opted(opt_in) {
        Support::Implemented { .. } => {}
        other => {
            eprintln!("refusing to dial: {other}");
            eprintln!("(parse succeeded; the transport rung is not implemented yet)");
            std::process::exit(3);
        }
    }
    let (host, port) = link.authority();
    let addr = format!("{host}:{port}");
    let sock: std::net::SocketAddr = if let Ok(sock) = addr.parse() {
        sock
    } else {
        use std::net::ToSocketAddrs as _;
        addr.to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
            .unwrap_or_else(|| {
                eprintln!("cannot resolve {addr}");
                std::process::exit(1);
            })
    };
    let t0 = std::time::Instant::now();
    match ferrox_core::tcp::connect_timeout(&sock, Duration::from_secs(8)) {
        Ok(stream) => {
            let dt = t0.elapsed();
            println!("tcp reachable in {dt:?} (no bytes sent; session handshake is the next rung)");
            drop(stream);
        }
        Err(e) => {
            eprintln!("tcp unreachable: {e}");
            std::process::exit(4);
        }
    }
    let hdr = link.header();
    println!("header_len={} (encoded locally, not sent)", hdr.len());
    let _ = std::io::stdout().flush();
}

fn cmd_psiphon_regions<I: Iterator<Item = String>>(args: &mut I) {
    let mut path = String::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "-config" | "--config" => {
                path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--config=") => {
                path.clear();
                path.push_str(&other["--config=".len()..]);
            }
            _ => usage(),
        }
    }
    if path.is_empty() {
        usage();
    }
    let text = if path == "-" || path == "stdin:" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .unwrap_or_else(|error| {
                eprintln!("psiphon-regions: stdin: {error}");
                std::process::exit(1);
            });
        text
    } else {
        std::fs::read_to_string(&path).unwrap_or_else(|error| {
            eprintln!("psiphon-regions: {path}: {error}");
            std::process::exit(1);
        })
    };
    let root = json::parse(&text).unwrap_or_else(|error| {
        eprintln!("psiphon-regions: {error}");
        std::process::exit(1);
    });
    let settings = root
        .get("outbounds")
        .and_then(json::Json::as_arr)
        .and_then(|outbounds| {
            outbounds.iter().find(|outbound| {
                outbound.get("protocol").and_then(json::Json::as_str) == Some("psiphon")
            })
        })
        .and_then(|outbound| outbound.get("settings"));
    match psiphon::regions(settings) {
        Ok(rows) => {
            for (region, count) in rows {
                println!("{region}\t{count}");
            }
        }
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}

fn cmd_psiphon_tactics<I: Iterator<Item = String>>(args: &mut I) {
    let mut path = String::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "-config" | "--config" => {
                path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--config=") => {
                path.clear();
                path.push_str(&other["--config=".len()..]);
            }
            _ => usage(),
        }
    }
    if path.is_empty() {
        usage();
    }
    let text = if path == "-" || path == "stdin:" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .unwrap_or_else(|error| {
                eprintln!("psiphon-tactics: stdin: {error}");
                std::process::exit(1);
            });
        text
    } else {
        std::fs::read_to_string(&path).unwrap_or_else(|error| {
            eprintln!("psiphon-tactics: {path}: {error}");
            std::process::exit(1);
        })
    };
    let root = json::parse(&text).unwrap_or_else(|error| {
        eprintln!("psiphon-tactics: {error}");
        std::process::exit(1);
    });
    let settings = root
        .get("outbounds")
        .and_then(json::Json::as_arr)
        .and_then(|outbounds| {
            outbounds.iter().find(|outbound| {
                outbound.get("protocol").and_then(json::Json::as_str) == Some("psiphon")
            })
        })
        .and_then(|outbound| outbound.get("settings"));
    match psiphon::tactics(settings) {
        Ok(tactics) => {
            println!("tag\t{}", tactics.tag);
            println!("ttl\t{}", tactics.ttl);
            for broker in tactics.brokers {
                println!(
                    "broker\t{}\t{}\t{}",
                    broker.public_key,
                    broker.root_secret,
                    broker
                        .fronts
                        .iter()
                        .map(|front| front.host.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                );
            }
            for compartment in tactics.compartments {
                println!("compartment\t{compartment}");
            }
        }
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}

fn read_psiphon_settings(path: &str, label: &str) -> Option<json::Json> {
    let text = if path == "-" || path == "stdin:" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .unwrap_or_else(|error| {
                eprintln!("{label}: stdin: {error}");
                std::process::exit(1);
            });
        text
    } else {
        std::fs::read_to_string(path).unwrap_or_else(|error| {
            eprintln!("{label}: {path}: {error}");
            std::process::exit(1);
        })
    };
    let root = json::parse(&text).unwrap_or_else(|error| {
        eprintln!("{label}: {error}");
        std::process::exit(1);
    });
    root.get("outbounds")
        .and_then(json::Json::as_arr)
        .and_then(|outbounds| {
            outbounds.iter().find(|outbound| {
                outbound.get("protocol").and_then(json::Json::as_str) == Some("psiphon")
            })
        })
        .and_then(|outbound| outbound.get("settings"))
        .cloned()
}

fn cmd_psiphon_feedback<I: Iterator<Item = String>>(args: &mut I) {
    let mut path = String::new();
    let mut diagnostics_path = String::new();
    let mut upload_path = String::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "-config" | "--config" => {
                path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--config=") => {
                path.clear();
                path.push_str(&other["--config=".len()..]);
            }
            "--diagnostics" => {
                diagnostics_path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--diagnostics=") => {
                diagnostics_path.clear();
                diagnostics_path.push_str(&other["--diagnostics=".len()..]);
            }
            "--upload-path" => {
                upload_path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--upload-path=") => {
                upload_path.clear();
                upload_path.push_str(&other["--upload-path=".len()..]);
            }
            _ => usage(),
        }
    }
    if path.is_empty() || diagnostics_path.is_empty() {
        usage();
    }
    let diagnostics = std::fs::read(&diagnostics_path).unwrap_or_else(|error| {
        eprintln!("psiphon-feedback: {diagnostics_path}: {error}");
        std::process::exit(1);
    });
    let settings = read_psiphon_settings(&path, "psiphon-feedback");
    match psiphon::feedback(settings.as_ref(), &diagnostics, &upload_path) {
        Ok(()) => println!("uploaded"),
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}

fn cmd_psiphon_exchange<I: Iterator<Item = String>>(args: &mut I) {
    let action = args.next().unwrap_or_else(|| usage());
    let mut path = String::new();
    let mut payload = String::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "-config" | "--config" => {
                path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--config=") => {
                path.clear();
                path.push_str(&other["--config=".len()..]);
            }
            other if payload.is_empty() => payload.push_str(other),
            _ => usage(),
        }
    }
    if path.is_empty() {
        usage();
    }
    let settings = read_psiphon_settings(&path, "psiphon-exchange");
    match action.as_str() {
        "export" => match psiphon::exchange_export(settings.as_ref()) {
            Ok(payload) => println!("{payload}"),
            Err(why) => {
                eprintln!("{why}");
                std::process::exit(1);
            }
        },
        "import" => {
            if payload.is_empty() || payload == "-" {
                let mut text = String::new();
                std::io::stdin()
                    .read_to_string(&mut text)
                    .unwrap_or_else(|error| {
                        eprintln!("psiphon-exchange: stdin: {error}");
                        std::process::exit(1);
                    });
                payload = text;
            }
            match psiphon::exchange_import(settings.as_ref(), &payload) {
                Ok(host) => println!("{host}"),
                Err(why) => {
                    eprintln!("{why}");
                    std::process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}

fn cmd_psiphon_broker<I: Iterator<Item = String>>(args: &mut I) {
    let mut path = String::new();
    let mut sdp_path = String::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "-config" | "--config" => {
                path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--config=") => {
                path.clear();
                path.push_str(&other["--config=".len()..]);
            }
            "--sdp" => {
                sdp_path = args.next().unwrap_or_else(|| usage());
            }
            other if other.starts_with("--sdp=") => {
                sdp_path.clear();
                sdp_path.push_str(&other["--sdp=".len()..]);
            }
            _ => usage(),
        }
    }
    if path.is_empty() {
        usage();
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        eprintln!("psiphon-broker: {path}: {error}");
        std::process::exit(1);
    });
    let root = json::parse(&text).unwrap_or_else(|error| {
        eprintln!("psiphon-broker: {error}");
        std::process::exit(1);
    });
    let settings = root
        .get("outbounds")
        .and_then(json::Json::as_arr)
        .and_then(|outbounds| {
            outbounds.iter().find(|outbound| {
                outbound.get("protocol").and_then(json::Json::as_str) == Some("psiphon")
            })
        })
        .and_then(|outbound| outbound.get("settings"));
    let sdp = if sdp_path.is_empty() {
        None
    } else {
        Some(std::fs::read_to_string(&sdp_path).unwrap_or_else(|error| {
            eprintln!("psiphon-broker: {sdp_path}: {error}");
            std::process::exit(1);
        }))
    };
    match psiphon::broker_offer(settings, sdp.as_deref()) {
        Ok(offer) => {
            println!("limited\t{}", offer.limited);
            println!("no_match\t{}", offer.no_match);
            println!("must_upgrade\t{}", offer.must_upgrade);
            println!("connection_id_len\t{}", offer.connection_id.len());
            println!("protocol_version\t{}", offer.protocol_version);
            println!("answer_sdp\t{}", offer.answer_sdp);
            println!(
                "relay_packet_to_server\t{}",
                offer.relay_packet_to_server.len()
            );
        }
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}

fn util_command<I: Iterator<Item = String>>(name: &str, args: &mut I, usage: fn() -> !) {
    match name {
        "uuid" => cli_util::uuid_command(args, usage),
        "base64" => cli_util::base64_command(args, usage),
        "mldsa65" => pq_keys::mldsa65_command(args, usage),
        "mlkem768" => pq_keys::mlkem768_command(args, usage),
        "wg" => wg_keys::wg_command(args, usage),
        "vlessenc" => vlessenc::vlessenc_command(args, usage),
        "tls" => tls_tool::tls_command(args, usage),
        "opera-freeproxy" => {
            let url = args.next().unwrap_or_else(|| usage());
            let out = args.next().unwrap_or_else(|| usage());
            let timeout = args
                .next()
                .and_then(|text| text.parse::<u64>().ok())
                .unwrap_or_else(|| usage());
            match opera::fetch_freeproxy_to_file(&url, std::path::Path::new(&out), timeout) {
                Ok(count) => println!("Saved {count} proxies to {out}"),
                Err(why) => {
                    eprintln!("failed to fetch free proxy list: {why}");
                    std::process::exit(19);
                }
            }
        }
        _ => usage(),
    }
}

fn is_util_command(name: &str) -> bool {
    matches!(
        name,
        "uuid" | "base64" | "mldsa65" | "mlkem768" | "wg" | "vlessenc" | "tls" | "opera-freeproxy"
    )
}

fn argv_strings(args: impl Iterator<Item = std::ffi::OsString>) -> Result<Vec<String>, String> {
    args.map(|arg| {
        arg.into_string()
            .map_err(|bad| format!("argument is not valid UTF-8: {}", bad.to_string_lossy()))
    })
    .collect()
}

pub fn cli_main() {
    let args = match argv_strings(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    cli_main_with(args.into_iter());
}

/// Keep the allocator from retaining freed peaks across many thread arenas: one arena,
/// mmap above 64KiB so large buffers return to the OS on free, trim above 64KiB.
#[cfg(target_os = "linux")]
fn tune_allocator() {
    // SAFETY: mallopt takes plain ints; value ranges are the documented tunables.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 64 * 1024);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 64 * 1024);
    }
    split_file_fault_around();
}

#[cfg(not(target_os = "linux"))]
fn tune_allocator() {}

/// Returns clean file-backed code and read-only data pages plus free heap pages to the OS; a cold page faults back from the page cache only when its code or data is next used.
#[cfg(target_os = "linux")]
pub(crate) fn trim_cold_pages() {
    // SAFETY: malloc_trim takes a pad byte count and only releases free arena pages.
    unsafe {
        libc::malloc_trim(0);
    }
    for (start, end) in cold_file_ranges() {
        let Some(len) = end.checked_sub(start) else {
            continue;
        };
        // SAFETY: each range is freshly parsed from smaps as a page-aligned clean private read-only file mapping in this process.
        unsafe {
            libc::madvise(start as *mut libc::c_void, len, libc::MADV_DONTNEED);
        }
    }
}

#[cfg(target_os = "linux")]
fn cold_file_ranges() -> Vec<(usize, usize)> {
    // SAFETY: sysconf reads a process-wide constant.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return Vec::new();
    }
    let Ok(smaps) = std::fs::read_to_string("/proc/self/smaps") else {
        return Vec::new();
    };
    clean_cold_ranges(&smaps, page_size as usize)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn trim_cold_pages() {}

#[cfg(any(target_os = "linux", test))]
fn next_map_field<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        *rest = trimmed;
        return None;
    }
    let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let field = &trimmed[..end];
    *rest = &trimmed[end..];
    Some(field)
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
struct MapHeader<'a> {
    range: (usize, usize),
    perms: &'a str,
    inode: u64,
    path: &'a str,
}

#[cfg(any(target_os = "linux", test))]
fn map_header(line: &str) -> Option<MapHeader<'_>> {
    let mut rest = line;
    let range = next_map_field(&mut rest)?;
    let perms = next_map_field(&mut rest)?;
    let perms_bytes = perms.as_bytes();
    if perms_bytes.len() != 4
        || perms_bytes[..3]
            .iter()
            .any(|byte| !matches!(byte, b'r' | b'w' | b'x' | b'-'))
        || !matches!(perms_bytes[3], b'p' | b's')
    {
        return None;
    }
    let offset = next_map_field(&mut rest)?;
    u64::from_str_radix(offset, 16).ok()?;
    let dev = next_map_field(&mut rest)?;
    let (major, minor) = dev.split_once(':')?;
    u64::from_str_radix(major, 16).ok()?;
    u64::from_str_radix(minor, 16).ok()?;
    let inode = next_map_field(&mut rest)?.parse::<u64>().ok()?;
    let (start, end) = range.split_once('-')?;
    let start = usize::from_str_radix(start, 16).ok()?;
    let end = usize::from_str_radix(end, 16).ok()?;
    if start >= end {
        return None;
    }
    let path = rest.trim_start().trim_end_matches('\r');
    Some(MapHeader {
        range: (start, end),
        perms,
        inode,
        path,
    })
}

#[cfg(any(target_os = "linux", test))]
fn is_valid_readonly_file_mapping(header: &MapHeader<'_>, page_size: usize) -> bool {
    let (start, end) = header.range;
    page_size != 0
        && start % page_size == 0
        && end % page_size == 0
        && header.perms.starts_with('r')
        && !header.perms.contains('w')
        && header.perms.as_bytes().get(3) == Some(&b'p')
        && header.inode != 0
        && header.path.starts_with('/')
        && !header.path.ends_with(" (deleted)")
}

#[cfg(any(target_os = "linux", test))]
fn zero_kilobytes(rest: &str) -> bool {
    let mut fields = rest.split_whitespace();
    fields.next().and_then(|value| value.parse::<u64>().ok()) == Some(0)
        && fields.next() == Some("kB")
        && fields.next().is_none()
}

#[cfg(any(target_os = "linux", test))]
fn clean_cold_ranges(smaps: &str, page_size: usize) -> Vec<(usize, usize)> {
    struct Candidate {
        range: (usize, usize),
        eligible: bool,
        private_dirty_clean: Option<bool>,
        shared_dirty_clean: Option<bool>,
    }
    let mut ranges = Vec::new();
    let mut current: Option<Candidate> = None;
    for line in smaps.lines() {
        if let Some(header) = map_header(line) {
            if let Some(Candidate {
                range,
                eligible: true,
                private_dirty_clean: Some(true),
                shared_dirty_clean: Some(true),
            }) = current.take()
            {
                ranges.push(range);
            }
            current = Some(Candidate {
                range: header.range,
                eligible: is_valid_readonly_file_mapping(&header, page_size),
                private_dirty_clean: None,
                shared_dirty_clean: None,
            });
            continue;
        }
        let Some(candidate) = &mut current else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("Private_Dirty:") {
            let clean = zero_kilobytes(rest);
            candidate.private_dirty_clean =
                Some(candidate.private_dirty_clean.unwrap_or(true) && clean);
        } else if let Some(rest) = line.strip_prefix("Shared_Dirty:") {
            let clean = zero_kilobytes(rest);
            candidate.shared_dirty_clean =
                Some(candidate.shared_dirty_clean.unwrap_or(true) && clean);
        }
    }
    if let Some(Candidate {
        range,
        eligible: true,
        private_dirty_clean: Some(true),
        shared_dirty_clean: Some(true),
    }) = current
    {
        ranges.push(range);
    }
    ranges
}

#[cfg(any(target_os = "linux", test))]
fn readonly_file_ranges(maps: &str, page_size: usize) -> Vec<(usize, usize)> {
    maps.lines()
        .filter_map(map_header)
        .filter(|header| is_valid_readonly_file_mapping(header, page_size))
        .map(|header| header.range)
        .collect()
}

/// A compact kernel memory line for verbose Opera diagnostics.
pub(crate) fn memory_summary() -> String {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let mut out = String::new();
        for line in status.lines() {
            if line.starts_with("VmRSS:")
                || line.starts_with("RssAnon:")
                || line.starts_with("RssFile:")
                || line.starts_with("Threads:")
            {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(line.trim());
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::new()
    }
}

#[cfg(target_os = "linux")]
fn split_file_fault_around() {
    // SAFETY: sysconf reads a process-wide constant.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    // A 12KiB split only clamps fault-around on a 4KiB-page kernel; elsewhere it is not a sub-page VMA.
    if page != 4096 {
        return;
    }
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return;
    };
    for (start, end) in readonly_file_ranges(&maps, page as usize) {
        let mut addr = start;
        while addr < end {
            let len = 12288.min(end - addr);
            // SAFETY: addr is a page-aligned address inside a validated read-only private file mapping from this process's own maps.
            unsafe {
                libc::madvise(addr as *mut libc::c_void, len, libc::MADV_NOHUGEPAGE);
            }
            let Some(next) = addr.checked_add(24576) else {
                break;
            };
            addr = next;
        }
    }
}

pub fn cli_main_with<I: Iterator<Item = String>>(args_in: I) {
    tune_allocator();
    let _ = browser_dialer::active();
    let mut args = args_in;
    let Some(cmd) = args.next() else {
        serve_from_flags(&[]);
    };
    match cmd.as_str() {
        "check" => {
            let (link, opt_in) = link_and_opt_in(&mut args);
            cmd_check(&link, opt_in);
        }
        "run" => {
            let rest: Vec<String> = args.collect();
            if rest.is_empty() || rest.first().is_some_and(|arg| is_serve_flag(arg)) {
                serve_from_flags(&rest);
            }
            let mut iter = rest.into_iter();
            let (link, opt_in) = link_and_opt_in(&mut iter);
            cmd_run(&link, opt_in);
        }
        "version" => {
            if args.next().is_some() {
                usage();
            }
            proxy::print_version();
        }
        "mint-foxy-pass" => {
            let next = args.next().unwrap_or_else(|| usage());
            if next != "-c" && next != "-config" {
                usage();
            }
            let config = args.next().unwrap_or_else(|| usage());
            let flag = args.next().unwrap_or_else(|| usage());
            if flag != "-o" {
                usage();
            }
            let out = args.next().unwrap_or_else(|| usage());
            if args.next().is_some() {
                usage();
            }
            proxy::mint_foxy_pass(&config, &out);
        }
        "browser-login" => {
            let mut email = String::new();
            let mut token_file = String::new();
            let mut code = String::new();
            let mut no_open = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--email" | "-e" => email = args.next().unwrap_or_else(|| usage()),
                    "--token-file" | "-t" => {
                        token_file = args.next().unwrap_or_else(|| usage());
                    }
                    "--code" => code = args.next().unwrap_or_else(|| usage()),
                    "--no-open" => no_open = true,
                    _ => usage(),
                }
            }
            if email.is_empty() || token_file.is_empty() {
                usage();
            }
            foxy_browser::login(
                &email,
                &token_file,
                (!code.is_empty()).then_some(code.as_str()),
                no_open,
            );
        }
        "warp-register" => warp::register_command(&mut args, usage),
        "edges" => {
            let mut ping = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--ping" => ping = true,
                    // A config is accepted and ignored for the spelling the docs already carry: the catalogue needs no lane.
                    "-c" | "-config" => {
                        args.next().unwrap_or_else(|| usage());
                    }
                    _ => usage(),
                }
            }
            proxy::print_foxy_edges(ping);
        }
        "psiphon-regions" => cmd_psiphon_regions(&mut args),
        "psiphon-tactics" => cmd_psiphon_tactics(&mut args),
        "psiphon-broker" => cmd_psiphon_broker(&mut args),
        "psiphon-feedback" => cmd_psiphon_feedback(&mut args),
        "psiphon-exchange" => cmd_psiphon_exchange(&mut args),
        "x25519" => {
            if args.next().is_some() {
                usage();
            }
            proxy::print_x25519();
        }
        _ if is_util_command(&cmd) => util_command(&cmd, &mut args, usage),
        _ if is_serve_flag(&cmd) => {
            let rest: Vec<String> = std::iter::once(cmd).chain(args).collect();
            serve_from_flags(&rest);
        }
        _ => usage(),
    }
}

/// A boolean flag's explicit value: the bare flag is true, and xray accepts `false` and `0`.
fn inline_bool(flag: &str, value: Option<&str>) -> bool {
    match value {
        None | Some("true" | "1") => true,
        Some("false" | "0") => false,
        Some(_) => {
            eprintln!("{flag} takes true or false");
            usage()
        }
    }
}

/// A flag xray itself takes for a config; `run <link> --allow-unsafe-fp` is link mode.
fn is_serve_flag(arg: &str) -> bool {
    matches!(
        arg.split('=').next().unwrap_or(arg),
        "-c" | "-config" | "-confdir" | "-format" | "-test" | "-dump"
    )
}

/// xray's own invocation (`-config=stdin: -format=pb`) and the `run -c <file>` spelling this tree
/// shipped first; several files, a config dir or several `-c` files, merge before they serve.
fn serve_from_flags(args: &[String]) -> ! {
    let mut configs: Vec<String> = Vec::new();
    let mut confdir: Option<String> = None;
    let mut format: Option<String> = None;
    let mut dump = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        match flag {
            "-c" | "-config" | "-format" | "-confdir" => {
                let value = if let Some(value) = inline {
                    value
                } else {
                    i += 1;
                    args.get(i).cloned().unwrap_or_else(|| usage())
                };
                match flag {
                    "-format" => format = Some(value),
                    "-confdir" => confdir = Some(value),
                    _ => configs.push(value),
                }
            }
            "-test" => {
                TEST_ONLY.store(
                    inline_bool(flag, inline.as_deref()),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            "-dump" => dump = inline_bool(flag, inline.as_deref()),
            _ => usage(),
        }
        i += 1;
    }
    if let Some(dir) = confdir.as_deref() {
        read_conf_dir(dir, format.as_deref(), &mut configs);
    } else if let Some(dir) = conf_dir_env() {
        read_conf_dir(&dir, format.as_deref(), &mut configs);
    }
    if dump {
        dump_config(&configs, format.as_deref());
    }
    if configs.len() > 1 {
        serve_files(&configs, format.as_deref());
    }
    let source = configs.pop().unwrap_or_else(discover_config);
    let format = source_format(format.as_deref(), &source);
    let label = redact_source(&source).into_owned();
    let bytes = read_source(&source)
        .unwrap_or_else(|error| proxy::exit(&format!("cannot read {label}: {error}")));
    serve_source(&label, &bytes, format, remote_source(&source).is_none())
}

/// xray's `readConfDir`: every file the `-format` regex names, in `os.ReadDir`'s sorted order,
/// appended after the files `-c` named. A path that is not a directory is not an error there.
fn read_conf_dir(dir: &str, format: Option<&str>, out: &mut Vec<String>) {
    if !std::path::Path::new(dir).is_dir() {
        return;
    }
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|error| proxy::exit(&format!("cannot read {dir}: {error}")));
    let suffixes: &[&str] = match format.map(str::to_ascii_lowercase).as_deref() {
        Some("json" | "jsonc" | "json5") => &["json", "jsonc", "json5"],
        Some("toml") => &["toml"],
        Some("yaml" | "yml") => &["yaml", "yml"],
        _ => &["json", "jsonc", "json5", "toml", "yaml", "yml"],
    };
    let mut names: Vec<std::path::PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|extension| {
                    suffixes
                        .iter()
                        .any(|suffix| extension.eq_ignore_ascii_case(suffix))
                })
        })
        .collect();
    names.sort();
    out.extend(
        names
            .into_iter()
            .map(|path| path.to_string_lossy().into_owned()),
    );
}

/// `xray.location.confdir`, read only when `-confdir` named no directory.
fn conf_dir_env() -> Option<String> {
    std::env::var_os("xray.location.confdir")
        .or_else(|| std::env::var_os("XRAY_LOCATION_CONFDIR"))
        .map(|dir| dir.to_string_lossy().into_owned())
        .filter(|dir| std::path::Path::new(dir).is_dir())
}

/// xray's `MergeConfig`: every file decoded, then each later config overrides the one before by
/// its own `Override` rule. Protobuf is one file or none, as the reference's loader insists.
fn serve_files(files: &[String], format: Option<&str>) -> ! {
    let mut merged = crate::json::Json::Obj(Vec::new());
    for (at, file) in files.iter().enumerate() {
        let format = source_format(format, file);
        if matches!(format, SourceFormat::Protobuf) {
            proxy::exit("Only one protobuf config file is allowed");
        }
        let label = redact_source(file).into_owned();
        let bytes = read_source(file)
            .unwrap_or_else(|error| proxy::exit(&format!("cannot read {label}: {error}")));
        let body = config_text(&bytes, format)
            .unwrap_or_else(|error| proxy::exit(&format!("bad config {label}: {error}")));
        let root = crate::json::parse_expanded(&body, remote_source(file).is_none())
            .unwrap_or_else(|error| proxy::exit(&format!("bad config {label}: {error}")));
        let root = require_object(root)
            .unwrap_or_else(|error| proxy::exit(&format!("bad config {label}: {error}")));
        if at == 0 {
            merged = root;
        } else {
            crate::json::merge(&mut merged, &root, &label);
        }
    }
    let mut text = String::new();
    crate::json::write(&merged, &mut text);
    let label = files
        .iter()
        .map(|file| redact_source(file).into_owned())
        .collect::<Vec<_>>()
        .join(", ");
    proxy::serve_json(
        &label,
        &text,
        test_only(),
        files.iter().all(|file| remote_source(file).is_none()),
    );
}

/// xray's `-dump`: the merged config on stdout, without building or serving it. A file format the
/// reference has no decoder for is skipped, and a merge error is its status 23 with the reason on
/// stdout.
fn dump_config(configs: &[String], named: Option<&str>) -> ! {
    let files = if configs.is_empty() {
        vec![discover_config()]
    } else {
        configs.to_vec()
    };
    let mut merged = crate::json::Json::Obj(Vec::new());
    let mut first = true;
    for file in &files {
        let format = source_format(named, file);
        if matches!(format, SourceFormat::Protobuf) {
            continue;
        }
        let label = redact_source(file).into_owned();
        let bytes = read_source(file)
            .unwrap_or_else(|error| dump_fail(&format!("cannot read {label}: {error}")));
        let body = config_text(&bytes, format)
            .unwrap_or_else(|error| dump_fail(&format!("bad config {label}: {error}")));
        let root = crate::json::parse_expanded(&body, remote_source(file).is_none())
            .unwrap_or_else(|error| dump_fail(&format!("bad config {label}: {error}")));
        let root = require_object(root)
            .unwrap_or_else(|error| dump_fail(&format!("bad config {label}: {error}")));
        if first {
            merged = root;
            first = false;
        } else {
            crate::json::merge(&mut merged, &root, &label);
        }
    }
    crate::json::order_by_priority(&mut merged);
    let mut text = String::new();
    crate::json::write(&merged, &mut text);
    println!("{text}");
    std::process::exit(0);
}

fn dump_fail(message: &str) -> ! {
    println!("{message}");
    std::process::exit(23);
}

fn require_object(root: crate::json::Json) -> Result<crate::json::Json, String> {
    match root {
        root @ crate::json::Json::Obj(_) => Ok(root),
        _ => Err("top-level value must be an object".to_owned()),
    }
}

#[derive(Clone, Copy)]
enum SourceFormat {
    Json,
    Jsonc,
    Json5,
    Yaml,
    Toml,
    Protobuf,
}

/// xray's search when no `-config` is given: a `config.*` in the working directory, then
/// `xray.location.config`'s `config.json` (the executable's directory when unset), then stdin.
fn discover_config() -> String {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(dir) = std::env::current_dir() {
        for name in [
            "config.json",
            "config.jsonc",
            "config.json5",
            "config.toml",
            "config.yaml",
            "config.yml",
        ] {
            candidates.push(dir.join(name));
        }
    }
    let installed = std::env::var_os("xray.location.config")
        .or_else(|| std::env::var_os("XRAY_LOCATION_CONFIG"))
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf))
        });
    candidates.extend(installed.map(|dir| dir.join("config.json")));
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .map_or_else(
            || "stdin:".to_owned(),
            |path| path.to_string_lossy().into_owned(),
        )
}

/// xray infers the format from the extension when `-format` is absent; a stream
/// has none, and JSON is this tree's own dialect.
fn source_format(named: Option<&str>, source: &str) -> SourceFormat {
    match named.map(str::to_ascii_lowercase).as_deref() {
        Some("pb" | "protobuf") => SourceFormat::Protobuf,
        Some("json") => match config_extension(source).to_ascii_lowercase().as_str() {
            "jsonc" => SourceFormat::Jsonc,
            "json5" => SourceFormat::Json5,
            _ => SourceFormat::Json,
        },
        Some("jsonc") => SourceFormat::Jsonc,
        Some("json5") => SourceFormat::Json5,
        Some("yaml" | "yml") => SourceFormat::Yaml,
        Some("toml") => SourceFormat::Toml,
        Some("auto") | None => {
            let extension = config_extension(source);
            if extension.eq_ignore_ascii_case("pb") || extension.eq_ignore_ascii_case("protobuf") {
                SourceFormat::Protobuf
            } else if extension.eq_ignore_ascii_case("jsonc") {
                SourceFormat::Jsonc
            } else if extension.eq_ignore_ascii_case("json5") {
                SourceFormat::Json5
            } else if extension.eq_ignore_ascii_case("yaml")
                || extension.eq_ignore_ascii_case("yml")
            {
                SourceFormat::Yaml
            } else if extension.eq_ignore_ascii_case("toml") {
                SourceFormat::Toml
            } else {
                SourceFormat::Json
            }
        }
        Some(other) => proxy::exit(&format!("unknown config format `{other}`")),
    }
}

fn config_extension(source: &str) -> &str {
    let path = http_target(source).unwrap_or(source);
    std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default()
}

fn http_target(source: &str) -> Option<&str> {
    if let Some(raw) = source.strip_prefix("http+unix://") {
        if let Some((socket, target)) = raw.split_once(":/")
            && is_socket_endpoint(socket)
        {
            return Some(without_query(target));
        }
        return Some(without_query(source));
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        return Some(without_query(source));
    }
    let raw = source.strip_prefix("sock:").unwrap_or(source);
    if let Some((socket, target)) = raw.split_once(":/") {
        if is_socket_endpoint(socket) {
            return Some(without_query(target));
        }
    } else if (source.starts_with("sock:") || raw.starts_with('@')) && is_socket_endpoint(raw) {
        return Some("");
    }
    None
}

fn is_socket_endpoint(path: &str) -> bool {
    path.starts_with('/') || path.starts_with('@') || is_socket_path(path)
}

fn without_query(text: &str) -> &str {
    text.split(['?', '#']).next().unwrap_or(text)
}

fn redact_source(source: &str) -> std::borrow::Cow<'_, str> {
    let Some((scheme, rest)) = source.split_once("://") else {
        return std::borrow::Cow::Borrowed(source);
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some(at) = rest[..end].rfind('@') else {
        return std::borrow::Cow::Borrowed(source);
    };
    std::borrow::Cow::Owned(format!("{scheme}://***{}", &rest[at..]))
}

/// A config source as xray reads it: a stream, an HTTP(S) URL, a socket endpoint, or a file.
fn read_source(source: &str) -> Result<Vec<u8>, String> {
    if source == "stdin" || source == "stdin:" {
        let mut bytes = Vec::new();
        std::io::Read::by_ref(&mut std::io::stdin())
            .take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(format!("config source exceeds {MAX_CONFIG_BYTES} bytes"));
        }
        return Ok(bytes);
    }
    if let Some((url, socket)) = remote_source(source) {
        return fetch_http(&url, socket.as_deref(), 10);
    }
    if let Some((scheme, _)) = source.split_once("://") {
        let shown = redact_source(source);
        return Err(format!(
            "unsupported config source `{shown}`: scheme `{scheme}`"
        ));
    }
    let mut file = std::fs::File::open(source).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(format!("config source exceeds {MAX_CONFIG_BYTES} bytes"));
    }
    Ok(bytes)
}

/// The forms `ConfigLoader` sends to `FetchHTTPContent`, plus its deprecated `http+unix://` spelling.
fn remote_source(source: &str) -> Option<(String, Option<String>)> {
    if let Some(raw) = source.strip_prefix("http+unix://") {
        let canonical = if let Some(at) = raw.find(".sock/") {
            format!("{}:{}", &raw[..at + 5], &raw[at + 5..])
        } else {
            raw.to_owned()
        };
        if is_socket_path(&canonical) {
            return Some(split_http_unix_url(&canonical));
        }
        if raw.contains('@') {
            return Some((format!("http+unix://{raw}"), None));
        }
        return Some((canonical, None));
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        return Some((source.to_owned(), None));
    }
    if let Some(raw) = source.strip_prefix("sock:")
        && is_socket_path(raw)
    {
        return Some(split_http_unix_url(raw));
    }
    if std::path::Path::new(source).is_absolute() {
        if let Some((head, _)) = source.split_once(":/")
            && !head.starts_with('@')
            && !std::path::Path::new(head).is_absolute()
        {
            return None;
        }
        if source.contains(":/") || is_unix_socket(source) {
            return Some(split_http_unix_url(source));
        }
    }
    if source.starts_with('@') {
        return Some(split_http_unix_url(source));
    }
    None
}

fn is_socket_path(path: &str) -> bool {
    path.starts_with('@') || std::path::Path::new(path).is_absolute()
}

/// xray's `SplitHTTPUnixURL`: a socket path and an optional `:/path` HTTP target.
fn split_http_unix_url(raw: &str) -> (String, Option<String>) {
    if let Some(at) = raw.find(":/") {
        (
            format!("http://localhost{}", &raw[at + 1..]),
            Some(raw[..at].to_owned()),
        )
    } else {
        ("http://localhost/".to_owned(), Some(raw.to_owned()))
    }
}

#[cfg(unix)]
fn is_unix_socket(path: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_unix_socket(_path: &str) -> bool {
    false
}

trait ReadWrite: std::io::Read + std::io::Write {}
impl<T: std::io::Read + std::io::Write> ReadWrite for T {}

trait DeadlineIo: std::io::Read + std::io::Write {
    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()>;
    fn readable_now(&self) -> std::io::Result<bool> {
        Ok(false)
    }
}

impl DeadlineIo for std::net::TcpStream {
    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        std::net::TcpStream::set_read_timeout(self, timeout)
    }
    fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        std::net::TcpStream::set_write_timeout(self, timeout)
    }
}

impl DeadlineIo for crate::conn::Connection {
    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        crate::conn::Connection::set_read_timeout(self, timeout)
    }
    fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        crate::conn::Connection::set_write_timeout(self, timeout)
    }
    fn readable_now(&self) -> std::io::Result<bool> {
        #[cfg(any(unix, windows))]
        {
            self.wait_readable(std::time::Duration::ZERO)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(false)
        }
    }
}

struct Timed<S> {
    inner: S,
    deadline: std::time::Instant,
}

impl<S: DeadlineIo> Timed<S> {
    fn new(inner: S, deadline: std::time::Instant) -> std::io::Result<Self> {
        let left = Self::remaining(deadline)?;
        let timed = Self { inner, deadline };
        timed.arm_read(left)?;
        timed.arm_write(left)?;
        Ok(timed)
    }
    fn remaining(deadline: std::time::Instant) -> std::io::Result<std::time::Duration> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request timed out",
            ))
        } else {
            Ok(left.max(std::time::Duration::from_millis(1)))
        }
    }
    fn left(&self) -> std::io::Result<std::time::Duration> {
        Self::remaining(self.deadline)
    }
    fn arm_read(&self, left: std::time::Duration) -> std::io::Result<()> {
        match self.inner.set_read_timeout(Some(left)) {
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                if self.inner.readable_now()? {
                    Ok(())
                } else {
                    Err(error)
                }
            }
            result => result,
        }
    }
    fn arm_write(&self, left: std::time::Duration) -> std::io::Result<()> {
        self.inner.set_write_timeout(Some(left))
    }
}

impl<S: DeadlineIo> std::io::Read for Timed<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.arm_read(left)?;
        self.inner.read(buf)
    }
}

impl<S: DeadlineIo> std::io::Write for Timed<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.arm_write(left)?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `FetchHTTPContent`: a 30-second request, redirects like `net/http`, status 200 only.
#[allow(clippy::too_many_lines)]
fn fetch_http(url: &str, socket: Option<&str>, redirects: usize) -> Result<Vec<u8>, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut url = url.to_owned();
    let mut redirected = false;
    let mut initial_authority: Option<String> = None;
    for remaining in (0..=redirects).rev() {
        let shown = redact_source(&url).into_owned();
        let parsed = crate::conn::HttpUrl::parse(&url)
            .map_err(|error| format!("invalid URL: {shown}: {error}"))?;
        let initial = initial_authority.get_or_insert_with(|| parsed.authority.clone());
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| format!("failed to dial to {shown}: request timed out"))?;
        // Resolve once per hop (installed resolver first, fail-closed on its miss): the redirect-to-local check and the dial must consume the SAME addresses, or a zero-TTL rebinding answer can pass the check public and dial private.
        let resolved: Option<Vec<std::net::SocketAddr>> = if socket.is_none() {
            Some(
                fetch_resolve(&parsed.host, parsed.port, left)
                    .map_err(|error| format!("failed to dial to {shown}: {error}"))?,
            )
        } else {
            None
        };
        if redirected
            && socket.is_none()
            && !parsed.authority.eq_ignore_ascii_case(initial)
            && resolved.as_ref().is_some_and(|addresses| {
                addresses
                    .iter()
                    .any(|addr| crate::conn::host_is_local_literal(&addr.ip().to_string()))
            })
        {
            return Err(format!(
                "failed to dial to {shown}: redirect to a local address"
            ));
        }
        let transport: Box<dyn ReadWrite> = if let Some(path) = socket {
            Box::new(
                Timed::new(
                    socket_stream(path, left)
                        .map_err(|error| format!("failed to dial to {shown}: {error}"))?,
                    deadline,
                )
                .map_err(|error| format!("failed to dial to {shown}: {error}"))?,
            )
        } else {
            let tcp = tcp_stream_addresses(resolved.as_deref().unwrap_or(&[]), deadline)
                .map_err(|error| format!("failed to dial to {shown}: {error}"))?;
            Box::new(
                Timed::new(tcp, deadline)
                    .map_err(|error| format!("failed to dial to {shown}: {error}"))?,
            )
        };
        let mut stream = if parsed.tls {
            let config = ferrox_core::tls::TlsConfig {
                server_name: parsed.host.clone(),
                alpn: vec![b"http/1.1".to_vec()].into(),
                roots: crate::quic::system_roots(),
                resumption: true,
                ..Default::default()
            };
            match ferrox_core::tls::RustlsProvider::connect(&config, transport) {
                Ok(tls) => Box::new(tls) as Box<dyn ReadWrite>,
                Err(error) => return Err(format!("failed to dial to {shown}: {error}")),
            }
        } else {
            transport
        };
        let mut request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: ferrox-app\r\nAccept-Encoding: gzip\r\n",
            parsed.path, parsed.authority
        );
        if let Some(userinfo) = &parsed.userinfo {
            use base64::Engine as _;
            request.push_str("Authorization: Basic ");
            request.push_str(&base64::engine::general_purpose::STANDARD.encode(userinfo));
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|error| format!("failed to dial to {shown}: {error}"))?;
        let (status, headers, body) = read_final_http_head(&mut *stream)?;
        if status == 200 {
            return read_http_body(&mut *stream, body, &headers);
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(location) = headers
                .iter()
                .find(|(name, _)| name == "location")
                .map(|(_, value)| value.as_str())
        {
            if remaining == 0 {
                return Err(format!(
                    "failed to dial to {shown}: stopped after {redirects} redirects"
                ));
            }
            url = redirect_location(&parsed, location)?;
            redirected = true;
            continue;
        }
        return Err(format!("unexpected HTTP status code: {status}"));
    }
    Err("stopped after 10 redirects".to_owned())
}

fn redirect_location(base: &crate::conn::HttpUrl, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.starts_with("http://") || location.starts_with("https://") {
        if let Ok(parsed) = crate::conn::HttpUrl::parse(location) {
            if base.tls && !parsed.tls {
                return Err("refuses an HTTPS-to-HTTP redirect".to_owned());
            }
            if !parsed.authority.eq_ignore_ascii_case(&base.authority)
                && crate::conn::host_is_local_literal(&parsed.host)
            {
                return Err("refuses a redirect to a local address".to_owned());
            }
        }
        return Ok(location.to_owned());
    }
    let scheme = if base.tls { "https" } else { "http" };
    if let Some(rest) = location.strip_prefix("//") {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let same_authority = rest[..end].eq_ignore_ascii_case(&base.authority);
        let credentials = if same_authority {
            credentials(base)
        } else {
            String::new()
        };
        let out = format!("{scheme}://{credentials}{rest}");
        if !same_authority
            && let Ok(parsed) = crate::conn::HttpUrl::parse(&out)
            && crate::conn::host_is_local_literal(&parsed.host)
        {
            return Err("refuses a redirect to a local address".to_owned());
        }
        return Ok(out);
    }
    let credentials = credentials(base);
    let path = base.path.split('?').next().unwrap_or(&base.path);
    if location.starts_with('/') {
        return Ok(format!(
            "{scheme}://{credentials}{}{}",
            base.authority,
            normalize_path(location)
        ));
    }
    if location.starts_with('?') {
        return Ok(format!(
            "{scheme}://{credentials}{}{path}{location}",
            base.authority
        ));
    }
    if location.starts_with('#') {
        return Ok(format!(
            "{scheme}://{credentials}{}{}",
            base.authority, base.path
        ));
    }
    let directory = match path.rfind('/') {
        Some(0) | None => "",
        Some(at) => &path[..at],
    };
    Ok(format!(
        "{scheme}://{credentials}{}{}",
        base.authority,
        normalize_path(&format!("{directory}/{location}"))
    ))
}

fn normalize_path(path: &str) -> String {
    let (path, tail) = match path.find(['?', '#']) {
        Some(at) => (&path[..at], &path[at..]),
        None => (path, ""),
    };
    let mut input = path;
    let mut out = String::with_capacity(path.len());
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if input.starts_with("/./") {
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = &input[3..];
            remove_last_segment(&mut out);
        } else if input == "/.." {
            input = "/";
            remove_last_segment(&mut out);
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..]
                .find('/')
                .map_or(input.len(), |at| at + start);
            out.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    out.push_str(tail);
    out
}

fn remove_last_segment(out: &mut String) {
    match out.rfind('/') {
        Some(at) => out.truncate(at),
        None => out.clear(),
    }
}

fn credentials(base: &crate::conn::HttpUrl) -> String {
    base.userinfo
        .as_deref()
        .map_or_default(|userinfo| format!("{}@", encode_userinfo(userinfo)))
}

fn encode_userinfo(userinfo: &[u8]) -> String {
    let mut out = String::new();
    for byte in userinfo {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':') {
            out.push(*byte as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn resolve_addresses(
    host: &str,
    port: u16,
    budget: std::time::Duration,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs as _;
    let (sender, receiver) = std::sync::mpsc::channel();
    let host = host.to_owned();
    std::thread::spawn(move || {
        let _ = sender.send(
            (host.as_str(), port)
                .to_socket_addrs()
                .map(std::iter::Iterator::collect),
        );
    });
    match receiver.recv_timeout(budget) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "resolve timed out",
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(std::io::Error::other("resolver stopped"))
        }
    }
}

/// Dial pre-resolved addresses under one deadline: the caller resolves once (redirect check and dial consume the same answer).
fn tcp_stream_addresses(
    addresses: &[std::net::SocketAddr],
    deadline: std::time::Instant,
) -> std::io::Result<std::net::TcpStream> {
    let mut last = None;
    for address in addresses {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match ferrox_core::tcp::connect_timeout(address, left) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last
        .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out")))
}

/// Resolve a fetch host installed-first (fail-closed on an installed miss, so a config URL never reaches the LAN stub while a resolver is configured); the system stub only when nothing is installed.
fn fetch_resolve(
    host: &str,
    port: u16,
    budget: std::time::Duration,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    if let Some(resolver) = crate::dnsapp::installed() {
        return Ok(resolver
            .lookup_local(host)
            .map_or_else(Vec::new, |(ips, _)| {
                ips.into_iter()
                    .map(|ip| std::net::SocketAddr::new(ip, port))
                    .collect()
            }));
    }
    resolve_addresses(host, port, budget)
}

#[cfg(unix)]
fn socket_stream(
    path: &str,
    budget: std::time::Duration,
) -> std::io::Result<crate::conn::Connection> {
    if path.starts_with('@') {
        return crate::conn::connect(
            &crate::conn::Target::Unix(std::path::PathBuf::from(path)),
            budget,
        );
    }
    crate::conn::connect_unix_literal(std::path::Path::new(path), budget)
}

#[cfg(windows)]
fn socket_stream(
    path: &str,
    budget: std::time::Duration,
) -> std::io::Result<crate::conn::Connection> {
    crate::conn::connect(
        &crate::conn::Target::Unix(std::path::PathBuf::from(path)),
        budget,
    )
}

#[cfg(not(any(unix, windows)))]
fn socket_stream(
    path: &str,
    _budget: std::time::Duration,
) -> std::io::Result<crate::conn::Connection> {
    Err(std::io::Error::other(format!(
        "unix socket `{path}` is not supported on this platform"
    )))
}

type HttpHead = (u16, Vec<(String, String)>, Vec<u8>);

fn read_final_http_head(stream: &mut dyn ReadWrite) -> Result<HttpHead, String> {
    let mut head = read_http_head(stream, Vec::new())?;
    while (100..200).contains(&head.0) {
        if head.0 == 101 {
            return Err("failed to read HTTP response: protocol switched".to_owned());
        }
        head = read_http_head(stream, head.2)?;
    }
    Ok(head)
}

fn read_http_head(stream: &mut dyn ReadWrite, mut raw: Vec<u8>) -> Result<HttpHead, String> {
    let mut chunk = [0u8; 8192];
    let mut scanned = 0;
    loop {
        if let Some(at) = ferrox_core::foxy::head_end_grown(&raw, &mut scanned) {
            let head = std::str::from_utf8(&raw[..at])
                .map_err(|error| format!("failed to read HTTP response: {error}"))?;
            let mut lines = head.split("\r\n");
            let status = lines
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok())
                .ok_or_else(|| "failed to read HTTP response: bad status line".to_owned())?;
            let headers = lines
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
                .collect();
            return Ok((status, headers, raw[at + 4..].to_vec()));
        }
        if raw.len() > 1 << 20 {
            return Err("failed to read HTTP response: headers too large".to_owned());
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("failed to read HTTP response: {error}"))?;
        if read == 0 {
            return Err("failed to read HTTP response: unexpected end of stream".to_owned());
        }
        raw.extend_from_slice(&chunk[..read]);
    }
}

const MAX_CONFIG_BYTES: usize = 64 << 20;

fn read_http_body(
    stream: &mut dyn ReadWrite,
    body: Vec<u8>,
    headers: &[(String, String)],
) -> Result<Vec<u8>, String> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(have, _)| have == name)
            .map(|(_, value)| value.as_str())
    };
    let body =
        if header("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")) {
            read_chunked(stream, body)?
        } else if let Some(length) = header("content-length") {
            let length = length
                .parse::<usize>()
                .map_err(|error| format!("failed to read HTTP response: {error}"))?;
            if length > MAX_CONFIG_BYTES {
                return Err(format!(
                    "failed to read HTTP response: body exceeds {MAX_CONFIG_BYTES} bytes"
                ));
            }
            let mut body = body;
            if body.len() < length {
                let start = body.len();
                body.resize(length, 0);
                stream
                    .read_exact(&mut body[start..])
                    .map_err(|error| format!("failed to read HTTP response: {error}"))?;
            }
            body.truncate(length);
            body
        } else {
            read_capped(stream, body)?
        };
    if header("content-encoding").is_some_and(|value| value.eq_ignore_ascii_case("gzip")) {
        return read_capped(
            &mut flate2::read::MultiGzDecoder::new(body.as_slice()),
            Vec::new(),
        );
    }
    Ok(body)
}

fn read_capped(stream: &mut dyn std::io::Read, mut bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut chunk = [0u8; 8192];
    loop {
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("failed to read HTTP response: {error}"))?;
        if read == 0 {
            return Ok(bytes);
        }
        if bytes.len() + read > MAX_CONFIG_BYTES {
            return Err(format!(
                "failed to read HTTP response: body exceeds {MAX_CONFIG_BYTES} bytes"
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
}

fn read_chunked(stream: &mut dyn ReadWrite, mut bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    const MAX_CHUNK_LINE: usize = 8 * 1024;
    let mut out = Vec::new();
    loop {
        let end = chunk_line(stream, &mut bytes, MAX_CHUNK_LINE)?;
        let line = std::str::from_utf8(&bytes[..end])
            .map_err(|error| format!("failed to read HTTP response: {error}"))?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or(line).trim(), 16)
            .map_err(|error| format!("failed to read HTTP response: {error}"))?;
        bytes.drain(..end + 2);
        if size == 0 {
            loop {
                let end = chunk_line(stream, &mut bytes, MAX_CHUNK_LINE)?;
                let empty = end == 0;
                bytes.drain(..end + 2);
                if empty {
                    return Ok(out);
                }
            }
        }
        if out.len().saturating_add(size) > MAX_CONFIG_BYTES {
            return Err(format!(
                "failed to read HTTP response: body exceeds {MAX_CONFIG_BYTES} bytes"
            ));
        }
        let wanted = size
            .checked_add(2)
            .ok_or_else(|| "failed to read HTTP response: incomplete chunk".to_owned())?;
        while bytes.len() < wanted {
            read_more(stream, &mut bytes)?;
        }
        out.extend_from_slice(&bytes[..size]);
        if &bytes[size..wanted] != b"\r\n" {
            return Err("failed to read HTTP response: malformed chunk".to_owned());
        }
        bytes.drain(..wanted);
    }
}

fn chunk_line(
    stream: &mut dyn ReadWrite,
    bytes: &mut Vec<u8>,
    cap: usize,
) -> Result<usize, String> {
    let mut scanned = 0;
    loop {
        if let Some(end) = ferrox_core::foxy::line_end_grown(bytes, &mut scanned) {
            if end > cap {
                return Err("failed to read HTTP response: chunk framing is too large".to_owned());
            }
            return Ok(end);
        }
        if bytes.len() > cap {
            return Err("failed to read HTTP response: chunk framing is too large".to_owned());
        }
        read_more(stream, bytes)?;
    }
}

fn read_more(stream: &mut dyn ReadWrite, bytes: &mut Vec<u8>) -> Result<(), String> {
    let mut chunk = [0u8; 8192];
    let read = stream
        .read(&mut chunk)
        .map_err(|error| format!("failed to read HTTP response: {error}"))?;
    if read == 0 {
        return Err("failed to read HTTP response: unexpected end of stream".to_owned());
    }
    bytes.extend_from_slice(&chunk[..read]);
    Ok(())
}

/// The JSON stream a YAML or TOML spelling feeds to the same handler builder.
fn config_text(bytes: &[u8], format: SourceFormat) -> Result<std::borrow::Cow<'_, str>, String> {
    match format {
        SourceFormat::Yaml => {
            let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
            let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(text)
                .map_err(|error| format!("failed to convert yaml to json: {error}"))?;
            let mut out = String::new();
            crate::json::write(&yaml_json(&value)?, &mut out);
            Ok(std::borrow::Cow::Owned(out))
        }
        SourceFormat::Toml => {
            let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
            let value: toml::Value = toml::from_str(text)
                .map_err(|error| format!("failed to convert toml to map: {error}"))?;
            let mut out = String::new();
            crate::json::write(&toml_json(&value)?, &mut out);
            Ok(std::borrow::Cow::Owned(out))
        }
        SourceFormat::Json | SourceFormat::Jsonc | SourceFormat::Json5 => {
            let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
            if strict_json() {
                Ok(std::borrow::Cow::Borrowed(text))
            } else {
                Ok(crate::json::strip_jsonc(text))
            }
        }
        SourceFormat::Protobuf => Err("protobuf is not JSON".to_owned()),
    }
}

/// `xray.json.strict`, or its normalized spelling, turns the permissive JSON reader off, as the
/// reference's `UseStrictJSON` does.
fn strict_json() -> bool {
    ["xray.json.strict", "XRAY_JSON_STRICT"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .is_some_and(|value| value == "true")
}

fn yaml_mapping_depth(
    map: &serde_yaml_ng::Mapping,
    depth: usize,
) -> Result<Vec<(String, crate::json::Json)>, String> {
    if depth > MAX_CONFIG_CONVERT_DEPTH {
        return Err("failed to convert yaml to json: nesting too deep".to_owned());
    }
    let mut explicit = Vec::new();
    let mut merge_values = Vec::new();
    for (key, value) in map {
        let key = yaml_key(key)?;
        if key == "<<"
            && matches!(
                value,
                serde_yaml_ng::Value::Mapping(_) | serde_yaml_ng::Value::Sequence(_)
            )
        {
            merge_values.push(value);
        } else {
            if explicit.iter().any(|(have, _)| have == &key) {
                return Err(format!(
                    "failed to convert yaml to json: duplicate map key {key:?}"
                ));
            }
            explicit.push((key, yaml_json_depth(value, depth + 1)?));
        }
    }
    let mut inherited: Vec<(String, crate::json::Json)> = Vec::new();
    for value in merge_values {
        for source in yaml_merge_sources(value, depth + 1)? {
            for (key, value) in source {
                if !explicit.iter().any(|(have, _)| have == &key)
                    && !inherited.iter().any(|(have, _)| have == &key)
                {
                    inherited.push((key, value));
                }
            }
        }
    }
    explicit.extend(inherited);
    explicit.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(explicit)
}

fn yaml_key(key: &serde_yaml_ng::Value) -> Result<String, String> {
    use serde_yaml_ng::Value;
    match key {
        Value::String(key) => Ok(key.clone()),
        Value::Number(number) => number
            .as_i64()
            .map(|value| value.to_string())
            .or_else(|| number.as_u64().map(|value| value.to_string()))
            .ok_or_else(|| {
                format!("failed to convert yaml to json: map key {number:?} is not an integer")
            }),
        key => Err(format!(
            "failed to convert yaml to json: map key {key:?} is not a string"
        )),
    }
}

fn yaml_merge_sources(
    value: &serde_yaml_ng::Value,
    depth: usize,
) -> Result<Vec<Vec<(String, crate::json::Json)>>, String> {
    match value {
        serde_yaml_ng::Value::Mapping(map) => Ok(vec![yaml_mapping_depth(map, depth)?]),
        serde_yaml_ng::Value::Sequence(items) => items
            .iter()
            .map(|item| match item {
                serde_yaml_ng::Value::Mapping(map) => yaml_mapping_depth(map, depth + 1),
                _ => Err("failed to convert yaml to json: merge value is not a mapping".to_owned()),
            })
            .collect(),
        _ => Err("failed to convert yaml to json: merge value is not a mapping".to_owned()),
    }
}

/// Conversion depth bound: `serde_yaml_ng` hands back an expanded tree, and walking it recursively past this depth overflows the stack before the JSON parser's own depth-32 refusal can fire.
const MAX_CONFIG_CONVERT_DEPTH: usize = 64;

#[allow(clippy::cast_precision_loss)]
fn yaml_json(value: &serde_yaml_ng::Value) -> Result<crate::json::Json, String> {
    yaml_json_depth(value, 0)
}

#[allow(clippy::cast_precision_loss)]
fn yaml_json_depth(
    value: &serde_yaml_ng::Value,
    depth: usize,
) -> Result<crate::json::Json, String> {
    use crate::json::Json;
    if depth > MAX_CONFIG_CONVERT_DEPTH {
        return Err("failed to convert yaml to json: nesting too deep".to_owned());
    }
    Ok(match value {
        serde_yaml_ng::Value::Null => Json::Null,
        serde_yaml_ng::Value::Bool(value) => Json::Bool(*value),
        serde_yaml_ng::Value::Number(number) => {
            let number = number
                .as_i64()
                .map(|value| value as f64)
                .or_else(|| number.as_u64().map(|value| value as f64))
                .or_else(|| number.as_f64())
                .filter(|value| value.is_finite())
                .ok_or_else(|| {
                    format!("failed to convert yaml to json: unsupported number {number:?}")
                })?;
            Json::Num(number)
        }
        serde_yaml_ng::Value::String(value) => Json::Str(value.clone()),
        serde_yaml_ng::Value::Sequence(items) => Json::Arr(
            items
                .iter()
                .map(|item| yaml_json_depth(item, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        serde_yaml_ng::Value::Mapping(map) => Json::Obj(yaml_mapping_depth(map, depth)?),
        serde_yaml_ng::Value::Tagged(tagged) => yaml_json_depth(&tagged.value, depth + 1)?,
    })
}

#[allow(clippy::cast_precision_loss)]
fn toml_json(value: &toml::Value) -> Result<crate::json::Json, String> {
    toml_json_depth(value, 0)
}

#[allow(clippy::cast_precision_loss)]
fn toml_json_depth(value: &toml::Value, depth: usize) -> Result<crate::json::Json, String> {
    use crate::json::Json;
    if depth > MAX_CONFIG_CONVERT_DEPTH {
        return Err("failed to convert toml to map: nesting too deep".to_owned());
    }
    Ok(match value {
        toml::Value::String(value) => Json::Str(value.clone()),
        toml::Value::Integer(value) => Json::Num(*value as f64),
        toml::Value::Float(value) if value.is_finite() => Json::Num(*value),
        toml::Value::Float(value) => {
            return Err(format!(
                "failed to convert toml to map: unsupported number {value}"
            ));
        }
        toml::Value::Boolean(value) => Json::Bool(*value),
        toml::Value::Datetime(value) => Json::Str(value.to_string()),
        toml::Value::Array(items) => Json::Arr(
            items
                .iter()
                .map(|item| toml_json_depth(item, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        toml::Value::Table(table) => Json::Obj(
            table
                .iter()
                .map(|(key, value)| Ok((key.clone(), toml_json_depth(value, depth + 1)?)))
                .collect::<Result<_, String>>()?,
        ),
    })
}

fn serve_source(label: &str, bytes: &[u8], format: SourceFormat, expand_env: bool) -> ! {
    if let SourceFormat::Protobuf = format {
        proxy::serve_protobuf(label, bytes, test_only());
    }
    let body = config_text(bytes, format)
        .unwrap_or_else(|error| proxy::exit(&format!("bad config {label}: {error}")));
    proxy::serve_json(label, &body, test_only(), expand_env)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn non_utf8_argv_is_an_error_not_a_panic() {
        use std::os::unix::ffi::OsStringExt;
        let args = vec![
            std::ffi::OsString::from_vec(b"run".to_vec()),
            std::ffi::OsString::from_vec(vec![0xff]),
        ];
        assert!(crate::argv_strings(args.into_iter()).is_err());
    }

    #[test]
    fn deeply_nested_yaml_is_refused_instead_of_overflowing() {
        // 200 levels of flow nesting: the conversion depth bound must refuse it (the JSON parser's own limit would only fire after conversion recursed the whole tree).
        let mut doc = String::from("a: ");
        for _ in 0..200 {
            doc.push('[');
        }
        doc.push('1');
        for _ in 0..200 {
            doc.push(']');
        }
        let result = crate::config_text(doc.as_bytes(), crate::SourceFormat::Yaml);
        assert!(
            result.is_err(),
            "deep YAML nesting must be refused: {result:?}"
        );
    }

    #[test]
    fn a_jsonc_source_named_json_keeps_its_comments() {
        assert!(matches!(
            crate::source_format(Some("json"), "https://example/config.jsonc?v=1"),
            crate::SourceFormat::Jsonc
        ));
        assert!(matches!(
            crate::source_format(Some("json"), "https://example/config.json"),
            crate::SourceFormat::Json
        ));
    }

    #[test]
    fn a_json5_source_is_the_permissive_reader() {
        assert!(matches!(
            crate::source_format(None, "config.json5"),
            crate::SourceFormat::Json5
        ));
        assert!(matches!(
            crate::source_format(Some("json5"), "config.any"),
            crate::SourceFormat::Json5
        ));
        assert!(matches!(
            crate::source_format(Some("json"), "config.json5"),
            crate::SourceFormat::Json5
        ));
    }

    #[test]
    fn a_json5_source_does_not_add_unquoted_keys_or_single_quotes() {
        let unquoted = crate::config_text(b"{a: 1}", crate::SourceFormat::Json5).expect("jsonc");
        assert!(crate::json::parse(&unquoted).is_err());
        let single = crate::config_text(b"{'a': 1}", crate::SourceFormat::Json5).expect("jsonc");
        assert!(crate::json::parse(&single).is_err());
    }

    #[test]
    fn the_json_family_accepts_the_reference_comment_dialect() {
        let text = "# python\n{\"a\": 1, // java\n /* block */}";
        for format in [
            crate::SourceFormat::Json,
            crate::SourceFormat::Jsonc,
            crate::SourceFormat::Json5,
        ] {
            let body = crate::config_text(text.as_bytes(), format).expect("json");
            let root = crate::json::parse(&body).expect("json");
            assert_eq!(root.get("a").and_then(crate::json::Json::as_u32), Some(1));
        }
    }

    #[test]
    fn a_local_path_keeps_query_like_text_in_its_extension() {
        assert!(matches!(
            crate::source_format(Some("json"), "config#blue.jsonc"),
            crate::SourceFormat::Jsonc
        ));
        assert!(matches!(
            crate::source_format(None, "site#blue.yaml"),
            crate::SourceFormat::Yaml
        ));
        assert!(matches!(
            crate::source_format(None, "site?blue.yaml"),
            crate::SourceFormat::Yaml
        ));
        #[cfg(unix)]
        assert!(matches!(
            crate::source_format(None, "sock:local.yaml"),
            crate::SourceFormat::Yaml
        ));
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_socket_target_keeps_its_format() {
        assert!(matches!(
            crate::source_format(None, r"sock:C:\config\server.sock:/config.yaml?rev=2"),
            crate::SourceFormat::Yaml
        ));
    }

    #[test]
    fn a_queried_socket_target_keeps_its_format() {
        for source in [
            "sock:/tmp/config.sock:/config.yaml?rev=2",
            "/tmp/config.sock:/config.yaml?rev=2",
            "@ferrox/config.sock:/config.yaml?rev=2",
            "http+unix:///tmp/config.sock:/config.yaml?rev=2",
            "/tmp/config.sock:/config.yaml#rev",
        ] {
            assert!(
                matches!(
                    crate::source_format(None, source),
                    crate::SourceFormat::Yaml
                ),
                "{source}"
            );
        }
    }

    #[test]
    fn an_overlay_root_must_be_an_object() {
        assert!(crate::require_object(crate::json::Json::Arr(Vec::new())).is_err());
        assert!(crate::require_object(crate::json::Json::Obj(Vec::new())).is_ok());
    }

    #[test]
    fn a_windows_drive_path_is_not_a_socket_target() {
        assert_eq!(crate::remote_source("C:/config.json"), None);
        assert_eq!(crate::remote_source("C:\\config.json"), None);
    }

    #[test]
    fn a_source_label_redacts_userinfo() {
        assert_eq!(
            crate::redact_source("https://user:secret@example.com/config.json?x=1"),
            "https://***@example.com/config.json?x=1"
        );
        assert_eq!(
            crate::redact_source("https://example.com/config.json"),
            "https://example.com/config.json"
        );
        let error =
            crate::read_source("http+unix://user:secret@example.com/config.json").unwrap_err();
        assert!(!error.contains("secret"), "{error}");
    }

    #[test]
    fn a_relative_redirect_keeps_credentials_and_replaces_the_query() {
        let base =
            crate::conn::HttpUrl::parse("http://user:pass@example.com/a/b?x=1").expect("URL");
        assert_eq!(
            crate::redirect_location(&base, "?rev=2").expect("joined"),
            "http://user:pass@example.com/a/b?rev=2"
        );
        assert_eq!(
            crate::redirect_location(&base, "next").expect("joined"),
            "http://user:pass@example.com/a/next"
        );
        assert_eq!(
            crate::redirect_location(&base, "../stable/./config.json").expect("joined"),
            "http://user:pass@example.com/stable/config.json"
        );
        assert_eq!(
            crate::redirect_location(&base, "/a/../b?rev=3").expect("joined"),
            "http://user:pass@example.com/b?rev=3"
        );
        assert_eq!(
            crate::redirect_location(&base, "/a//b/../c").expect("joined"),
            "http://user:pass@example.com/a//c"
        );
        assert_eq!(
            crate::redirect_location(&base, "/a/.").expect("joined"),
            "http://user:pass@example.com/a/"
        );
        assert_eq!(
            crate::redirect_location(&base, "//other.example/x").expect("joined"),
            "http://other.example/x"
        );
    }

    #[test]
    fn a_redirect_cannot_downgrade_or_land_on_a_local_address() {
        let secure = crate::conn::HttpUrl::parse("https://user:pass@example.com/a/b").expect("URL");
        let downgrade = crate::redirect_location(&secure, "http://cdn.example/x")
            .expect_err("https to http is refused");
        assert!(downgrade.contains("HTTPS-to-HTTP"), "{downgrade}");
        let local = crate::redirect_location(&secure, "https://127.0.0.1:2379/x")
            .expect_err("a cross-origin local target is refused");
        assert!(local.contains("local address"), "{local}");
        let plain = crate::conn::HttpUrl::parse("http://127.0.0.1:9000/a/b").expect("URL");
        assert_eq!(
            crate::redirect_location(&plain, "/next").expect("same authority joins"),
            "http://127.0.0.1:9000/next",
            "a relative redirect on an explicitly local source still joins"
        );
        let stolen = crate::redirect_location(&plain, "//169.254.169.254/latest")
            .expect_err("a scheme-relative local target is refused");
        assert!(stolen.contains("local address"), "{stolen}");
    }

    #[test]
    fn early_hints_are_skipped_before_the_config_response() {
        let raw = b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mut stream = std::io::Cursor::new(raw.to_vec());
        let (status, _, body) = crate::read_final_http_head(&mut stream).expect("final head");
        assert_eq!((status, body.as_slice()), (200, &b"{}"[..]));
    }

    #[test]
    fn a_protocol_switch_is_not_a_config_response() {
        let raw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        let mut stream = std::io::Cursor::new(raw.to_vec());
        assert!(crate::read_final_http_head(&mut stream).is_err());
    }

    #[test]
    fn yaml_integer_keys_become_object_names() {
        let text = "policy:\n  levels:\n    0:\n      handshake: 1\n";
        let json = crate::config_text(text.as_bytes(), crate::SourceFormat::Yaml).expect("yaml");
        let root = crate::json::parse(&json).expect("json");
        assert!(
            root.get("policy")
                .and_then(|policy| policy.get("levels"))
                .and_then(|levels| levels.get("0"))
                .is_some()
        );
    }

    #[test]
    fn a_quoted_merge_key_stays_data() {
        let text = "env:\n  \"<<\": literal\n";
        let json = crate::config_text(text.as_bytes(), crate::SourceFormat::Yaml).expect("yaml");
        let root = crate::json::parse(&json).expect("json");
        assert_eq!(
            root.get("env")
                .and_then(|env| env.get("<<"))
                .and_then(crate::json::Json::as_str),
            Some("literal")
        );
    }

    #[test]
    fn a_chunked_body_waits_for_its_trailer_terminator() {
        let mut incomplete = std::io::Cursor::new(b"1\r\na\r\n0\r\n".to_vec());
        assert!(crate::read_chunked(&mut incomplete, Vec::new()).is_err());
        let mut complete = std::io::Cursor::new(b"1\r\na\r\n0\r\nX: y\r\n\r\n".to_vec());
        assert_eq!(
            crate::read_chunked(&mut complete, Vec::new()).expect("body"),
            b"a"
        );
    }

    #[test]
    fn an_overlong_chunk_line_is_refused_at_the_cap() {
        let mut stream = std::io::Cursor::new(vec![b'0'; 9000]);
        assert!(crate::read_chunked(&mut stream, Vec::new()).is_err());
        let mut terminated = vec![b'0'; 9000];
        terminated.extend_from_slice(b"\r\n");
        let mut stream = std::io::Cursor::new(terminated);
        assert!(crate::read_chunked(&mut stream, Vec::new()).is_err());
    }

    #[test]
    fn a_concatenated_gzip_body_is_read_to_the_end() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;

        let mut gzip = Vec::new();
        for part in [&b"{\"a\":"[..], &b"1}"[..]] {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(part).expect("gzip");
            gzip.extend(encoder.finish().expect("gzip"));
        }
        let headers = vec![("content-encoding".to_owned(), "gzip".to_owned())];
        let mut stream = std::io::Cursor::new(gzip);
        assert_eq!(
            crate::read_http_body(&mut stream, Vec::new(), &headers).expect("body"),
            br#"{"a":1}"#
        );
    }

    #[test]
    fn a_declared_body_larger_than_the_cap_is_refused_before_a_read() {
        struct Unread;
        impl std::io::Read for Unread {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("read past the cap");
            }
        }
        impl std::io::Write for Unread {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let headers = vec![(
            "content-length".to_owned(),
            (crate::MAX_CONFIG_BYTES + 1).to_string(),
        )];
        assert!(crate::read_http_body(&mut Unread, Vec::new(), &headers).is_err());
    }

    #[test]
    fn a_timed_stream_stops_at_the_deadline() {
        struct Ready;
        impl std::io::Read for Ready {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf[0] = 0;
                Ok(1)
            }
        }
        impl std::io::Write for Ready {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl crate::DeadlineIo for Ready {
            fn set_read_timeout(
                &self,
                _timeout: Option<std::time::Duration>,
            ) -> std::io::Result<()> {
                Ok(())
            }
            fn set_write_timeout(
                &self,
                _timeout: Option<std::time::Duration>,
            ) -> std::io::Result<()> {
                Ok(())
            }
        }
        let future = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut timed = crate::Timed::new(Ready, future).expect("arms a future deadline");
        assert_eq!(
            std::io::Read::read(&mut timed, &mut [0u8; 1]).expect("before the deadline"),
            1
        );
        timed.deadline = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("a past instant");
        let error = std::io::Read::read(&mut timed, &mut [0u8; 1]).expect_err("deadline");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            crate::Timed::new(
                Ready,
                std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(1))
                    .expect("a past instant")
            )
            .is_err()
        );
    }

    #[test]
    fn a_failed_rearm_does_not_read_with_a_stale_timeout() {
        struct Closed {
            armed: std::cell::Cell<bool>,
        }
        impl std::io::Read for Closed {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("read after an unconfirmed rearm");
            }
        }
        impl std::io::Write for Closed {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl crate::DeadlineIo for Closed {
            fn set_read_timeout(
                &self,
                _timeout: Option<std::time::Duration>,
            ) -> std::io::Result<()> {
                if self.armed.replace(false) {
                    Ok(())
                } else {
                    Err(std::io::Error::from(std::io::ErrorKind::InvalidInput))
                }
            }
            fn set_write_timeout(
                &self,
                _timeout: Option<std::time::Duration>,
            ) -> std::io::Result<()> {
                Ok(())
            }
            fn readable_now(&self) -> std::io::Result<bool> {
                Ok(false)
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut timed = crate::Timed::new(Closed { armed: true.into() }, deadline).expect("arms");
        assert!(std::io::Read::read(&mut timed, &mut [0u8; 1]).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn a_socket_source_dials_its_path_literally() {
        use std::io::Write as _;
        use std::os::unix::net::UnixListener;

        let path =
            std::env::temp_dir().join(format!("ferrox-test-literal-{}-,0600", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind literal socket");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept literal socket");
            stream.write_all(b"ok").expect("write");
        });
        let mut stream = crate::socket_stream(
            path.to_str().expect("utf-8 socket path"),
            std::time::Duration::from_secs(1),
        )
        .expect("dials the literal path");
        let mut body = [0u8; 2];
        std::io::Read::read_exact(&mut stream, &mut body).expect("read");
        assert_eq!(&body, b"ok");
        server.join().expect("socket server");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn shadowsocks_server_password_shape() {
        let root = crate::json::parse(
            r#"{"inbounds": [{"protocol": "shadowsocks", "settings": {"method": "aes-256-gcm",
            "password": "an-example-shared-password"}}]}"#,
        )
        .expect("parses");
        let inbound = &root
            .get("inbounds")
            .expect("inbounds")
            .as_arr()
            .expect("array")[0];
        assert_eq!(
            crate::proxy::inbound_ss_password(inbound),
            "an-example-shared-password"
        );
    }

    #[test]
    fn brief_link_checks() {
        let link = ferrox_core::vless::VlessLink::parse(
            "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@192.0.2.1:443?security=reality&encryption=none&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&host=%2Ftest-path&headerType=none&fp=firefox&type=tcp&flow=xtls-rprx-vision&sni=example.com&sid=a8#x",
        )
        .expect("parses");
        assert!(link.is_first_method());
    }

    #[test]
    fn both_out_of_band_consents_parse_in_either_order() {
        let mk = |args: [&str; 3]| {
            let mut it = args.iter().map(|s| (*s).to_owned());
            crate::link_and_opt_in(&mut it)
        };
        // A bare link carries neither consent.
        let (_, opt) = crate::link_and_opt_in(&mut ["vless://x".to_owned()].into_iter());
        assert!(!opt.unsafe_fingerprint() && !opt.plaintext_to_public());
        // Both flags flip their own consent and leave the other off, before or after the link.
        for (a, b) in [
            ("--allow-unsafe-fp", "--allow-plaintext-public"),
            ("--allow-plaintext-public", "--allow-unsafe-fp"),
        ] {
            let (link, opt) = mk(["vless://x", a, b]);
            assert_eq!(link, "vless://x");
            assert!(opt.unsafe_fingerprint() && opt.plaintext_to_public());
        }
    }

    #[test]
    fn map_header_parses_valid_lines_and_rejects_malformed_ones() {
        let header =
            crate::map_header("7f123000-7f125000 r-xp 00000000 08:01 1234 /usr/lib/lib demo.so")
                .expect("valid header");
        assert_eq!(header.range, (0x7f12_3000, 0x7f12_5000));
        assert_eq!(header.perms, "r-xp");
        assert_eq!(header.inode, 1234);
        assert_eq!(header.path, "/usr/lib/lib demo.so");
        assert_eq!(
            crate::map_header("7f123000-7f125000 r-xp 00000000 08:01 1234")
                .expect("anonymous header")
                .path,
            ""
        );
        for line in [
            "7f125000-7f123000 r-xp 00000000 08:01 1234 /usr/bin/demo",
            "7f123000-zzzz r-xp 00000000 08:01 1234 /usr/bin/demo",
            "7f123000-7f125000 r-x 00000000 08:01 1234 /usr/bin/demo",
            "7f123000-7f125000 r-xq 00000000 08:01 1234 /usr/bin/demo",
            "7f123000-7f125000 1-xp 00000000 08:01 1234 /usr/bin/demo",
            "7f123000-7f125000 r-xp nope 08:01 1234 /usr/bin/demo",
            "7f123000-7f125000 r-xp 00000000 0801 1234 /usr/bin/demo",
            "7f123000-7f125000 r-xp 00000000 08:01 nope /usr/bin/demo",
            "not a map line",
        ] {
            assert!(crate::map_header(line).is_none(), "{line}");
        }
    }

    #[test]
    fn trim_cold_pages_never_selects_invalid_ranges() {
        let smaps = concat!(
            "00400000-00401000 r-xp 00000000 08:01 101 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00401000-00402000 r--p 00001000 08:01 101 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00500000-00501000 r-xp 00000000 08:01 102 libfoo.so\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00501000-00502000 r-xp 00000000 08:01 103 /usr/lib/libfoo.so (deleted)\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00502000-00503000 r-xp 00000000 08:01 104\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00503000-00504000 rw-p 00000000 08:01 105 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00504000-00505000 -w-p 00000000 08:01 106 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00505000-00506000 r-xp 00000000 08:01 107 /usr/bin/demo\n",
            "Private_Dirty: 4 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00506000-00507000 r-xp 00000000 08:01 108 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 4 kB\n",
            "00507000-00508000 r-xp 00000000 08:01 109 /usr/bin/demo\n",
            "Shared_Dirty: 0 kB\n",
            "00508000-00509000 r-xp 00000000 08:01 110 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "00509000-0050a000 r-xp 00000000 08:01 111 /usr/bin/demo\n",
            "Private_Dirty: nope kB\n",
            "Shared_Dirty: 0 kB\n",
            "0050a000-0050b000 r-xs 00000000 08:01 112 /usr/lib/libshared.so\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "0050b000-0050c000 r-xp 00000000 00:00 0 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "0050c001-0050d000 r-xp 00000000 08:01 113 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "0050d000-0050e001 r-xp 00000000 08:01 114 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "0050e000-0050f000 r-xp 00000000 08:01 115 [vdso]\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
            "00600000-00601000 r-xp 00000000 08:01 116 /usr/bin/demo\n",
            "Private_Dirty: 0 kB\n",
            "Shared_Dirty: 0 kB\n",
        );
        assert_eq!(
            crate::clean_cold_ranges(smaps, 4096),
            vec![
                (0x0040_0000, 0x0040_1000),
                (0x0040_1000, 0x0040_2000),
                (0x0060_0000, 0x0060_1000),
            ]
        );
        assert_eq!(crate::clean_cold_ranges(smaps, 0), Vec::new());
    }

    #[test]
    fn readonly_file_ranges_rejects_unsafe_map_targets() {
        let maps = concat!(
            "00400000-00401000 r-xp 00000000 08:01 101 /usr/bin/demo\n",
            "00401000-00402000 r--p 00001000 08:01 101 /usr/lib/lib data.so\n",
            "00402000-00403000 rw-p 00000000 08:01 102 /usr/bin/demo\n",
            "00403000-00404000 r--p 00000000 08:01 103 librelative.so\n",
            "00404000-00405000 r--p 00000000 08:01 104 /usr/lib/gone.so (deleted)\n",
            "00405000-00406000 r--s 00000000 08:01 105 /usr/lib/shared.so\n",
            "00406000-00407000 r--p 00000000 08:01 106\n",
            "00407001-00408000 r--p 00000000 08:01 107 /usr/bin/demo\n",
        );
        assert_eq!(
            crate::readonly_file_ranges(maps, 4096),
            vec![(0x0040_0000, 0x0040_1000), (0x0040_1000, 0x0040_2000),]
        );
    }

    /// The window reaches across the crate boundary: what an app test allocates is counted by core's allocator, so a count taken here measures the app.
    #[test]
    fn a_count_taken_here_sees_what_the_app_allocates() {
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            let buffer = vec![0u8; 64];
            std::hint::black_box(&buffer);
        });
        assert_eq!(
            (counts.allocs, counts.bytes, counts.zeroed),
            (1, 64, 1),
            "this test binary is not running on the allocator whose window `measure` opens"
        );
    }
}
