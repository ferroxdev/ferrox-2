#![allow(
    clippy::assigning_clones,
    clippy::borrow_as_ptr,
    clippy::chunks_exact_to_as_chunks,
    clippy::match_same_arms,
    clippy::similar_names,
    clippy::struct_excessive_bools,
    clippy::too_many_lines
)]

mod args;
mod config;
mod credentials;
mod lane;
mod links;
mod locations;
mod opera_catalogue;
mod paths;
mod probe;
mod proxy;

use std::fs::File;
use std::io::{IsTerminal as _, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::exit;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use args::{Action, Options, Outbound};
use config::{FoxyAccount, Ports, fronts, port_of};
use paths::{Paths, read_trim, read_trim_checked};

#[cfg(unix)]
fn drop_sudo() {
    if unsafe { libc::geteuid() } != 0
        || std::env::var("FERROX_SUDO_DROPPED").is_ok_and(|value| value == "1")
    {
        return;
    }
    let Some(user) = std::env::var("SUDO_USER")
        .ok()
        .filter(|user| user != "root")
    else {
        return;
    };
    let Some(home) = paths::sudo_home() else {
        args::die(&format!(
            "cannot resolve the home of {user}; nothing was started."
        ));
    };
    let Ok(exe) = std::env::current_exe() else {
        args::die("cannot find this executable to drop sudo; nothing was started.");
    };
    let path = format!(
        "{}:{}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin",
        std::env::var("PATH").unwrap_or_default(),
        home.display()
    );
    let mut command = std::process::Command::new(paths::sudo_binary());
    command.args(["-u", &user, "-H"]);
    if std::env::var_os("FOXY_PASS").is_some_and(|value| !value.is_empty()) {
        command.arg("--preserve-env=FOXY_PASS");
    }
    command
        .args(["env", "FERROX_SUDO_DROPPED=1"])
        .arg(format!("PATH={path}"));
    for (name, value) in std::env::vars_os() {
        let label = name.to_string_lossy();
        let keep = label == "FOXY_CREDENTIALS"
            || label == "FOXY_EMAIL"
            || label == "XDG_CONFIG_HOME"
            || label == "XDG_STATE_HOME"
            || (label.starts_with("FERROX_") && label != "FERROX_SUDO_DROPPED");
        if keep {
            let mut pair = name;
            pair.push("=");
            pair.push(value);
            command.arg(pair);
        }
    }
    let status = command.arg(exe).args(std::env::args_os().skip(1)).status();
    match status {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => args::die(&format!(
            "cannot drop sudo to {user}: {error}; nothing was started."
        )),
    }
}

#[cfg(not(unix))]
fn drop_sudo() {}

fn print_opera_catalogue(countries: bool, proxies: bool) {
    if countries {
        println!("exit regions from the Opera catalogue: EU, AM, AS");
        println!("  EU  Europe (default)");
        println!("  AM  Americas (us, ca, mx, br, ar, cl, co)");
        println!("  AS  Asia (jp, sg, hk, kr, in, au, nz, ...)");
        println!("use --country CC to pick one; the offline list needs no connection.");
    }
    if proxies {
        println!("Opera proxy endpoints (offline fallback list):");
        for (cc, _, name, addr, port) in opera_catalogue::FALLBACK_SERVERS {
            println!(
                "  {cc:<2} {name:<22} {}:{port}",
                opera_catalogue::ipv4(*addr)
            );
        }
    }
}

fn effective_front_list(options: &Options) -> String {
    config::effective_fronts(options).join(",")
}

fn fetch_freeproxy(options: &Options) -> i32 {
    let bin = lane::require_bin();
    let url = if options.opera.fetch_freeproxy_url.is_empty() {
        "https://advanced.name/freeproxy"
    } else {
        &options.opera.fetch_freeproxy_url
    };
    let timeout = if options.opera.timeout.is_empty() {
        "30"
    } else {
        &options.opera.timeout
    };
    match std::process::Command::new(bin)
        .args([
            "opera-freeproxy",
            url,
            &options.opera.fetch_freeproxy_out,
            timeout,
        ])
        .status()
    {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => {
            eprintln!("ferrox-cli: cannot run the free proxy fetcher: {error}");
            1
        }
    }
}

fn main() {
    drop_sudo();
    let mut options = args::parse();
    if options.vpn && matches!(options.action, Action::Up | Action::Serve) {
        args::require_vpn_admin();
    }
    let mut paths = Paths::new(options.instance.as_deref());
    let code = match options.action {
        Action::Up => up(&mut options, &mut paths, false),
        Action::Serve => up(&mut options, &mut paths, true),
        Action::Down => down(&options, &mut paths),
        Action::Status => status(&mut options, &mut paths),
        Action::Exit => exit_command(&mut options, &mut paths),
        Action::Ports => {
            ports(&mut options, &mut paths);
            0
        }
        Action::Tun => {
            tun();
            0
        }
        Action::Login => {
            if let Err(error) = reconcile(&paths) {
                eprintln!("ferrox-cli: {error}");
            }
            credentials::login(&options, &paths).unwrap_or_else(|error| args::die(&error));
            0
        }
        Action::Logout => logout(&paths),
        Action::Locations => {
            locations::list(&options, &paths, &options.loc_filter, options.ping)
                .unwrap_or_else(|error| args::die(&error));
            0
        }
        Action::Location => {
            locations::remember(&options, &paths, &options.loc_country, &options.loc_city)
                .unwrap_or_else(|error| args::die(&error));
            0
        }
        Action::Version => version(&paths),
        Action::Supervise => supervise(&options, &paths),
        Action::OperaCatalogue => {
            print_opera_catalogue(options.opera.list_countries, options.opera.list_proxies);
            0
        }
        Action::FetchFreeproxy => fetch_freeproxy(&options),
    };
    exit(code);
}

fn reconcile(paths: &Paths) -> Result<(), String> {
    if !paths.proxy_state.exists() {
        return Ok(());
    }
    // Serialize with `up`/`down` before reading liveness and clearing the proxy.
    let _lifecycle = lane::lock(paths)?;
    if !lane::running(paths) {
        proxy::clear(paths)?;
    }
    Ok(())
}

fn choose_carrier(options: &Options) -> String {
    if options.outbound != Some(Outbound::Foxy)
        || options.carrier_set
        || !std::io::stdin().is_terminal()
    {
        return options.carrier.clone();
    }
    println!("carrier: where the lane sends its flows (name --carrier to skip this):");
    println!("  1) auto  h2, then h1, then h3 — the fastest that answers (default)");
    println!("  2) h2    HTTPS/2 on a session reused across flows");
    println!("  3) h1    one TLS connection per flow");
    println!("  4) h3    QUIC; also carries UDP. Falls back to h2, then h1");
    print!("carrier [auto]: ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().read_line(&mut answer);
    match answer.trim().to_lowercase().as_str() {
        "" | "1" | "auto" => "auto".to_owned(),
        "2" | "h2" => "h2".to_owned(),
        "3" | "h1" => "h1".to_owned(),
        "4" | "h3" => "h3".to_owned(),
        other => {
            println!("carrier: '{other}' is not one of the four; using auto.");
            "auto".to_owned()
        }
    }
}

fn duplicate_fronts(list: &str, ports: Ports) {
    let mut seen: Vec<u16> = Vec::new();
    for front in fronts(list) {
        let port = port_of(&front, ports);
        if seen.contains(&port) {
            args::die(&format!(
                "two fronts cannot share port {port}; nothing was started."
            ));
        }
        seen.push(port);
    }
}

fn ensure_config(options: &Options) {
    if options.outbound == Some(Outbound::Config) && !Path::new(&options.config_file).is_file() {
        args::die(&format!("no such config: {}", options.config_file));
    }
}

fn adopt_lane_config(options: &Options, paths: &mut Paths) {
    if options.outbound == Some(Outbound::Config) && !options.config_file.is_empty() {
        let path = Path::new(&options.config_file);
        paths.cfg = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    } else {
        lane::adopt_config(paths);
    }
}

fn load_saved_fronts(options: &mut Options, paths: &Paths) {
    if !paths.cfg.is_file() {
        return;
    }
    let path = paths.cfg.to_string_lossy();
    if let Ok(saved) = config::config_fronts(
        &path,
        options.vpn_proxy,
        options.fronts_set,
        options.fronts.as_str(),
    ) {
        options.fronts = saved;
    }
}

fn duplicate_set_ports(options: &Options) -> Option<String> {
    let listed = config::effective_fronts(options);
    let mut seen: Vec<(u16, &str)> = Vec::new();
    for (name, port, set) in [
        ("socks", options.socks, options.socks_set),
        ("http", options.http, options.http_set),
        ("mixed", options.mixed, options.mixed_set),
    ] {
        if !set || !listed.iter().any(|front| front == name) {
            continue;
        }
        if let Some((_, other)) = seen.iter().find(|(taken, _)| *taken == port) {
            return Some(format!(
                "two fronts cannot share port {port} ({other} and {name}); nothing was started."
            ));
        }
        seen.push((port, name));
    }
    None
}

fn reject_duplicate_ports(options: &Options) {
    if options.outbound == Some(Outbound::Config) {
        return;
    }
    if let Some(message) = duplicate_set_ports(options) {
        args::die(&message);
    }
}

fn reject_empty_fronts(options: &Options) -> Result<(), String> {
    if options.outbound != Some(Outbound::Config)
        && config::effective_fronts(options).is_empty()
        && !options.vpn
    {
        return Err(
            "--fronts names no front; give socks, http, mixed, a combination, or --vpn; nothing was started.".to_owned(),
        );
    }
    Ok(())
}

fn prepare(options: &mut Options, paths: &mut Paths) -> (Ports, bool) {
    let user_config = options.outbound == Some(Outbound::Config);
    if user_config {
        ensure_config(options);
        // Canonicalize once for the front/tun probes below: the private-read path refuses symlinks (O_NOFOLLOW), so a symlinked user config must be resolved before those reads, not after.
        let canonical = std::fs::canonicalize(&options.config_file)
            .unwrap_or_else(|_| PathBuf::from(&options.config_file));
        let canonical_text = canonical.to_string_lossy().into_owned();
        if options.vpn
            && !config::config_has_tun(&canonical_text).unwrap_or_else(|error| args::die(&error))
        {
            args::die(
                "--vpn adds a TUN inbound to a generated config; this --config has none. Add a `tun` inbound to it, or drop --config and let the launcher generate one; nothing was started.",
            );
        }
        let list = config::config_fronts(
            &canonical_text,
            options.vpn_proxy,
            options.fronts_set,
            &options.fronts,
        )
        .unwrap_or_else(|error| args::die(&error));
        options.fronts = list;
        paths.cfg = canonical;
        options.socks_set = false;
        options.http_set = false;
        options.mixed_set = false;
        let ports =
            config::plan_ports(options, paths, false).unwrap_or_else(|error| args::die(&error));
        duplicate_fronts(&effective_front_list(options), ports);
        (ports, true)
    } else {
        let ports =
            config::plan_ports(options, paths, true).unwrap_or_else(|error| args::die(&error));
        duplicate_fronts(&effective_front_list(options), ports);
        (ports, false)
    }
}

fn foxy_account(options: &mut Options, paths: &Paths) -> FoxyAccount {
    config::load_foxy_location(options, paths);
    credentials::resolve(options, paths).unwrap_or_else(|error| args::die(&error))
}

fn user_config_at_default(paths: &Paths) -> bool {
    paths.cfg.exists()
        && lane::user_config(paths).is_some_and(|cfg| {
            std::fs::canonicalize(&cfg).ok() == std::fs::canonicalize(&paths.cfg).ok()
        })
}

fn validate_plan(
    options: &Options,
    paths: &Paths,
    account: Option<&FoxyAccount>,
) -> Result<(), String> {
    // `lane_plan` consumes the empty `--upstream` slot to reserve the hidden WARP front, so validation runs on a copy: the write must plan again and still emit the hop it tells the carrier to dial.
    let mut planned = options.clone();
    config::lane_plan(&mut planned, paths)?;
    if user_config_at_default(paths) {
        return Err(format!(
            "{} is a user config started with --config; refusing to overwrite it. Pass --config again or remove the file.",
            paths.cfg.display()
        ));
    }
    config::build_outbound(&planned, paths, account)?;
    Ok(())
}

fn write_lane_config(
    options: &mut Options,
    paths: &Paths,
    ports: Ports,
    account: Option<&FoxyAccount>,
) -> Result<Option<u16>, String> {
    if options.outbound == Some(Outbound::Config) {
        lane::remember_user_config(paths)?;
        return Ok(None);
    }
    if user_config_at_default(paths) {
        return Err(format!(
            "{} is a user config started with --config; refusing to overwrite it. Pass --config again or remove the file.",
            paths.cfg.display()
        ));
    }
    let generated = config::lane_plan(options, paths)?;
    let outbound = config::build_outbound(options, paths, account)?;
    let vpn = options.vpn.then(|| config::Vpn::from_options(options));
    config::write_config(
        &paths.cfg,
        &outbound,
        &options.fronts,
        ports,
        vpn.as_ref(),
        Some(&generated),
    )?;
    lane::forget_user_config(paths);
    if options.outbound == Some(Outbound::Foxy) {
        config::save_foxy_location(options, paths)?;
    } else if options.outbound == Some(Outbound::Psiphon) {
        config::save_psiphon_location(options, paths)?;
    } else if options.outbound == Some(Outbound::Veepn) {
        config::save_veepn_location(options, paths)?;
    } else if options.outbound == Some(Outbound::Opera) {
        config::save_opera_location(options, paths)?;
    }
    Ok(generated.hidden_socks)
}

fn warp_identity_needed(options: &Options) -> bool {
    options.outbound == Some(Outbound::Warp)
        || (options.warp && options.upstream.is_empty())
        || options.udp_via == "warp"
}

#[cfg(unix)]
fn prepare_warp_identity(
    warp_used: bool,
    options: &Options,
    paths: &Paths,
    bin: &Path,
) -> Result<(), String> {
    if !options.vpn || !warp_used || unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }
    let identity = config::warp_identity_path(options, paths);
    let output = Command::new(bin)
        .arg("warp-register")
        .arg("--mode")
        .arg(&options.warp_mode)
        .arg("-o")
        .arg(&identity)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| {
            format!("cannot prepare the WARP identity: {error}; nothing was started.")
        })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail: Vec<&str> = stderr.lines().rev().take(4).collect();
    Err(format!(
        "the WARP identity at {} was not prepared as the invoking user: {}",
        identity.display(),
        tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
    ))
}

#[cfg(not(unix))]
fn prepare_warp_identity(
    _warp_used: bool,
    options: &Options,
    _paths: &Paths,
    _bin: &Path,
) -> Result<(), String> {
    let _ = options;
    Ok(())
}

fn up(options: &mut Options, paths: &mut Paths, serve: bool) -> i32 {
    let code = up_once(options, paths, serve);
    if code == 3
        && options.outbound == Some(Outbound::Foxy)
        && !options.warp
        && options.upstream.is_empty()
        && read_tail(&paths.log, 64 * 1024)
            .text
            .contains("the account plane answered 451")
    {
        println!("the account plane answered 451 from this region: retrying once through WARP.");
        options.warp = true;
        return up_once(options, paths, serve);
    }
    code
}

fn up_once(options: &mut Options, paths: &mut Paths, serve: bool) -> i32 {
    if let Err(error) = reconcile(paths) {
        eprintln!("ferrox-cli: {error}");
        return 1;
    }
    ensure_config(options);
    match options.outbound {
        Some(Outbound::Psiphon) => config::load_psiphon_location(options, paths),
        Some(Outbound::Veepn) => config::load_veepn_location(options, paths),
        Some(Outbound::Opera) => config::load_opera_location(options, paths),
        _ => {}
    }
    reject_duplicate_ports(options);
    reject_empty_fronts(options).unwrap_or_else(|error| args::die(&error));
    config::validate_exclusions(options).unwrap_or_else(|error| args::die(&error));
    options.carrier = choose_carrier(options);
    let lifecycle = match lane::lock(paths) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
    };
    let bin = lane::require_bin();
    let account = if options.outbound == Some(Outbound::Foxy) {
        Some(foxy_account(options, paths))
    } else {
        None
    };
    let port_reservation = match lane::port_lock(paths) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
    };
    let (ports, user_config) = prepare(options, paths);
    let list = effective_front_list(options);
    if options.vpn
        && let Err(error) = proxy::preflight(&list, ports)
    {
        eprintln!("{error}");
        return 1;
    }
    if options.warp && !options.upstream.is_empty() {
        println!(
            "--upstream names the hop, so --warp is not applied; WARP rides --udp-via warp only."
        );
    }
    let warp_used = warp_identity_needed(options);
    if let Err(error) = prepare_warp_identity(warp_used, options, paths, &bin) {
        eprintln!("ferrox-cli: {error}");
        return 1;
    }
    // Validate the new outbound before stopping a running lane: a rejected `up` leaves the traffic-carrying lane untouched. The lane plan and the user-config refusal are part of that validation (they used to run only after the stop).
    if options.outbound != Some(Outbound::Config)
        && let Err(error) = validate_plan(options, paths, account.as_ref())
    {
        eprintln!("ferrox-cli: {error}");
        return 1;
    }
    if lane::running(paths) {
        println!(
            "a lane{} is already running (pid {}); stopping it first.",
            options
                .instance
                .as_ref()
                .map_or_else(String::new, |name| format!(" '{name}'")),
            lane::pid(paths).unwrap_or_default()
        );
        if let Err(error) = proxy::clear(paths) {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
        if let Err(error) = lane::stop(paths) {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
    }
    let hidden_socks = match write_lane_config(options, paths, ports, account.as_ref()) {
        Ok(port) => port,
        Err(error) => {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
    };
    let pid = match lane::start(&bin, paths, options.debug, options.vpn) {
        Ok(pid) => pid,
        Err(error) => {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
    };
    let interrupted = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&interrupted);
    let cancel = Arc::clone(&cancelled);
    let watched = paths.clone();
    let watched_pid = pid;
    let _ = ctrlc::set_handler(move || {
        flag.store(true, Ordering::SeqCst);
        let Ok(mut cancelled) = cancel.try_lock() else {
            return;
        };
        if *cancelled {
            return;
        }
        // Only claim the cancellation once the lane is verifiably stopped: during startup this thread holds the lifecycle lock, so the stop below can fail to acquire it and leave the lane running behind a 130 exit.
        let _ = stop_and_forget_if_current(&watched, user_config, watched_pid);
        if lane::pid(&watched) != Some(watched_pid) {
            *cancelled = true;
        }
    });

    let opened = list.is_empty() || lane::wait_fronts(&list, ports, paths);
    if !opened {
        println!(
            "the lane did not open its fronts; last lines of {}:",
            paths.log.display()
        );
        tail(&paths.log, 20);
        let code = stop_with_cancellation(&cancelled, &interrupted, paths, user_config, 3);
        drop(port_reservation);
        return code;
    }
    drop(port_reservation);
    if interrupted.load(Ordering::SeqCst) {
        return stop_with_cancellation(&cancelled, &interrupted, paths, user_config, 3);
    }
    if hidden_socks.is_some_and(|port| !lane::wait_port(port)) {
        println!(
            "the lane did not open its WARP hop; last lines of {}:",
            paths.log.display()
        );
        tail(&paths.log, 20);
        return stop_with_cancellation(&cancelled, &interrupted, paths, user_config, 3);
    }
    if options.vpn && !lane::wait_tun(paths) {
        println!(
            "the lane did not bring up its TUN device; last lines of {}:",
            paths.log.display()
        );
        tail(&paths.log, 20);
        let code = stop_with_cancellation(&cancelled, &interrupted, paths, user_config, 3);
        return code;
    }
    println!(
        "lane{} up (pid {pid}), fronts:",
        options
            .instance
            .as_ref()
            .map_or_else(String::new, |name| format!(" '{name}'"))
    );
    port_map(options, ports, paths);
    if options.vpn {
        println!(
            "tun: {} engine, whole-device capture; down restores the routes.",
            options.vpn_engine
        );
    }
    if options.outbound == Some(Outbound::Foxy) {
        println!("carrier: {}", options.carrier);
    }
    let mut arm = true;
    if !list.is_empty() {
        match verify_flow(options, ports, paths) {
            Flow::Carry => {}
            Flow::Skip => {
                if options.vpn_proxy {
                    println!("not arming the system proxy; the lane keeps its own routing.");
                }
                arm = false;
            }
            Flow::Fail => {
                return stop_with_cancellation(&cancelled, &interrupted, paths, user_config, 3);
            }
        }
    }
    if interrupted.load(Ordering::SeqCst) {
        return stop_with_cancellation(&cancelled, &interrupted, paths, user_config, 3);
    }
    if options.vpn_proxy && arm {
        // Hold the cancellation lock across the arm and handoff so a Ctrl-C either owns cleanup or looks at a finished start.
        let mut state = cancelled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *state || interrupted.load(Ordering::SeqCst) {
            *state = true;
            stop_and_forget(paths, user_config);
            drop(state);
            return 130;
        }
        if let Err(error) = proxy::arm(paths, &list, ports) {
            *state = true;
            drop(state);
            eprintln!("{error}");
            stop_and_forget(paths, user_config);
            return 1;
        }
        if !serve && let Err(error) = spawn_supervisor(paths, pid, options.instance.as_deref()) {
            *state = true;
            drop(state);
            eprintln!("ferrox-cli: {error}; the lane was stopped.");
            stop_and_forget(paths, user_config);
            return 1;
        }
        if interrupted.load(Ordering::SeqCst) {
            *state = true;
            stop_and_forget(paths, user_config);
            drop(state);
            return 130;
        }
        drop(state);
        if interrupted.load(Ordering::SeqCst) {
            return stop_with_cancellation(&cancelled, &interrupted, paths, user_config, 130);
        }
    }
    println!("log:  {}", paths.log.display());
    drop(lifecycle);
    if serve {
        println!("Ctrl-C stops it.");
        while lane::running(paths) && !interrupted.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(1));
        }
        if interrupted.load(Ordering::SeqCst) {
            stop_and_forget_if_current(paths, user_config, pid);
            return 130;
        }
        println!("the lane exited; last lines of {}:", paths.log.display());
        tail(&paths.log, 15);
        return stop_and_forget_if_current(paths, user_config, pid);
    }
    println!("stop: ferrox-cli down");
    0
}

fn spawn_supervisor(paths: &Paths, pid: u32, instance: Option<&str>) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("cannot find this executable to supervise the lane: {error}"))?;
    spawn_supervisor_at(&exe, paths, pid, instance)
}

fn spawn_supervisor_at(
    exe: &Path,
    paths: &Paths,
    pid: u32,
    instance: Option<&str>,
) -> Result<(), String> {
    let mut command = std::process::Command::new(exe);
    command
        .arg("__supervise")
        .arg(pid.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(name) = instance {
        command.arg("--instance").arg(name);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(0x0800_0000);
    }
    let child = command
        .spawn()
        .map_err(|error| format!("cannot start the lane supervisor: {error}"))?;
    paths::write_private(&paths.supervisor_pid, &format!("{}\n", child.id()))
        .map_err(|error| format!("cannot record the lane supervisor: {error}"))
}

/// Claim cleanup under the cancellation lock, so a Ctrl-C and a startup failure cannot both stop the lane.
fn stop_with_cancellation(
    cancelled: &Mutex<bool>,
    interrupted: &AtomicBool,
    paths: &Paths,
    user_config: bool,
    failure: i32,
) -> i32 {
    let mut cancelled = cancelled
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *cancelled {
        return 130;
    }
    *cancelled = true;
    let interrupted = interrupted.load(Ordering::SeqCst);
    stop_and_forget(paths, user_config);
    if interrupted { 130 } else { failure }
}

fn stop_and_forget_if_current(paths: &Paths, user_config: bool, pid: u32) -> i32 {
    let Ok(_lifecycle) = lane::lock(paths) else {
        return 0;
    };
    if lane::pid(paths) != Some(pid) {
        return 0;
    }
    stop_and_forget(paths, user_config)
}

fn stop_and_forget(paths: &Paths, user_config: bool) -> i32 {
    if let Err(error) = lane::stop(paths) {
        eprintln!("ferrox-cli: {error}");
        eprintln!(
            "ferrox-cli: the lane config and supervisor files were kept so a later 'down' can retry."
        );
        return 1;
    }
    if !user_config {
        lane::forget_user_config(paths);
        let _ = std::fs::remove_file(&paths.cfg);
    }
    let restored = match proxy::clear(paths) {
        Ok(()) => true,
        Err(error) => {
            eprintln!("ferrox-cli: {error}");
            false
        }
    };
    let _ = std::fs::remove_file(&paths.supervisor_file);
    let _ = std::fs::remove_file(&paths.supervisor_pid);
    if user_config {
        println!(
            "the lane was stopped; your config is untouched and the log stays at {}.",
            paths.log.display()
        );
    } else {
        println!(
            "the lane was stopped and its config removed; the log stays at {}.",
            paths.log.display()
        );
    }
    i32::from(!restored)
}

enum Flow {
    Carry,
    Skip,
    Fail,
}

fn verify_flow(options: &Options, ports: Ports, paths: &Paths) -> Flow {
    let front = config::effective_fronts(options)
        .into_iter()
        .next()
        .unwrap_or_else(|| "socks".to_owned());
    let port = port_of(&front, ports);
    let host = front_host(paths, &front);
    // The listener opens before a slow meek dial ends; retry before calling it dead.
    let mut answer = probe::probe_front(&front, &host, port, probe::trace_timeout());
    for _ in 0..2 {
        if probe::carries_trace(&answer) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(4));
        answer = probe::probe_front(&front, &host, port, probe::trace_timeout());
    }
    if !probe::carries_trace(&answer) {
        if options.outbound == Some(Outbound::Veepn)
            && probe::probe_plain(&front, &host, port, probe::trace_timeout())
                .contains("Example Domain")
        {
            println!("exit through {front}: a plain HTTP flow answered.");
            return Flow::Carry;
        }
        if options.outbound == Some(Outbound::Config) {
            println!(
                "the custom config did not answer the probe; leaving the lane to its own routing."
            );
            return Flow::Skip;
        }
        if probe::front_listening(&host, port) {
            // A listening front alone proves nothing about the lane (it opens before/without a live upstream): retain as carrying only when plain bytes demonstrably flow, and never arm the system proxy for an unverified exit — a pinned-country Foxy exit in particular stays unverified-skip, not carry.
            let plain_carries = probe::probe_plain(&front, &host, port, probe::trace_timeout())
                .contains("Example Domain");
            let country_pinned = options.outbound == Some(Outbound::Foxy)
                && !options.country.is_empty()
                && options.country.to_uppercase() != "REC";
            if plain_carries && !country_pinned {
                println!(
                    "the {front} front is listening on {port} and carries plain HTTP, but its trace target was blocked; the lane is left running and its exit is unverified."
                );
                return Flow::Carry;
            }
            println!(
                "the {front} front is listening on {port} but no flow was verified through it; the lane is left running unverified and the system proxy is not armed."
            );
            return Flow::Skip;
        }
        println!(
            "NOT CONNECTED: the {front} front is not listening on {port}, so no flow got through it."
        );
        diagnose(options, paths);
        return Flow::Fail;
    }
    println!("exit through {front}: {}", probe::exit_line(&answer));
    let want = options.country.to_uppercase();
    let got = probe::exit_country(&answer);
    if options.outbound == Some(Outbound::Veepn) {
        let pinned = config::effective_region(options);
        if !pinned.is_empty() && got.to_lowercase() != pinned {
            println!(
                "note: the exit reads {}, not the pinned {pinned}; the plane's pool can route elsewhere, so the front is carrying the flow either way.",
                if got.is_empty() { "unreadable" } else { &got }
            );
        }
    }
    if options.outbound == Some(Outbound::Foxy) && want != "REC" && got != want {
        println!(
            "the exit reads {}, not the pinned {want}: that is either another country's edge or this machine's own address, so the lane is not carrying it.",
            if got.is_empty() { "unreadable" } else { &got }
        );
        diagnose(options, paths);
        return Flow::Fail;
    }
    Flow::Carry
}

fn psiphon_diagnosis(log: &str, via_upstream: bool, proxy_env: Option<&str>) -> Vec<String> {
    if log.contains("was not found under the asset directories") {
        return vec![
            "diagnosis: a routing rule names geosite.dat or geoip.dat and neither the executable, the asset directories, nor FERROX_ASSET_DIR carried it. Set FERROX_ASSET_DIR to a directory holding the rules, or drop that geosite/geoip rule.".to_owned(),
        ];
    }
    if log.contains("psiphon meek connect")
        && (log.contains("timed out") || log.contains("deadline"))
    {
        let mut lines = vec![
            "diagnosis: every fronted-meek carrier this lane dialled timed out. The fronts are reachable only through the CDN host that resolves, not the origin IP: check that DNS answers the fronting domain, that no environment proxy intercepts the direct dial, and that --region names a served country.".to_owned(),
        ];
        if via_upstream {
            lines.push(
                "note: --upstream names a proxy, so the dial deliberately leaves direct; the lines above name which leg timed out.".to_owned(),
            );
        } else if let Some(key) = proxy_env {
            lines.push(format!(
                "note: {key} is set. Psiphon lanes dial direct unless --upstream names a proxy; unset it for a local no-proxy test."
            ));
        }
        return lines;
    }
    if log.contains("no server accepted the tunnel") || log.contains("was not reachable") {
        return vec![
            "diagnosis: entries were found but no Psiphon server answered. That is this network reaching the server set: try another --psiphon-region, or a server-entry list captured where the lane already works.".to_owned(),
        ];
    }
    if log.contains("no usable server entries") || log.contains("server list holds no SSH entries")
    {
        return vec![
            "diagnosis: the list yielded no dialable entry. Name one with --psiphon-entries or --psiphon-server-list; the lines above name the fetch or parse failure.".to_owned(),
        ];
    }
    vec![
        "diagnosis: the Psiphon lane opened no tunnel this probe could use; the lines above are its own notices.".to_owned(),
    ]
}

fn diagnose(options: &Options, paths: &Paths) {
    let log = read_tail(&paths.log, 64 * 1024).text;
    if log.trim().is_empty() {
        println!(
            "the lane log is empty: it refused the flow without saying why. Re-run with --debug for the dial trace."
        );
        return;
    }
    println!(
        "the lane's own words, last lines of {}:",
        paths.log.display()
    );
    tail(&paths.log, 8);
    if options.outbound == Some(Outbound::Veepn) {
        println!(
            "diagnosis: the plane answered no list this lane can dial; the lines above name the region and the reason."
        );
    } else if options.outbound == Some(Outbound::Psiphon) {
        let proxy_env = [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ]
        .into_iter()
        .find(|key| std::env::var_os(key).is_some());
        for line in psiphon_diagnosis(&log, !options.upstream.is_empty(), proxy_env) {
            println!("{line}");
        }
    } else if log.contains("handshake with the edge failed") {
        println!(
            "diagnosis: TLS to the edge never completed. That is the network, not the account: chain the dial through a proxy this network does allow:"
        );
        println!("  ferrox-cli up --foxy --upstream socks5://127.0.0.1:PORT");
    } else if log.contains("did not sign in") || log.contains("token was refused") {
        println!(
            "diagnosis: the lane never signed in. Check the account, or pass --code 123456 for two-factor."
        );
    } else if log.contains("psiphon meek connect") {
        println!(
            "diagnosis: every Psiphon front timed out before TLS. This lane dials direct (no *_PROXY, no upstream chain): retry with a fresh lane and no --warp/--upstream, or the network is dropping the front addresses and only a chained dial can pass."
        );
    } else if log.contains("has overflowed its stack") {
        println!(
            "diagnosis: an engine thread overflowed its stack and aborted. Rebuild or update the binary; the lane log names the thread."
        );
    } else if log.contains("no quota left") || log.contains("answered 429") {
        println!(
            "diagnosis: the plane is refusing this account for quota; wait for the reset, or move the exit with --country."
        );
    } else {
        println!("diagnosis: none of the known shapes; the lines above are all there is.");
    }
}

fn down(options: &Options, paths: &mut Paths) -> i32 {
    let explicit_config =
        options.outbound == Some(Outbound::Config) && !options.config_file.is_empty();
    if options.all {
        if explicit_config {
            let _lifecycle = match lane::lock(paths) {
                Ok(lock) => lock,
                Err(error) => {
                    eprintln!("ferrox-cli: {error}");
                    return 1;
                }
            };
            adopt_lane_config(options, paths);
            if let Err(error) = lane::remember_user_config(paths) {
                eprintln!("ferrox-cli: {error}");
                return 1;
            }
        }
        let mut rc = stop_all_lanes(paths);
        if rc == 0
            && let Err(error) = proxy::clear(paths)
        {
            eprintln!("ferrox-cli: {error}");
            rc = 1;
        }
        if rc == 0 {
            println!(
                "every lane is stopped; generated configs are removed and a user config is kept. The stored foxy session is kept; 'ferrox-cli logout' forgets it."
            );
        }
        return rc;
    }
    let _lifecycle = match lane::lock(paths) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
    };
    adopt_lane_config(options, paths);
    if explicit_config && let Err(error) = lane::remember_user_config(paths) {
        eprintln!("ferrox-cli: {error}");
    }
    let user_config = lane::user_config(paths).is_some();
    let rc = stop_lane_locked(paths);
    if rc == 0 && !explicit_config {
        forget_config(paths);
    }
    let name = options
        .instance
        .as_ref()
        .map_or_else(String::new, |name| format!(" '{name}'"));
    if rc != 0 {
        eprintln!(
            "the lane was not fully stopped or the system proxy was not cleared; run 'ferrox-cli down' again."
        );
    } else if user_config {
        println!(
            "lane{name} stopped; the user config is kept. The stored foxy session is kept; 'ferrox-cli logout' forgets it."
        );
    } else {
        println!(
            "lane{name} stopped; the lane config is removed. The stored foxy session is kept; 'ferrox-cli logout' forgets it."
        );
    }
    rc
}

fn stop_lane(paths: &Paths) -> i32 {
    let _lifecycle = match lane::lock(paths) {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("ferrox-cli: {error}");
            return 1;
        }
    };
    let rc = stop_lane_locked(paths);
    if rc == 0 {
        forget_config(paths);
    }
    rc
}

fn stop_lane_locked(paths: &Paths) -> i32 {
    if let Err(error) = lane::stop(paths) {
        eprintln!("ferrox-cli: {error}");
        return 1;
    }
    if let Err(error) = proxy::clear(paths) {
        eprintln!("ferrox-cli: {error}");
        return 1;
    }
    0
}

fn forget_config(paths: &Paths) {
    if lane::user_config(paths).is_some() {
        return;
    }
    let name = paths
        .cfg
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    let is_json = paths
        .cfg
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
    if paths.cfg.parent() == Some(paths.conf_dir.as_path()) && name.starts_with("lane") && is_json {
        let _ = std::fs::remove_file(&paths.cfg);
    }
}

#[cfg(test)]
fn prune_lanes(paths: &Paths, processed: &[PathBuf]) {
    let Ok(_lock) = lane::port_lock(paths) else {
        eprintln!(
            "ferrox-cli: cannot lock {}; stale lanes were not pruned.",
            paths.lanes_file.display()
        );
        return;
    };
    prune_lanes_locked(paths, processed);
}

fn prune_lanes_locked(paths: &Paths, processed: &[PathBuf]) {
    let Ok(text) = read_trim_checked(&paths.lanes_file) else {
        return;
    };
    let kept: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !processed
                    .iter()
                    .any(|dir| Path::new(*line) == dir.as_path())
        })
        .collect();
    let result = if kept.is_empty() {
        crate::paths::write_private(&paths.lanes_file, "")
    } else {
        crate::paths::write_private(&paths.lanes_file, &format!("{}\n", kept.join("\n")))
    };
    if let Err(error) = result {
        eprintln!(
            "ferrox-cli: cannot prune {}: {error}",
            paths.lanes_file.display()
        );
    }
}

fn stop_all_lanes(paths: &Paths) -> i32 {
    let Ok(_ports) = lane::port_lock(paths) else {
        eprintln!(
            "ferrox-cli: cannot lock {}; no lane was stopped.",
            paths.lanes_file.display()
        );
        return 1;
    };
    let mut rc = 0;
    let mut dirs: Vec<(PathBuf, bool)> = Vec::new();
    match read_trim_checked(&paths.lanes_file) {
        Ok(text) => {
            for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
                dirs.push((PathBuf::from(line), true));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            eprintln!(
                "ferrox-cli: cannot read {}: {error}; no lane was stopped.",
                paths.lanes_file.display()
            );
            return 1;
        }
    }
    if !dirs.iter().any(|(dir, _)| dir == &paths.conf_dir) {
        dirs.push((paths.conf_dir.clone(), false));
    }
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut processed: Vec<PathBuf> = Vec::new();
    for (dir, registered) in dirs {
        processed.push(dir.clone());
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if registered {
                    eprintln!(
                        "ferrox-cli: the registered lane directory {} is gone; pruning it.",
                        dir.display()
                    );
                    missing.push(dir);
                }
                continue;
            }
            Err(error) => {
                eprintln!(
                    "ferrox-cli: cannot read {}: {error}; its lanes were not stopped.",
                    dir.display()
                );
                rc = 1;
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    eprintln!(
                        "ferrox-cli: cannot read a lane entry in {}: {error}",
                        dir.display()
                    );
                    rc = 1;
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(rest) = name.strip_prefix("lane") else {
                continue;
            };
            let Some(rest) = rest.strip_suffix(".pid") else {
                continue;
            };
            let instance = rest.strip_prefix('-');
            let lane_paths = Paths::with_dirs(dir.clone(), paths.state_dir.clone(), instance);
            if stop_lane(&lane_paths) != 0 {
                rc = 1;
            }
        }
        if let Err(error) = lane::stop_session_lanes(&dir) {
            eprintln!("ferrox-cli: {error}");
            rc = 1;
        }
    }
    if rc == 0 {
        prune_lanes_locked(paths, &processed);
    } else if !missing.is_empty() {
        prune_lanes_locked(paths, &missing);
    }
    rc
}

fn exit_command(options: &mut Options, paths: &mut Paths) -> i32 {
    adopt_lane_config(options, paths);
    load_saved_fronts(options, paths);
    if !lane::running(paths) {
        eprintln!("lane not running; start it with 'ferrox-cli up' first.");
        return 1;
    }
    let ports = config::plan_ports(options, paths, false).unwrap_or_else(|error| args::die(&error));
    let front = config::effective_fronts(options)
        .into_iter()
        .next()
        .unwrap_or_else(|| "socks".to_owned());
    let port = port_of(&front, ports);
    let started = Instant::now();
    let answer = probe::probe_front(&front, &front_host(paths, &front), port, 30);
    let latency_ms = started.elapsed().as_millis();
    if probe::carries_trace(&answer) {
        println!("{}", probe::exit_summary(&answer, latency_ms));
        0
    } else {
        eprintln!(
            "no answer through the {front} front; see {}",
            paths.log.display()
        );
        1
    }
}

/// The last bounded allowance line in a log, ignoring text torn onto it when two writers shared the file.
fn allowance_from_log(log: &str) -> Option<&str> {
    const MARKER: &str = "foxy: allowance ";
    let mut found = None;
    let mut rest = log;
    while let Some(at) = rest.find(MARKER) {
        let after = &rest[at + MARKER.len()..];
        if let Some(length) = allowance_len(after) {
            found = Some(&after[..length]);
        }
        rest = after;
    }
    found
}

fn allowance_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = 0;
    if !take_allowance_bytes(bytes, &mut at) {
        return None;
    }
    let mut end = at;
    if bytes[at..].starts_with(b" of ") {
        let mut after = at + 4;
        if take_allowance_bytes(bytes, &mut after) {
            at = after;
            end = after;
        } else {
            return Some(end);
        }
    }
    if bytes[at..].starts_with(b", resets in ") {
        let mut after = at + ", resets in ".len();
        if take_allowance_clock(bytes, &mut after) {
            end = after;
        }
    }
    Some(end)
}

fn take_digits(bytes: &[u8], at: &mut usize) -> bool {
    let start = *at;
    while *at < bytes.len() && bytes[*at].is_ascii_digit() {
        *at += 1;
    }
    *at > start
}

fn take_allowance_bytes(bytes: &[u8], at: &mut usize) -> bool {
    let mut p = *at;
    if !take_digits(bytes, &mut p) {
        return false;
    }
    if p < bytes.len() && bytes[p] == b'.' {
        p += 1;
        if p >= bytes.len() || !bytes[p].is_ascii_digit() {
            return false;
        }
        p += 1;
        if p < bytes.len() && bytes[p].is_ascii_digit() {
            return false;
        }
        if !bytes[p..].starts_with(b" GiB") {
            return false;
        }
        *at = p + 4;
        return true;
    }
    if !bytes[p..].starts_with(b" ") {
        return false;
    }
    p += 1;
    let unit = if bytes[p..].starts_with(b"KiB") || bytes[p..].starts_with(b"MiB") {
        3
    } else if bytes[p..].starts_with(b"B") {
        1
    } else {
        return false;
    };
    *at = p + unit;
    true
}

fn take_allowance_clock(bytes: &[u8], at: &mut usize) -> bool {
    let mut p = *at;
    if !take_digits(bytes, &mut p) {
        return false;
    }
    if p < bytes.len() && bytes[p] == b'h' {
        p += 1;
        if p >= bytes.len() || bytes[p] != b' ' {
            return false;
        }
        p += 1;
        if !take_digits(bytes, &mut p) {
            return false;
        }
        if p >= bytes.len() || bytes[p] != b'm' {
            return false;
        }
        p += 1;
    } else if p < bytes.len() && matches!(bytes[p], b'm' | b's') {
        p += 1;
    } else {
        return false;
    }
    *at = p;
    true
}

fn status(options: &mut Options, paths: &mut Paths) -> i32 {
    adopt_lane_config(options, paths);
    load_saved_fronts(options, paths);
    if let Err(error) = reconcile(paths) {
        eprintln!("ferrox-cli: {error}");
    }
    if !lane::running(paths) {
        println!(
            "lane{} not running.",
            options
                .instance
                .as_ref()
                .map_or_else(String::new, |name| format!(" '{name}'"))
        );
        if let Some(endpoint) = proxy::armed_endpoint(paths) {
            println!(
                "system proxy points at {endpoint} but no lane owns it; run 'ferrox-cli down' to clear it."
            );
        }
        for (name, pid) in lane::other_lanes(paths) {
            if let Some(session) = name.strip_prefix("lanes/") {
                println!("session lane {session} is running (pid {pid}); down --all stops it.");
            } else {
                println!("instance {name} is running (pid {pid}).");
            }
        }
        if paths.token_file.exists() {
            println!(
                "foxy session stored in {}: the next up --foxy resumes it without a sign-in mail.",
                paths.token_file.display()
            );
        }
        return 1;
    }
    println!(
        "lane{} pid {}, fronts:",
        options
            .instance
            .as_ref()
            .map_or_else(String::new, |name| format!(" '{name}'")),
        lane::pid(paths).unwrap_or_default()
    );
    let ports = config::plan_ports(options, paths, false).unwrap_or_else(|error| args::die(&error));
    port_map(options, ports, paths);
    if let Some(uptime) = lane::uptime(paths) {
        println!("up for {uptime}");
    }
    let tail = read_tail(&paths.log, 64 * 1024);
    let log = &tail.text;
    let trouble: Vec<&str> = log
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            ["error", "failed", "timed out", "refused", "denied"]
                .iter()
                .any(|needle| lower.contains(needle))
        })
        .filter(|line| !line.trim().is_empty())
        .collect();
    for line in trouble.iter().rev().take(2).rev() {
        println!("last notice: {line}");
    }
    if let Some(carrier) = log
        .lines()
        .filter_map(|line| line.strip_prefix("foxy: carrier "))
        .next_back()
    {
        println!("carrier: {carrier}");
    } else if tail.truncated && lane::foxy_configured(paths) {
        println!(
            "carrier: not in the retained 64 KiB window; older entries are in {}.",
            paths.log.display()
        );
    }
    if let Some(quota) = allowance_from_log(log) {
        println!("quota left: {quota}");
    } else if tail.truncated && lane::foxy_configured(paths) {
        println!(
            "quota: not in the retained 64 KiB window; older entries are in {}.",
            paths.log.display()
        );
    } else if lane::foxy_configured(paths) {
        println!(
            "quota: the plane named no allowance for the pass this lane carries: that is silence, not zero."
        );
    }
    let front = config::effective_fronts(options)
        .into_iter()
        .next()
        .unwrap_or_else(|| "socks".to_owned());
    let port = port_of(&front, ports);
    println!("exit through {front} ({port}):");
    let started = Instant::now();
    let answer = probe::probe_front(&front, &front_host(paths, &front), port, 30);
    let latency_ms = started.elapsed().as_millis();
    if probe::carries_trace(&answer) {
        println!("{}", probe::exit_summary(&answer, latency_ms));
    } else {
        println!("no answer through the front; see {}", paths.log.display());
    }
    0
}

fn ports(options: &mut Options, paths: &mut Paths) {
    adopt_lane_config(options, paths);
    load_saved_fronts(options, paths);
    if options.outbound == Some(Outbound::Config) {
        options.socks_set = false;
        options.http_set = false;
        options.mixed_set = false;
    }
    let ports = config::plan_ports(options, paths, false).unwrap_or_else(|error| args::die(&error));
    let routes = proxy::routes(&effective_front_list(options), ports);
    println!("----------------------------------------------------------------");
    println!("local fronts:");
    port_map(options, ports, paths);
    if options.instance.is_some() {
        println!("----------------------------------------------------------------");
        if !paths.cfg.exists() {
            println!(
                "instance '{}' has not started: these are the defaults it moves off if they are taken.",
                options.instance.as_deref().unwrap_or_default()
            );
        }
        println!("point the app you want at these fronts: the system proxy belongs to");
        println!("the current user, and an instance never arms it (--vpn belongs to the");
        println!("unnamed lane).");
        return;
    }
    if routes.http.is_none() && routes.socks.is_none() {
        return;
    }
    println!("----------------------------------------------------------------");
    println!("Windows, Settings > Network & Internet > Proxy > Manual proxy setup:");
    if let Some(port) = routes.http {
        println!("  Use a proxy server: 127.0.0.1:{port} (HTTP)");
    }
    if let Some(port) = routes.socks {
        println!("  SOCKS proxy:        127.0.0.1:{port}");
    }
    println!("Leave authentication off (the fronts are unauthenticated and loopback-only).");
    println!();
    println!("One app instead of the whole system:");
    if let Some(port) = routes.socks {
        println!("  curl --socks5-hostname 127.0.0.1:{port} https://example.com");
    }
    if let Some(port) = routes.http {
        println!("  curl -x http://127.0.0.1:{port} https://example.com");
        println!("  set HTTPS_PROXY=http://127.0.0.1:{port}");
    }
    if let Some(port) = routes.socks {
        println!("  set ALL_PROXY=socks5h://127.0.0.1:{port}");
    }
}

fn front_host(paths: &Paths, front: &str) -> String {
    let listen = config::front_listeners(&paths.cfg, front)
        .into_iter()
        .find_map(|(name, listen)| (name == front).then_some(listen))
        .unwrap_or_default();
    let host = listen
        .trim()
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or_else(|| listen.trim());
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) if ip.is_unspecified() => "127.0.0.1".to_owned(),
        Ok(std::net::IpAddr::V4(ip)) => ip.to_string(),
        Ok(std::net::IpAddr::V6(ip)) if ip.is_unspecified() => "[::1]".to_owned(),
        Ok(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
        Err(_) if host.is_empty() => "127.0.0.1".to_owned(),
        Err(_) => host.to_owned(),
    }
}

fn port_map(options: &Options, ports: Ports, paths: &Paths) {
    for front in config::effective_fronts(options) {
        let host = front_host(paths, &front);
        match front.as_str() {
            "socks" => println!(
                "  SOCKS5        socks5://{host}:{}   (curl --socks5-hostname, UDP-aware)",
                ports.socks
            ),
            "http" => println!(
                "  HTTP + HTTPS  http://{host}:{}     (CONNECT tunnels, plain forwards)",
                ports.http
            ),
            "mixed" => println!(
                "  mixed         http://{host}:{}     (SOCKS5 and HTTP on one port)",
                ports.mixed
            ),
            _ => {}
        }
    }
}

fn tun() {
    println!("--vpn opens a TUN device and captures the whole host, UDP included.");
    println!("It needs root (Unix) or Administrator (Windows); the launcher elevates");
    println!("on Unix, and on Windows run it from an elevated terminal.");
    println!();
    println!("engines (--vpn-engine):");
    println!("  native      this tree's own device front; the default and the `hev` name");
    println!("  userspace   smoltcp stack; alias smoltcp or gvisor");
    println!("  system      the kernel's own TCP/IP stack (Linux; falls back elsewhere)");
    println!("  hybrid      kernel TCP plus userspace UDP (Linux; alias mixed)");
    println!();
    println!("also:");
    println!("  --vpn-ipv6            carry IPv6 as well as IPv4");
    println!("  --vpn-mtu N           device MTU, default 1500");
    println!("  --vpn-name NAME       device name (default ferrox0; macOS picks utunN)");
    println!("  --vpn-dns ADDR        resolver for port 53, default 1.1.1.1; 'none' leaves it");
    println!("  --vpn-proxy           the old behaviour: the Windows system proxy, not TUN");
    println!();
    println!("  ferrox-cli up --foxy --vpn");
    println!("  ferrox-cli up --foxy --vpn --vpn-engine userspace --vpn-ipv6");
}

fn version(paths: &Paths) -> i32 {
    let bin = lane::require_bin();
    let dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| paths.conf_dir.clone());
    println!("ferrox-cli at {}", dir.display());
    std::process::Command::new(bin)
        .arg("version")
        .status()
        .map_or(1, |status| status.code().unwrap_or(1))
}

fn remove_private_file(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot remove {}: {error}", path.display())),
    }
}

fn logout(paths: &Paths) -> i32 {
    let rc = stop_all_lanes(paths);
    if rc != 0 {
        eprintln!(
            "ferrox-cli: not every lane stopped; the stored session, the saved account and the lane configs were kept."
        );
        return rc;
    }
    if let Err(error) = proxy::clear(paths) {
        eprintln!("ferrox-cli: {error}");
        return 1;
    }
    let mut rc = 0;
    for path in [&paths.token_file, &paths.creds] {
        if let Err(error) = remove_private_file(path) {
            eprintln!("ferrox-cli: {error}");
            rc = 1;
        }
    }
    if rc != 0 {
        eprintln!(
            "ferrox-cli: the stored session or saved account could not be removed; it was kept."
        );
        return rc;
    }
    forget_config(paths);
    println!(
        "signed out: every lane is stopped, generated configs are removed and a user config is kept; the stored session and saved account are gone."
    );
    println!(
        "the remembered exit stays in {}; 'ferrox-cli login' signs in again.",
        paths.location_file.display()
    );
    rc
}

fn supervise(options: &Options, paths: &Paths) -> i32 {
    let Some(watched) = options.supervise_pid else {
        return 0;
    };
    let _ = paths::write_private(&paths.supervisor_file, &format!("{watched}\n"));
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let pid = watched;
    let lane_paths = (*paths).clone();
    let _ = ctrlc::set_handler(move || {
        match lane::kill(&lane_paths, pid) {
            Ok(()) => flag.store(true, Ordering::SeqCst),
            // A failed kill leaves the lane live: keep polling so its exit still clears the proxy, and a second Ctrl-C retries.
            Err(error) => eprintln!("ferrox-cli: {error}"),
        }
    });
    while lane::alive(watched) && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(1));
    }
    if !lane::alive(watched) || stop.load(Ordering::SeqCst) {
        // Retry the lifecycle lock a status read may hold, then re-check the pid before clearing.
        let mut lifecycle = None;
        for _ in 0..20 {
            match lane::lock(paths) {
                Ok(lock) => {
                    lifecycle = Some(lock);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        if let Some(_lifecycle) = lifecycle {
            let current = lane::pid(paths);
            if current.is_none() || current == Some(watched) {
                if let Err(error) = proxy::clear(paths) {
                    eprintln!("ferrox-cli: {error}");
                }
                let _ = std::fs::remove_file(&paths.pid_file);
            }
        }
    }
    if read_trim(&paths.supervisor_file).as_deref() == Some(watched.to_string().as_str()) {
        let _ = std::fs::remove_file(&paths.supervisor_file);
        let _ = std::fs::remove_file(&paths.supervisor_pid);
    }
    0
}

struct Tail {
    text: String,
    truncated: bool,
}

fn read_tail(path: &Path, max_bytes: u64) -> Tail {
    let Ok(mut file) = File::open(path) else {
        return Tail {
            text: String::new(),
            truncated: false,
        };
    };
    let Ok(metadata) = file.metadata() else {
        return Tail {
            text: String::new(),
            truncated: false,
        };
    };
    let truncated = metadata.len() > max_bytes;
    let start = metadata.len().saturating_sub(max_bytes);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Tail {
            text: String::new(),
            truncated,
        };
    }
    let mut bytes = Vec::new();
    if file.take(max_bytes).read_to_end(&mut bytes).is_err() {
        return Tail {
            text: String::new(),
            truncated,
        };
    }
    Tail {
        text: String::from_utf8_lossy(&bytes).into_owned(),
        truncated,
    }
}

fn tail(path: &Path, lines: usize) {
    let text = read_tail(path, 64 * 1024).text;
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(lines);
    for line in &all[start..] {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferrox-main-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |span| span.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_status_allowance_is_bounded_and_takes_the_last_valid_line() {
        assert_eq!(
            allowance_from_log(
                "foxy: allowance 8.0 GiB of 10.0 GiB, resets in 3h 5m\n\
                 foxy: carrier h2\n\
                 foxy: allowance 4.0 GiB of 10.0 GiB, resets in 2h 5m\n"
            ),
            Some("4.0 GiB of 10.0 GiB, resets in 2h 5m")
        );
        assert_eq!(
            allowance_from_log(
                "foxy: allowance 50.0 GiBfoxy: allowanfoxy: allowance 50.0 GiBfoxy: allowa"
            ),
            Some("50.0 GiB"),
            "a torn or shared log must not leak concatenated text into the quota line"
        );
        assert_eq!(
            allowance_from_log("foxy: allowance 512 B\nfoxy: allowance 7 KiB\n"),
            Some("7 KiB")
        );
        assert_eq!(
            allowance_from_log("foxy: allowance 1023 MiB, resets in 45m\n"),
            Some("1023 MiB, resets in 45m")
        );
        assert_eq!(
            allowance_from_log("foxy: allowance 50.0 GiB, resets in 30s\n"),
            Some("50.0 GiB, resets in 30s")
        );
        assert_eq!(allowance_from_log("foxy: allowance 50.0 Xib\n"), None);
        assert_eq!(allowance_from_log("foxy: allowance 50.00 GiB\n"), None);
        assert_eq!(allowance_from_log("foxy: allowance 2.5 KiB\n"), None);
        assert_eq!(allowance_from_log("foxy: carrier h2\n"), None);
    }

    #[test]
    fn invalid_opera_options_are_refused_before_a_running_lane_is_stopped() {
        let root = scratch("opera-preflight");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        type OptionCase = (&'static str, fn(&mut Options));
        let cases: &[OptionCase] = &[
            ("timeout", |o| o.opera.timeout = "0".to_owned()),
            ("server selection timeout", |o| {
                o.opera.server_selection_timeout = "0".to_owned();
            }),
            ("discover repeat", |o| {
                o.opera.discover_repeat = "0".to_owned();
            }),
            ("parallelism", |o| {
                o.opera.api_proxy_parallel = "65".to_owned();
            }),
            ("server selection", |o| {
                o.opera.server_selection = "slowest".to_owned();
            }),
            ("socks mode", |o| {
                o.opera.socks_mode = "ftp".to_owned();
            }),
            ("worker count", |o| o.opera.workers = "65".to_owned()),
            ("probe worker", |o| {
                o.opera.probe_workers = "0".to_owned();
            }),
            ("bind address", |o| {
                o.opera.bind_address = "bad host".to_owned();
            }),
            ("download limit", |o| o.opera.dl_limit = "NaN".to_owned()),
            ("socks capture", |o| {
                o.vpn = true;
                o.opera.socks_mode = "socks".to_owned();
            }),
            ("upstream tunnel", |o| {
                o.opera.upstream_tunnel = true;
            }),
            ("fake-SNI host", |o| {
                o.opera.fake_sni_host = "bad:host".to_owned();
            }),
            ("SNI host", |o| {
                o.opera.sni_hosts = "edge.example,bad/host".to_owned();
            }),
            ("bootstrap resolver", |o| {
                o.opera.bootstrap_dns = "ftp://dns.example".to_owned();
            }),
            ("override proxy", |o| {
                o.opera.override_proxy_address = "host:0".to_owned();
            }),
            ("block-list URL", |o| {
                o.opera.dns_block_urls = "file:///tmp/list".to_owned();
            }),
            ("block-list refresh", |o| {
                o.opera.dns_block_refresh = "0".to_owned();
            }),
            ("health interval", |o| o.opera.health_secs = "0".to_owned()),
        ];
        for (name, mutate) in cases {
            let mut options = Options {
                outbound: Some(Outbound::Opera),
                ..Options::default()
            };
            mutate(&mut options);
            let error = validate_plan(&options, &paths, None)
                .expect_err("an invalid opera option must fail validation");
            assert!(error.starts_with("opera:"), "{name}: {error}");
        }
        let options = Options {
            outbound: Some(Outbound::Opera),
            ..Options::default()
        };
        validate_plan(&options, &paths, None).expect("the default opera lane validates");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn validating_a_warp_chained_lane_leaves_its_hidden_front_for_the_write() {
        let root = scratch("validate-warp-chain");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        let mut options = Options {
            outbound: Some(Outbound::Psiphon),
            warp: true,
            ..Options::default()
        };
        validate_plan(&options, &paths, None).unwrap();
        assert!(
            options.upstream.is_empty(),
            "validation must not consume the hidden front the write still needs"
        );
        let ports = Ports {
            socks: 1,
            http: 2,
            mixed: 3,
        };
        let hidden = write_lane_config(&mut options, &paths, ports, None)
            .unwrap()
            .expect("the write must still bind a hidden front");
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&paths.cfg).unwrap()).unwrap();
        let inbound = document["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|inbound| inbound["tag"] == "ferrox-warp-hop")
            .expect("the hidden front the carrier dials must be in the written config");
        assert_eq!(inbound["port"].as_u64(), Some(u64::from(hidden)));
        let carrier = document["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["protocol"] == "psiphon")
            .expect("the carrier outbound must be in the written config");
        assert_eq!(
            carrier["settings"]["upstreamProxy"],
            format!("socks5://127.0.0.1:{hidden}"),
            "the carrier must dial the port the hidden front actually binds"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_psiphon_asset_miss_names_the_asset_directory() {
        let lines = psiphon_diagnosis("x was not found under the asset directories", false, None);
        assert!(lines[0].contains("FERROX_ASSET_DIR"));
    }

    #[test]
    fn an_asset_miss_outranks_a_later_timeout_notice() {
        let lines = psiphon_diagnosis(
            "was not found under the asset directories; psiphon meek connect timed out",
            false,
            Some("ALL_PROXY"),
        );
        assert!(lines[0].contains("FERROX_ASSET_DIR"));
        assert_eq!(lines.len(), 1);
    }

    #[test]
    fn a_meek_timeout_names_the_proxy_that_would_intercept_it() {
        let lines = psiphon_diagnosis("psiphon meek connect timed out", false, Some("ALL_PROXY"));
        assert!(lines.iter().any(|line| line.contains("ALL_PROXY")));
    }

    #[test]
    fn an_upstream_dial_does_not_blame_the_environment() {
        let lines = psiphon_diagnosis("psiphon meek connect deadline", true, Some("ALL_PROXY"));
        assert!(lines.iter().any(|line| line.contains("--upstream")));
        assert!(!lines.iter().any(|line| line.contains("ALL_PROXY is set")));
    }

    #[test]
    fn a_refused_server_set_points_at_the_region() {
        let lines = psiphon_diagnosis("no server accepted the tunnel", false, None);
        assert!(lines[0].contains("--psiphon-region"));
    }

    #[test]
    fn an_empty_entry_list_points_at_the_list_option() {
        let lines = psiphon_diagnosis("server list holds no SSH entries", false, None);
        assert!(lines[0].contains("--psiphon-entries"));
    }

    #[test]
    fn an_unknown_notice_does_not_invent_a_cause() {
        let lines = psiphon_diagnosis("something new happened", false, None);
        assert!(lines[0].contains("opened no tunnel this probe could use"));
    }

    #[cfg(unix)]
    #[test]
    fn a_stopped_lane_is_not_put_back_when_the_proxy_cannot_be_cleared() {
        let root = scratch("stopped-lane");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        std::fs::write(&paths.pid_file, "999999\n").unwrap();
        std::fs::create_dir_all(&paths.proxy_owner).unwrap();
        assert_eq!(stop_lane_locked(&paths), 1);
        assert!(
            !paths.pid_file.exists(),
            "the dead lane must not be recorded again"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stop_lane_forgets_the_generated_config_before_releasing_its_lock() {
        let root = scratch("stop-generated");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&paths.conf_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::set_permissions(&paths.state_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        std::fs::write(&paths.cfg, "{}").unwrap();
        assert_eq!(stop_lane(&paths), 0);
        assert!(
            !paths.cfg.exists(),
            "the lane's generated config must be gone when its lock returns"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_stale_serve_does_not_stop_the_lane_that_replaced_it() {
        let root = scratch("stale-serve");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&paths.conf_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::set_permissions(&paths.state_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        crate::paths::write_private(&paths.pid_file, "4294967294\n").unwrap();
        assert_eq!(stop_and_forget_if_current(&paths, false, 4_294_967_295), 0);
        assert_eq!(
            read_trim_checked(&paths.pid_file).unwrap(),
            "4294967294",
            "a stale serve must leave the replacement lane's record alone"
        );
        assert_eq!(stop_and_forget_if_current(&paths, false, 4_294_967_294), 0);
        assert!(
            !paths.pid_file.exists(),
            "the serve that owns the lane still stops it"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_user_config_marker_survives_forget_config() {
        let root = scratch("user-config");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::write(&paths.cfg, "{}").unwrap();
        lane::remember_user_config(&paths).unwrap();
        assert!(user_config_at_default(&paths));
        forget_config(&paths);
        assert!(paths.cfg.exists());
        assert!(lane::user_config(&paths).is_some());
        assert!(user_config_at_default(&paths));
        forget_config(&paths);
        assert!(paths.cfg.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn only_explicit_ports_are_checked_for_duplicates_before_prepare() {
        let mut options = Options {
            instance: Some("work".to_owned()),
            socks: 8080,
            socks_set: true,
            ..Options::default()
        };
        assert_eq!(duplicate_set_ports(&options), None);
        options.http = 8080;
        options.http_set = true;
        assert!(duplicate_set_ports(&options).is_some());
    }

    #[test]
    fn an_empty_generated_front_list_is_refused() {
        let mut options = Options {
            fronts: String::new(),
            fronts_set: true,
            ..Options::default()
        };
        assert!(reject_empty_fronts(&options).is_err());
        options.outbound = Some(Outbound::Config);
        assert!(reject_empty_fronts(&options).is_ok());
    }

    #[test]
    fn warp_identity_is_needed_before_the_hidden_front_rewrites_upstream() {
        let mut options = Options {
            outbound: Some(Outbound::Warp),
            ..Options::default()
        };
        assert!(warp_identity_needed(&options));
        options.outbound = Some(Outbound::Foxy);
        options.warp = true;
        assert!(warp_identity_needed(&options));
        options.upstream = "socks5://127.0.0.1:1".to_owned();
        assert!(!warp_identity_needed(&options));
        options.upstream.clear();
        options.outbound = Some(Outbound::Psiphon);
        assert!(warp_identity_needed(&options));
        options.warp = false;
        options.udp_via = "warp".to_owned();
        assert!(warp_identity_needed(&options));
        options.udp_via.clear();
        assert!(!warp_identity_needed(&options));
    }

    #[test]
    fn an_unnamed_lane_scans_off_a_port_a_named_lane_already_took() {
        let root = scratch("scan-unnamed");
        let mut paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let taken = listener.local_addr().unwrap().port();
        let mut options = Options {
            fronts: "socks".to_owned(),
            socks: taken,
            ..Options::default()
        };
        let (ports, user_config) = prepare(&mut options, &mut paths);
        assert!(!user_config);
        assert_ne!(ports.socks, taken);
        drop(listener);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_registered_missing_lane_directory_is_pruned_not_fatal() {
        let root = scratch("prune");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&paths.conf_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let missing = root.join("gone");
        crate::paths::write_private(
            &paths.lanes_file,
            &format!("{}\n{}\n", missing.display(), paths.conf_dir.display()),
        )
        .unwrap();
        assert_eq!(stop_all_lanes(&paths), 0);
        let text = read_trim_checked(&paths.lanes_file).unwrap();
        let conf = paths.conf_dir.to_string_lossy();
        assert!(!text.contains("gone"));
        assert!(!text.contains(conf.as_ref()));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn pruning_a_lane_keeps_a_registration_added_after_the_scan() {
        let root = scratch("prune-processed");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        std::fs::create_dir_all(&paths.conf_dir).unwrap();
        std::fs::create_dir_all(&paths.state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&paths.conf_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let old = root.join("old");
        let new = root.join("new");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir_all(&new).unwrap();
        crate::paths::write_private(
            &paths.lanes_file,
            &format!("{}\n{}\n", old.display(), new.display()),
        )
        .unwrap();
        prune_lanes(&paths, std::slice::from_ref(&old));
        let text = read_trim_checked(&paths.lanes_file).unwrap();
        let old_text = old.to_string_lossy().into_owned();
        let new_text = new.to_string_lossy().into_owned();
        assert!(!text.contains(&old_text), "the scanned lane is pruned");
        assert!(
            text.contains(&new_text),
            "a registration added after the scan is kept"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_supervisor_that_cannot_start_is_not_reported_as_started() {
        let root = scratch("supervisor-fails");
        let paths = Paths::with_dirs(root.join("conf"), root.join("state"), None);
        let error = spawn_supervisor_at(Path::new("/no/such/ferrox-executable"), &paths, 1, None)
            .expect_err("an executable that does not exist cannot start");
        assert!(
            error.contains("cannot start the lane supervisor"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_missing_private_file_is_already_gone() {
        let root = scratch("remove");
        assert_eq!(remove_private_file(&root.join("nope")), Ok(()));
        std::fs::create_dir_all(root.join("dir")).unwrap();
        assert!(remove_private_file(&root.join("dir")).is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
