use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ferrox-cli-127-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |span| span.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const OPERA_ENV: &[&str] = &[
    "OPERA_COUNTRY",
    "OPERA_STATE",
    "OPERA_NO_SESSION",
    "OPERA_SOCKS_MODE",
    "OPERA_BIND_ADDRESS",
    "OPERA_VERBOSITY",
    "OPERA_SERVER_SELECTION",
    "OPERA_SNI_HOSTS",
    "OPERA_RELAY",
    "OPERA_API_PROXY",
    "OPERA_API_PROXY_FILE",
    "OPERA_API_PROXY_LIST_URL",
    "OPERA_PROXY_BLACKLIST",
    "OPERA_PROXY_BYPASS",
    "OPERA_FAKE_SNI_HOST",
    "OPERA_FETCH_FREEPROXY_URL",
    "OPERA_API_CACHE",
    "OPERA_BOOTSTRAP_DNS",
    "OPERA_SERVER_SELECTION_DL_LIMIT",
    "OPERA_SERVER_SELECTION_TEST_URL",
    "OPERA_OVERRIDE_PROXY_ADDRESS",
    "OPERA_DP_EXPORT",
    "OPERA_API_ADDRESS",
    "OPERA_API_CLIENT_TYPE",
    "OPERA_API_CLIENT_VERSION",
    "OPERA_API_LOGIN",
    "OPERA_API_USER_AGENT",
    "OPERA_CAFILE",
    "OPERA_DNS_BLOCK_URLS",
    "OPERA_API_PROXY_PARALLEL",
    "OPERA_DISCOVER_REPEAT",
    "OPERA_SERVER_SELECTION_TIMEOUT",
    "OPERA_INIT_RETRIES",
    "OPERA_INIT_RETRY_INTERVAL",
    "OPERA_REFRESH",
    "OPERA_REFRESH_RETRY",
    "OPERA_TIMEOUT",
    "OPERA_HEALTH_SECS",
    "OPERA_MAX_CYCLES",
    "OPERA_WORKERS",
    "OPERA_PROBE_WORKERS",
    "OPERA_DNS_BLOCK_REFRESH",
    "OPERA_DNS_ALLOW",
    "OPERA_DNS_BLOCK",
    "OPERA_SPLIT_APPS_INCLUDE",
    "OPERA_SPLIT_APPS_EXCLUDE",
    "OPERA_PROXY_USER",
    "OPERA_PROXY_PASS",
    "OPERA_API_PASSWORD",
    "OPERA_RELAY_PASSWORD",
    "OPERA_PROXY",
    "OPERA_UPSTREAM_TUNNEL",
    "OPERA_NO_SNI",
    "OPERA_NO_FEED",
    "OPERA_NO_RELAY",
    "OPERA_DNS_DIRECT",
    "OPERA_BYPASS_IR",
    "OPERA_FAKE_SNI",
    "OPERA_NO_VERIFY",
];

fn run(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ferrox-cli"));
    command
        .args(args)
        .env("FERROX_CONF_DIR", dir.join("conf"))
        .env("FERROX_STATE_DIR", dir.join("state"))
        .env_remove("FOXY_HTTP_PORT")
        .env_remove("FOXY_SOCKS_PORT")
        .env_remove("FOXY_MIXED_PORT")
        .env_remove("FOXY_CREDENTIALS");
    for key in OPERA_ENV {
        command.env_remove(key);
    }
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn a_missing_value_is_not_the_next_option() {
    let dir = scratch("missing-value");
    let output = run(&dir, &["status", "--country", "--vpn"], &[]);
    assert!(
        stderr(&output).contains("--country wants"),
        "{}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_value_may_start_with_one_dash() {
    let dir = scratch("dash-value");
    let output = run(&dir, &["status", "--password", "-secret"], &[]);
    assert!(
        !stderr(&output).contains("--password wants"),
        "{}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tun_explains_itself_even_when_a_port_setting_is_invalid() {
    let dir = scratch("tun-port");
    let output = run(&dir, &["tun"], &[("FOXY_HTTP_PORT", "invalid")]);
    assert!(
        stdout(&output).contains("TUN device"),
        "{}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ports_reports_the_verbatim_config_port_over_the_environment() {
    let dir = scratch("verbatim-port");
    let file = dir.join("mine.json");
    std::fs::write(
        &file,
        r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":19080},{"protocol":"http","listen":"127.0.0.1","port":18080}]}"#,
    )
    .unwrap();
    let output = run(
        &dir,
        &["ports", "--config", file.to_str().unwrap()],
        &[("FOXY_HTTP_PORT", "28080")],
    );
    let text = stdout(&output);
    assert!(
        text.contains("127.0.0.1:18080"),
        "{text}\n{}",
        stderr(&output)
    );
    assert!(!text.contains("28080"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ports_accepts_a_decimal_string_port_from_the_engine_config() {
    let dir = scratch("string-port");
    let file = dir.join("mine.json");
    std::fs::write(
        &file,
        r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":"19080"}]}"#,
    )
    .unwrap();
    let output = run(&dir, &["ports", "--config", file.to_str().unwrap()], &[]);
    let text = stdout(&output);
    assert!(
        text.contains("127.0.0.1:19080"),
        "{text}\n{}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_remembered_city_must_be_in_the_saved_catalogue() {
    let dir = scratch("city");
    let conf = dir.join("conf");
    std::fs::create_dir_all(&conf).unwrap();
    std::fs::write(
        conf.join("foxy-locations.jsonl"),
        "{\"country\":\"US\",\"city\":\"SFO\",\"ms\":21}\n{\"country\":\"DE\",\"city\":\"FRA\",\"ms\":9}\n",
    )
    .unwrap();
    let output = run(&dir, &["location", "US", "FRA"], &[]);
    assert!(
        stderr(&output).contains("not in the saved catalogue"),
        "{}",
        stderr(&output)
    );
    assert!(!conf.join("foxy-location").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ports_prints_the_listener_address_from_the_verbatim_config() {
    let dir = scratch("listener");
    let file = dir.join("mine.json");
    std::fs::write(
        &file,
        r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.2","port":19080}]}"#,
    )
    .unwrap();
    let output = run(&dir, &["ports", "--config", file.to_str().unwrap()], &[]);
    let text = stdout(&output);
    assert!(
        text.contains("127.0.0.2:19080"),
        "{text}\n{}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_proxy_message_names_the_current_user_not_the_machine() {
    let dir = scratch("proxy-message");
    let output = run(&dir, &["ports", "--instance", "work"], &[]);
    let text = stdout(&output);
    assert!(text.contains("current user"), "{text}");
    assert!(!text.contains("machine-wide"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn opera_socks_mode_limits_the_fronts_and_routes() {
    let dir = scratch("opera-fronts");
    let output = run(&dir, &["ports", "--opera", "--socks-mode", "socks"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("SOCKS5        socks5://"), "{text}");
    assert!(text.contains("mixed         http://"), "{text}");
    assert!(!text.contains("HTTP + HTTPS"), "{text}");

    let output = run(&dir, &["ports", "--opera", "--socks-mode", "http"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("HTTP + HTTPS"), "{text}");
    assert!(!text.contains("SOCKS5        socks5://"), "{text}");
    assert!(!text.contains("mixed         http://"), "{text}");
    assert!(!text.contains("SOCKS proxy:"), "{text}");
    assert!(!text.contains("ALL_PROXY"), "{text}");

    let output = run(&dir, &["ports", "--opera"], &[("OPERA_SOCKS_MODE", "http")]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("HTTP + HTTPS"), "{text}");
    assert!(!text.contains("mixed         http://"), "{text}");

    let output = run(
        &dir,
        &["ports", "--opera", "--socks-mode", "socks"],
        &[("OPERA_SOCKS_MODE", "http")],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("SOCKS5        socks5://"), "{text}");
    assert!(!text.contains("HTTP + HTTPS"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn opera_env_values_are_validated_and_explicit_flags_win() {
    let dir = scratch("opera-env");
    for (key, value, message) in [
        ("OPERA_WORKERS", "1", "OPERA_WORKERS wants a worker count"),
        (
            "OPERA_NO_FEED",
            "maybe",
            "OPERA_NO_FEED wants 1/true/yes/on",
        ),
        (
            "OPERA_SOCKS_MODE",
            "bogus",
            "OPERA_SOCKS_MODE wants both, socks or http",
        ),
        (
            "OPERA_SERVER_SELECTION",
            "closest",
            "OPERA_SERVER_SELECTION wants first, random or fastest",
        ),
        (
            "OPERA_TIMEOUT",
            "0",
            "OPERA_TIMEOUT wants seconds, at least 1",
        ),
        (
            "OPERA_CAFILE",
            "/not-a-ferrox-file/ca.pem",
            "cafile names a file that does not exist",
        ),
    ] {
        let output = run(&dir, &["ports", "--opera"], &[(key, value)]);
        assert_eq!(output.status.code(), Some(1), "{key}: {value}");
        assert!(stderr(&output).contains(message), "{}", stderr(&output));
    }

    let output = run(
        &dir,
        &["ports", "--opera"],
        &[("OPERA_BIND_ADDRESS", "0.0.0.0"), ("OPERA_PROXY_USER", "u")],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("name a pair"),
        "{}",
        stderr(&output)
    );

    let output = run(
        &dir,
        &["ports", "--opera"],
        &[("OPERA_STATE", "/tmp/env.state"), ("OPERA_NO_SESSION", "1")],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("--state and --no-session"),
        "{}",
        stderr(&output)
    );

    let output = run(
        &dir,
        &[
            "ports",
            "--opera",
            "--no-session",
            "--bind-address",
            "127.0.0.1",
            "--socks-mode",
            "socks",
        ],
        &[
            ("OPERA_STATE", "/tmp/env.state"),
            ("OPERA_NO_SESSION", "1"),
            ("OPERA_BIND_ADDRESS", "0.0.0.0"),
            ("OPERA_SOCKS_MODE", "http"),
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("SOCKS5        socks5://"), "{text}");
    assert!(!text.contains("HTTP + HTTPS"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn opera_locations_save_jsonl_and_remember_validates_them() {
    let dir = scratch("opera-locations");
    let output = run(&dir, &["locations", "--opera"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let file = dir.join("conf").join("opera-locations.jsonl");
    let text = std::fs::read_to_string(&file).expect("the opera list is saved");
    let rows: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("each line is a JSON object"))
        .collect();
    assert!(rows.len() >= 11, "{text}");
    assert!(
        rows.iter()
            .any(|row| row.get("code").and_then(serde_json::Value::as_str) == Some("US")),
        "{text}"
    );
    assert!(!text.contains('\t'), "{text}");

    let output = run(&dir, &["location", "--opera", "ZZ"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("not in the Opera country list"),
        "{}",
        stderr(&output)
    );
    let saved = dir.join("conf").join("opera-location");
    assert!(!saved.exists());

    let output = run(&dir, &["location", "--opera", "US"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(std::fs::read_to_string(&saved).unwrap(), "US\n");
    std::fs::remove_file(&saved).unwrap();

    std::fs::write(&file, "{\"code\":\"ZZ\",\"name\":\"Test\"}\n").unwrap();
    let output = run(&dir, &["location", "--opera", "zz"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(std::fs::read_to_string(&saved).unwrap(), "ZZ\n");

    let output = run(&dir, &["location"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("--opera"), "{}", stderr(&output));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn opera_only_flags_and_offline_catalogues_dispatch_cleanly() {
    let dir = scratch("opera-gating");
    let output = run(&dir, &["status", "--socks-mode", "socks"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("--socks-mode belongs to the opera lane"),
        "{}",
        stderr(&output)
    );
    let output = run(&dir, &["status", "--dp-export", "/tmp/x"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("--dp-export belongs to the opera lane"),
        "{}",
        stderr(&output)
    );

    let output = run(&dir, &["--list-countries"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("EU"), "{}", stdout(&output));
    let output = run(&dir, &["--list-proxies"], &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("eu5.sec-tunnel.com"), "{text}");
    assert!(text.contains("as4.sec-tunnel.com"), "{text}");

    let output = run(
        &dir,
        &["--list-countries", "--fetch-freeproxy-out", "out.txt"],
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("mutually exclusive output arguments"),
        "{}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
