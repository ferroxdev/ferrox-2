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
