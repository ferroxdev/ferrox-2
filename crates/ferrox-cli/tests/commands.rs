use std::process::Command;

#[test]
fn a_second_command_is_refused_before_anything_starts() {
    for args in [&["version", "status"][..], &["-V", "status"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_ferrox-cli"))
            .args(args)
            .output()
            .expect("the cli runs");
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("only one command"), "{stderr}");
    }
}

#[test]
fn a_secret_is_named_once_inline_or_in_a_file() {
    let path = std::env::temp_dir().join(format!("ferrox-cli-args-{}", std::process::id()));
    std::fs::write(&path, "secret\n").expect("the fixture writes");
    let path = path.to_str().expect("a utf-8 temp path");
    for flag in ["vless", "uuid", "password", "psiphon-pass"] {
        let output = Command::new(env!("CARGO_BIN_EXE_ferrox-cli"))
            .args([
                "version",
                &format!("--{flag}"),
                "value",
                &format!("--{flag}-file"),
                path,
            ])
            .output()
            .expect("the cli runs");
        assert_eq!(output.status.code(), Some(1), "{flag}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("--{flag} and --{flag}-file both name the secret")),
            "{flag}: {stderr}"
        );
    }
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_secret_on_the_command_line_warns_exactly_once() {
    let output = Command::new(env!("CARGO_BIN_EXE_ferrox-cli"))
        .args(["version", "--password", "hunter2", "--uuid", "an-id"])
        .output()
        .expect("the cli runs");
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .matches("warning: a secret on the command line")
            .count(),
        1,
        "{stderr}"
    );
    assert!(!stderr.contains("hunter2"));
    assert!(!stderr.contains("an-id"));
}

#[test]
fn a_secret_file_is_quiet_and_a_missing_one_is_named() {
    let path = std::env::temp_dir().join(format!("ferrox-cli-args-quiet-{}", std::process::id()));
    std::fs::write(&path, "hunter2\n").expect("the fixture writes");
    let output = Command::new(env!("CARGO_BIN_EXE_ferrox-cli"))
        .args(["version", "--password-file", path.to_str().expect("utf-8")])
        .output()
        .expect("the cli runs");
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("warning:"), "{stderr}");
    let _ = std::fs::remove_file(&path);

    let missing = std::env::temp_dir().join(format!("ferrox-cli-absent-{}", std::process::id()));
    let output = Command::new(env!("CARGO_BIN_EXE_ferrox-cli"))
        .args([
            "version",
            "--password-file",
            missing.to_str().expect("utf-8"),
        ])
        .output()
        .expect("the cli runs");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("could not read"), "{stderr}");
}
