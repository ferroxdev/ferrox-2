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
