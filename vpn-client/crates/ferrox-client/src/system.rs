//! Operating-system integration that is not the engine: the system proxy
//! switch, login autostart, and the two "show me this" verbs.
//!
//! Every call is best-effort and returns the platform's own error text, because
//! these switches need permissions the app may not have. A failure is reported
//! in the UI; it never takes the tunnel down.

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let mut text = String::from_utf8_lossy(&output.stderr).into_owned();
        if text.trim().is_empty() {
            text = String::from_utf8_lossy(&output.stdout).into_owned();
        }
        Err(format!("{program}: {}", text.trim()))
    }
}

/// Points the system's HTTP, HTTPS and SOCKS proxy at the local front.
pub fn enable_proxy(http_port: u16, socks_port: u16) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        for service in mac_services()? {
            let http = http_port.to_string();
            let socks = socks_port.to_string();
            run(
                "networksetup",
                &["-setwebproxy", &service, "127.0.0.1", &http],
            )?;
            run(
                "networksetup",
                &["-setsecurewebproxy", &service, "127.0.0.1", &http],
            )?;
            run(
                "networksetup",
                &["-setsocksfirewallproxy", &service, "127.0.0.1", &socks],
            )?;
            let _ = run("networksetup", &["-setwebproxystate", &service, "on"]);
            let _ = run("networksetup", &["-setsecurewebproxystate", &service, "on"]);
            let _ = run(
                "networksetup",
                &["-setsocksfirewallproxystate", &service, "on"],
            );
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let http = http_port.to_string();
        let socks = socks_port.to_string();
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy", "mode", "manual"],
        )?;
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"],
        )?;
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy.http", "port", &http],
        )?;
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"],
        )?;
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy.https", "port", &http],
        )?;
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
        )?;
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy.socks", "port", &socks],
        )?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let server = format!(
            "http=127.0.0.1:{http_port};https=127.0.0.1:{http_port};socks=127.0.0.1:{socks_port}"
        );
        run(
            "reg",
            &[
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "1",
                "/f",
            ],
        )?;
        run(
            "reg",
            &[
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                &server,
                "/f",
            ],
        )?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (http_port, socks_port);
        Err("the system proxy switch is not implemented on this platform".to_owned())
    }
}

/// Removes the proxy the app installed. A previous manual proxy is not restored:
/// the app did not capture it, and guessing would be worse than off.
pub fn disable_proxy() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        for service in mac_services()? {
            let _ = run("networksetup", &["-setwebproxystate", &service, "off"]);
            let _ = run(
                "networksetup",
                &["-setsecurewebproxystate", &service, "off"],
            );
            let _ = run(
                "networksetup",
                &["-setsocksfirewallproxystate", &service, "off"],
            );
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        run(
            "gsettings",
            &["set", "org.gnome.system.proxy", "mode", "none"],
        )
        .map(|_| ())
    }
    #[cfg(target_os = "windows")]
    {
        run(
            "reg",
            &[
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ],
        )?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Err("the system proxy switch is not implemented on this platform".to_owned())
    }
}

#[cfg(target_os = "macos")]
fn mac_services() -> Result<Vec<String>, String> {
    let output = run("networksetup", &["-listallnetworkservices"])?;
    let services: Vec<String> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("An asterisk"))
        .filter(|line| !line.starts_with('*'))
        .map(str::to_owned)
        .collect();
    if services.is_empty() {
        return Err("no network service to point at the proxy".to_owned());
    }
    Ok(services)
}

#[cfg(target_os = "macos")]
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(target_os = "linux")]
fn exec_quote(exe: &std::path::Path) -> String {
    let text: String = exe
        .display()
        .to_string()
        .chars()
        .filter(|ch| !ch.is_control())
        .collect();
    if text.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'+' | b'@')
    }) {
        text
    } else {
        format!(
            "\"{}\"",
            text.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('`', "\\`")
                .replace('$', "\\$")
        )
    }
}

/// Writes or removes the login item. The path is this executable, so the item
/// starts the same build the user launched.
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|error| format!("current executable: {error}"))?;
    #[cfg(target_os = "macos")]
    {
        let path = std::env::var_os("HOME")
            .map(|home| {
                std::path::PathBuf::from(home)
                    .join("Library")
                    .join("LaunchAgents")
                    .join("com.ferrox.client.plist")
            })
            .ok_or_else(|| "HOME is not set".to_owned())?;
        if !enabled {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(format!("{}: {error}", path.display())),
            };
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
        }
        let escaped = xml_escape(&exe.display().to_string());
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.ferrox.client</string>
<key>ProgramArguments</key><array><string>{escaped}</string><string>--minimized</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#
        );
        fs::write(&path, plist).map_err(|error| format!("{}: {error}", path.display()))
    }
    #[cfg(target_os = "linux")]
    {
        let path = std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".config"))
            })
            .map(|base| base.join("autostart").join("ferrox.desktop"))
            .ok_or_else(|| "neither XDG_CONFIG_HOME nor HOME is set".to_owned())?;
        if !enabled {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(format!("{}: {error}", path.display())),
            };
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
        }
        let exec = exec_quote(&exe);
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=Ferrox\nExec={exec} --minimized\nX-GNOME-Autostart-enabled=true\n"
        );
        fs::write(&path, entry).map_err(|error| format!("{}: {error}", path.display()))
    }
    #[cfg(target_os = "windows")]
    {
        if enabled {
            run(
                "reg",
                &[
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "Ferrox",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &exe.display().to_string(),
                    "/f",
                ],
            )?;
        } else {
            let _ = run(
                "reg",
                &[
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "Ferrox",
                    "/f",
                ],
            );
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (enabled, exe);
        Err("autostart is not implemented on this platform".to_owned())
    }
}

pub fn open_url(url: &str) -> Result<(), String> {
    if web_scheme(url).is_none() {
        return Err("refusing to open a URL that is not http or https".to_owned());
    }
    #[cfg(target_os = "macos")]
    {
        run("open", &[url]).map(|_| ())
    }
    #[cfg(target_os = "linux")]
    {
        run("xdg-open", &[url]).map(|_| ())
    }
    #[cfg(target_os = "windows")]
    {
        run("rundll32", &["url.dll,FileProtocolHandler", url]).map(|_| ())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = url;
        Err("opening a URL is not implemented on this platform".to_owned())
    }
}

fn web_scheme(url: &str) -> Option<&str> {
    let (scheme, _) = url.split_once("://")?;
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")).then_some(scheme)
}

pub fn reveal(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let text = path.display().to_string();
        run("open", &["-R", &text]).map(|_| ())
    }
    #[cfg(target_os = "linux")]
    {
        let parent = path.parent().unwrap_or(path).display().to_string();
        run("xdg-open", &[&parent]).map(|_| ())
    }
    #[cfg(target_os = "windows")]
    {
        let text = path.display().to_string();
        run("explorer", &[&format!("/select,{text}")]).map(|_| ())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = path;
        Err("revealing a path is not implemented on this platform".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::web_scheme;

    #[test]
    fn only_web_urls_are_opened() {
        assert_eq!(web_scheme("https://a.example/x"), Some("https"));
        assert_eq!(web_scheme("HTTP://a.example"), Some("HTTP"));
        assert_eq!(web_scheme("file:///etc/passwd"), None);
        assert_eq!(web_scheme("javascript:alert(1)"), None);
        assert_eq!(web_scheme("a.example"), None);
    }
}
