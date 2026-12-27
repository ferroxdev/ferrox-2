//! `--link`: one share URL of any engine-supported scheme becomes the outbound
//! the engine dials, so every protocol the GUI can paste works from the CLI too.

use std::collections::BTreeMap;

use serde_json::{Value, json};

#[derive(Clone)]
struct Share {
    userinfo: String,
    host: String,
    port: u16,
    params: BTreeMap<String, String>,
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
            if let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    (bits < 6).then_some(out)
}

/// Split a link's hostport the way Go's `SplitHostPort` does: brackets name an IPv6 host (`[::1]:443`, `[::1]`), one colon splits host/port, and anything else (no colon, or several in a bare IPv6 literal) is the host at the default port. An explicit port must be 1..=65535.
fn split_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), String> {
    let parse_port = |text: &str| -> Result<u16, String> {
        let port: u16 = text
            .parse()
            .map_err(|_| format!("`{text}` is not a port; nothing was started."))?;
        if port == 0 {
            return Err(format!("`{text}` is not a port; nothing was started."));
        }
        Ok(port)
    };
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((inside, "")) => Ok((inside.to_owned(), default_port)),
            Some((inside, after)) => match after.strip_prefix(':') {
                Some(text) => Ok((inside.to_owned(), parse_port(text)?)),
                None => Err(format!(
                    "`{hostport}` is not a host:port; nothing was started."
                )),
            },
            None => Err(format!(
                "`{hostport}` is not a host:port; nothing was started."
            )),
        };
    }
    if hostport.matches(':').count() == 1 {
        let (host, text) = hostport.split_once(':').expect("one colon counted");
        return Ok((host.to_owned(), parse_port(text)?));
    }
    Ok((hostport.to_owned(), default_port))
}

fn split(link: &str) -> Result<Share, String> {
    let (scheme, rest) = link
        .split_once("://")
        .ok_or_else(|| "a share link needs a scheme; nothing was started.".to_owned())?;
    let before_hash = rest.split_once('#').map_or(rest, |(body, _)| body);
    let (before_query, query) = before_hash.split_once('?').unwrap_or((before_hash, ""));
    let (userinfo, hostport) = before_query.rsplit_once('@').unwrap_or(("", before_query));
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "snell" | "ss2022" | "shadowsocks" if !userinfo.is_empty() => 8388,
        "ss" if !userinfo.is_empty() => 8388,
        "ss" | "ss2022" | "shadowsocks" => 0,
        "wg" | "wireguard" => 51820,
        "socks" | "socks5" | "socks5h" => 1080,
        "http" => 80,
        "ssh" => 22,
        _ => 443,
    };
    // Bracket-aware host/port split: `[v6]:port`, `[v6]`, one `host:port`, or a bare host (including an unbracketed IPv6 literal, which keeps the scheme's default port instead of losing its last segment to a port parse).
    let (host, port) = split_host_port(hostport, default_port)?;
    // A legacy `ss://` link carries the whole method:password@host:port body in base64 with no `@`.
    let legacy = userinfo.is_empty()
        && matches!(
            scheme.to_ascii_lowercase().as_str(),
            "ss" | "shadowsocks" | "ss2022"
        )
        && port == 0;
    let (userinfo, host) = if legacy {
        (hostport.to_owned(), String::new())
    } else {
        (userinfo.to_owned(), host)
    };
    if host.is_empty() && !legacy {
        return Err("a share link needs a host; nothing was started.".to_owned());
    }
    if matches!(
        scheme.to_ascii_lowercase().as_str(),
        "vless" | "trojan" | "tuic" | "juicity" | "anytls" | "shadowtls" | "naive"
    ) && userinfo.is_empty()
    {
        return Err(
            "a share link needs credentials for this scheme; nothing was started.".to_owned(),
        );
    }
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(
            percent_decode(key).to_ascii_lowercase(),
            percent_decode(value),
        );
    }
    Ok(Share {
        userinfo: percent_decode(&userinfo),
        host,
        port,
        params,
    })
}

fn get<'a>(share: &'a Share, key: &str) -> Option<&'a str> {
    share
        .params
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn truthy(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "yes" | "on"))
}

fn userinfo(share: &Share) -> (&str, Option<&str>) {
    match share.userinfo.split_once(':') {
        Some((user, pass)) => (user, Some(pass)),
        None => (share.userinfo.as_str(), None),
    }
}

pub fn outbound(link: &str) -> Result<Value, String> {
    // Bound the untrusted input before any parsing allocates proportionally to it (the GUI parser caps at 8 KiB/line; CLI argv has no such bound in code).
    if link.len() > 64 * 1024 {
        return Err("a share link above 64 KiB is refused; nothing was started.".to_owned());
    }
    let link = link.trim();
    let scheme = link
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or_else(|| "a share link needs a scheme; nothing was started.".to_owned())?;
    if scheme == "vmess" {
        return vmess(link);
    }
    let share = split(link)?;
    let value = match scheme.as_str() {
        "vless" => vless_outbound(&share),
        "trojan" => trojan_outbound(&share),
        "ss" | "shadowsocks" | "ss2022" => shadowsocks_outbound(&share)?,
        "hysteria" | "hy" => hysteria_outbound(&share, 1),
        "hysteria2" | "hy2" => hysteria_outbound(&share, 2),
        "tuic" => tuic_outbound(&share),
        "juicity" => juicity_outbound(&share),
        "anytls" => anytls_outbound(&share),
        "shadowtls" => shadowtls_outbound(&share),
        "snell" => snell_outbound(&share),
        "ssh" => ssh_outbound(&share)?,
        "naive" | "naive+https" | "naive+http" => naive_outbound(&share),
        "wireguard" | "wg" => wireguard_outbound(&share)?,
        "socks" | "socks5" | "socks5h" => server_outbound("socks", &share),
        "http" | "https" => server_outbound("http", &share),
        other => {
            return Err(format!(
                "`{other}://` is not a scheme --link converts (vless, vmess, trojan, ss, ss2022, hysteria, hysteria2, tuic, juicity, anytls, shadowtls, snell, ssh, naive, wireguard, socks, http); nothing was started."
            ));
        }
    };
    Ok(value)
}

fn stream_from_share(share: &Share) -> Value {
    let network = get(share, "type")
        .or_else(|| get(share, "network"))
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let security = get(share, "security").map_or_else(
        || {
            if get(share, "pbk").is_some() {
                "reality".to_owned()
            } else if truthy(get(share, "tls")) {
                "tls".to_owned()
            } else {
                "none".to_owned()
            }
        },
        str::to_ascii_lowercase,
    );
    let sni = get(share, "sni")
        .or_else(|| get(share, "host"))
        .unwrap_or(share.host.as_str());
    let mut stream = json!({"network": network, "security": security});
    match security.as_str() {
        "tls" => {
            let mut tls = json!({"serverName": sni});
            if truthy(get(share, "allowinsecure").or_else(|| get(share, "insecure"))) {
                tls["allowInsecure"] = Value::Bool(true);
            }
            if let Some(pin) = get(share, "pinnedpeercertsha256").or_else(|| get(share, "pcs")) {
                tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
            }
            if let Some(alpn) = get(share, "alpn") {
                tls["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
            }
            if let Some(fp) = get(share, "fp").or_else(|| get(share, "fingerprint")) {
                tls["fingerprint"] = Value::String(fp.to_owned());
            }
            if let Some(cs) = get(share, "cs") {
                tls["cipherSuites"] = json!(cs.split(',').collect::<Vec<_>>());
            }
            if let Some(cp) = get(share, "cp") {
                tls["curvePreferences"] = json!(cp.split(',').collect::<Vec<_>>());
            }
            if truthy(get(share, "esr")) {
                tls["enableSessionResumption"] = Value::Bool(true);
            }
            if let Some(vcn) = get(share, "vcn") {
                tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
            }
            if let Some(ech) = get(share, "ech") {
                tls["echConfigList"] = Value::String(ech.to_owned());
            }
            stream["tlsSettings"] = tls;
        }
        "reality" => {
            let mut reality = json!({"serverName": sni});
            if let Some(pbk) = get(share, "pbk").or_else(|| get(share, "publickey")) {
                reality["publicKey"] = Value::String(pbk.to_owned());
            }
            if let Some(sid) = get(share, "sid").or_else(|| get(share, "shortid")) {
                reality["shortId"] = Value::String(sid.to_owned());
            }
            if let Some(spx) = get(share, "spx").or_else(|| get(share, "spiderx")) {
                reality["spiderX"] = Value::String(spx.to_owned());
            }
            if let Some(fp) = get(share, "fp").or_else(|| get(share, "fingerprint")) {
                reality["fingerprint"] = Value::String(fp.to_owned());
            }
            if let Some(pqv) = get(share, "pqv") {
                reality["mldsa65Verify"] = Value::String(pqv.to_owned());
            }
            stream["realitySettings"] = reality;
        }
        _ => {}
    }
    match network.as_str() {
        "ws" | "websocket" => {
            let mut path = get(share, "path").unwrap_or("/").to_owned();
            let mut ws = json!({"path": path.clone()});
            if let Some(ed) = get(share, "ed").and_then(|ed| ed.parse::<u32>().ok()) {
                let separator = if path.contains('?') { '&' } else { '?' };
                path.push(separator);
                path.push_str("ed=");
                path.push_str(&ed.to_string());
                ws["path"] = json!(path);
                ws["maxEarlyData"] = json!(ed);
            }
            if let Some(eh) = get(share, "eh") {
                ws["earlyDataHeaderName"] = json!(eh);
            }
            if let Some(host) = get(share, "host") {
                ws["headers"] = json!({"Host": host});
            }
            stream["wsSettings"] = ws;
        }
        "grpc" => {
            let mut grpc = json!({
                "serviceName": get(share, "servicename").or_else(|| get(share, "path")).unwrap_or("")
            });
            if let Some(authority) = get(share, "authority").or_else(|| get(share, "host")) {
                grpc["authority"] = Value::String(authority.to_owned());
            }
            if get(share, "mode").is_some_and(|mode| mode.eq_ignore_ascii_case("multi")) {
                grpc["multiMode"] = Value::Bool(true);
            }
            stream["grpcSettings"] = grpc;
        }
        "httpupgrade" => {
            stream["httpupgradeSettings"] = json!({
                "path": get(share, "path").unwrap_or("/"),
                "host": get(share, "host").unwrap_or("")
            });
        }
        "xhttp" | "splithttp" => {
            stream["xhttpSettings"] = json!({
                "path": get(share, "path").unwrap_or("/"),
                "host": get(share, "host").unwrap_or(""),
                "mode": get(share, "mode").unwrap_or("auto")
            });
        }
        "http" | "h2" | "h3" => {
            let mut http = json!({"path": get(share, "path").unwrap_or("/")});
            if let Some(host) = get(share, "host") {
                http["host"] = json!([host]);
            }
            stream["httpSettings"] = http;
        }
        "kcp" | "mkcp" => {
            let mut kcp = json!({
                "header": {"type": get(share, "headertype").unwrap_or("none").to_ascii_lowercase()},
                "seed": get(share, "seed").or_else(|| get(share, "path")).unwrap_or("")
            });
            for (key, target) in [
                ("mtu", "mtu"),
                ("tti", "tti"),
                ("uplinkcapacity", "uplinkCapacity"),
                ("downlinkcapacity", "downlinkCapacity"),
                ("congestion", "congestion"),
                ("readbuffersize", "readBufferSize"),
                ("writebuffersize", "writeBufferSize"),
            ] {
                if let Some(raw) = get(share, key)
                    && raw.parse::<u64>().is_ok()
                {
                    kcp[target] = json!(raw.parse::<u64>().unwrap_or(0));
                }
            }
            stream["kcpSettings"] = kcp;
        }
        "quic" => {
            stream["quicSettings"] = json!({
                "security": get(share, "quicsecurity").or_else(|| get(share, "host")).unwrap_or("none").to_ascii_lowercase(),
                "key": get(share, "key").or_else(|| get(share, "path")).unwrap_or(""),
                "header": {"type": get(share, "headertype").unwrap_or("none").to_ascii_lowercase()}
            });
        }
        "tcp" if get(share, "headertype").is_some_and(|kind| kind.eq_ignore_ascii_case("http")) => {
            stream["tcpSettings"] = json!({
                "header": {
                    "type": "http",
                    "request": {
                        "path": [get(share, "path").unwrap_or("/")],
                        "headers": {"Host": [get(share, "host").unwrap_or(share.host.as_str())]}
                    }
                }
            });
        }
        _ => {}
    }
    stream
}

fn vless_outbound(share: &Share) -> Value {
    let (uuid, _) = userinfo(share);
    let mut user = json!({"id": uuid, "encryption": get(share, "encryption").unwrap_or("none")});
    if let Some(flow) = get(share, "flow") {
        user["flow"] = Value::String(flow.to_owned());
    }
    json!({
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": &share.host,
            "port": share.port,
            "users": [user]
        }]},
        "streamSettings": stream_from_share(share)
    })
}

fn vmess(link: &str) -> Result<Value, String> {
    let body = link.split_once("://").map_or(link, |(_, body)| body);
    let body = body.split('#').next().unwrap_or(body);
    if body.split('?').next().unwrap_or(body).contains('@') {
        let share = split(link)?;
        let alter_id = get(&share, "aid")
            .and_then(|aid| aid.parse::<u64>().ok())
            .unwrap_or(0);
        let security = get(&share, "encryption")
            .or_else(|| get(&share, "scy"))
            .unwrap_or("auto");
        return Ok(json!({
            "protocol": "vmess",
            "settings": {"vnext": [{
                "address": &share.host,
                "port": share.port,
                "users": [{
                    "id": &share.userinfo,
                    "alterId": alter_id,
                    "security": security
                }]
            }]},
            "streamSettings": stream_from_share(&share)
        }));
    }
    let bytes = decode_base64(body.trim())
        .ok_or_else(|| "a vmess link body is not base64; nothing was started.".to_owned())?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("a vmess link body is not JSON: {error}"))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default();
    let port = value
        .get("port")
        .and_then(|port| {
            port.as_u64()
                .or_else(|| port.as_str().and_then(|s| s.parse().ok()))
        })
        .and_then(|n| u16::try_from(n).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "a vmess link port is not a port; nothing was started.".to_owned())?;
    let net = text("net").to_ascii_lowercase();
    let tls_on = text("tls").eq_ignore_ascii_case("tls");
    let mut stream = json!({
        "network": if net.is_empty() { "tcp" } else { net.as_str() },
        "security": if tls_on { "tls" } else { "none" }
    });
    if tls_on {
        let mut tls =
            json!({"serverName": if text("sni").is_empty() { text("host") } else { text("sni") }});
        if !text("alpn").is_empty() {
            tls["alpn"] = json!(text("alpn").split(',').collect::<Vec<_>>());
        }
        if !text("fp").is_empty() {
            tls["fingerprint"] = Value::String(text("fp").to_owned());
        }
        stream["tlsSettings"] = tls;
    }
    match net.as_str() {
        "ws" => {
            stream["wsSettings"] = json!({
                "path": if text("path").is_empty() { "/" } else { text("path") },
                "headers": {"Host": text("host")}
            });
        }
        "grpc" => {
            stream["grpcSettings"] = json!({"serviceName": text("path")});
        }
        "httpupgrade" => {
            stream["httpupgradeSettings"] = json!({"path": text("path"), "host": text("host")});
        }
        "http" | "h2" | "h3" => {
            let path = if text("path").is_empty() {
                "/"
            } else {
                text("path")
            };
            let mut http = json!({"path": path});
            if !text("host").is_empty() {
                http["host"] = json!([text("host")]);
            }
            stream["httpSettings"] = http;
        }
        "kcp" => {
            stream["kcpSettings"] = json!({"header": {"type": text("type")}});
        }
        "quic" => {
            stream["quicSettings"] = json!({
                "security": text("host"),
                "key": text("path"),
                "header": {"type": text("type")}
            });
        }
        _ => {}
    }
    Ok(json!({
        "protocol": "vmess",
        "settings": {"vnext": [{
            "address": text("add"),
            "port": port,
            "users": [{
                "id": text("id"),
                "alterId": value
                    .get("aid")
                    .and_then(Value::as_u64)
                    .or_else(|| value.get("aid").and_then(Value::as_str).and_then(|s| s.parse().ok()))
                    .unwrap_or(0),
                "security": if text("scy").is_empty() { "auto" } else { text("scy") }
            }]
        }]},
        "streamSettings": stream
    }))
}

fn trojan_outbound(share: &Share) -> Value {
    // The whole decoded userinfo is the password; a trojan link without `security` is TLS (the reference default), never plaintext.
    let mut owned = share.clone();
    if get(&owned, "security").is_some_and(|security| security.eq_ignore_ascii_case("none")) {
        eprintln!(
            "warning: trojan link asks for plaintext (security=none); the password-equivalent credential will be sniffable"
        );
    }
    if get(&owned, "security").is_none()
        && get(&owned, "tls").is_none()
        && get(&owned, "pbk").is_none()
    {
        owned.params.insert("security".to_owned(), "tls".to_owned());
    }
    json!({
        "protocol": "trojan",
        "settings": {"servers": [{
            "address": &share.host,
            "port": share.port,
            "password": share.userinfo.as_str()
        }]},
        "streamSettings": stream_from_share(&owned)
    })
}

fn shadowsocks_outbound(share: &Share) -> Result<Value, String> {
    let (credentials, host, port) = if share.host.is_empty() || share.port == 0 {
        let decoded = decode_base64(share.userinfo.trim())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        let (credentials, hostport) = decoded.rsplit_once('@').unwrap_or(("", ""));
        let (host, port) = split_host_port(hostport, 8388)?;
        (credentials.to_owned(), host, port)
    } else {
        let decoded = decode_base64(share.userinfo.trim())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_else(|| share.userinfo.clone());
        (decoded, share.host.clone(), share.port)
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&host);
    let (method, password) = credentials.split_once(':').ok_or_else(|| {
        "an ss link is ss://method:password@host:port; nothing was started.".to_owned()
    })?;
    Ok(json!({
        "protocol": "shadowsocks",
        "settings": {"servers": [{
            "address": host,
            "port": port,
            "method": method,
            "password": password
        }]},
        "streamSettings": stream_from_share(share)
    }))
}

fn server_outbound(protocol: &str, share: &Share) -> Value {
    let (user, pass) = userinfo(share);
    let mut server = json!({"address": &share.host, "port": share.port});
    if !user.is_empty() {
        server["users"] = json!([{"user": user, "pass": pass.unwrap_or("")}]);
    }
    // Carry the link's TLS/carrier settings: downstream supports TLS on both lanes, and dropping them here would dial plaintext under a link that asked for TLS.
    json!({"protocol": protocol, "settings": {"servers": [server]}, "streamSettings": stream_from_share(share)})
}

fn hysteria_outbound(share: &Share, version: u8) -> Value {
    let mut settings = json!({
        "version": version,
        "address": &share.host,
        "port": share.port,
        "auth": share.userinfo.as_str()
    });
    if let Some(up) = get(share, "up") {
        settings["up"] = Value::String(up.to_owned());
    }
    if let Some(down) = get(share, "down") {
        settings["down"] = Value::String(down.to_owned());
    }
    let sni = get(share, "sni")
        .or_else(|| get(share, "peer"))
        .unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni, "alpn": ["h3"]});
    if truthy(get(share, "insecure").or_else(|| get(share, "allowinsecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    if let Some(obfs) = get(share, "obfs") {
        tls["obfs"] = Value::String(obfs.to_owned());
    }
    if let Some(obfs_password) = get(share, "obfs-password") {
        tls["obfs-password"] = Value::String(obfs_password.to_owned());
    }
    if let Some(pin) = get(share, "pinnedpeercertsha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
    json!({
        "protocol": "hysteria",
        "settings": settings,
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": tls,
            "hysteriaSettings": {"version": version}
        }
    })
}

fn tuic_outbound(share: &Share) -> Value {
    let (uuid, password) = userinfo(share);
    let mut settings = json!({
        "address": &share.host,
        "port": share.port,
        "uuid": uuid,
        "password": password.unwrap_or("")
    });
    if let Some(mode) = get(share, "udp_relay_mode").or_else(|| get(share, "udp-relay-mode")) {
        settings["udp_relay_mode"] = Value::String(mode.to_owned());
    }
    if let Some(congestion) = get(share, "congestion_control").or_else(|| get(share, "congestion"))
    {
        settings["congestion_control"] = Value::String(congestion.to_owned());
    }
    if truthy(get(share, "zero_rtt_handshake").or_else(|| get(share, "zero-rtt"))) {
        settings["zero_rtt_handshake"] = Value::Bool(true);
    }
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni, "alpn": ["h3"]});
    if truthy(get(share, "allow_insecure").or_else(|| get(share, "insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    if let Some(pin) = get(share, "pinnedpeercertsha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
    json!({
        "protocol": "tuic",
        "settings": settings,
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn juicity_outbound(share: &Share) -> Value {
    let (uuid, password) = userinfo(share);
    let mut settings = json!({
        "address": &share.host,
        "port": share.port,
        "uuid": uuid,
        "password": password.unwrap_or("")
    });
    if let Some(congestion) = get(share, "congestion_control").or_else(|| get(share, "congestion"))
    {
        settings["congestion_control"] = Value::String(congestion.to_owned());
    }
    if let Some(rtt) = get(share, "enable_0rtt").or_else(|| get(share, "zero-rtt")) {
        let rtt = rtt.trim().to_ascii_lowercase();
        settings["enable_0rtt"] =
            Value::Bool(!matches!(rtt.as_str(), "0" | "f" | "false" | "no" | "off"));
    }
    if let Some(interval) = get(share, "keep_alive_interval")
        .or_else(|| get(share, "heartbeat"))
        .and_then(|value| value.parse::<u64>().ok())
    {
        settings["keep_alive_interval"] = Value::from(interval);
    }
    if let Some(pin) =
        get(share, "pinned_certchain_sha256").or_else(|| get(share, "pinnedcertchainsha256"))
    {
        settings["pinned_certchain_sha256"] = Value::String(pin.to_owned());
    }
    if truthy(get(share, "underlay")) {
        settings["underlay"] = Value::Bool(true);
    }
    let sni = get(share, "sni")
        .or_else(|| get(share, "peer"))
        .unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni, "alpn": ["h3"]});
    if truthy(
        get(share, "allow_insecure")
            .or_else(|| get(share, "allowinsecure"))
            .or_else(|| get(share, "insecure"))
            .or_else(|| get(share, "skipverify")),
    ) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    if let Some(pin) = get(share, "pinnedpeercertsha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
    json!({
        "protocol": "juicity",
        "settings": settings,
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn anytls_outbound(share: &Share) -> Value {
    let (user, rest) = userinfo(share);
    let password = rest.unwrap_or(user);
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni});
    if truthy(get(share, "insecure").or_else(|| get(share, "allow_insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    if let Some(pin) = get(share, "pinnedpeercertsha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
    let mut settings = json!({
        "servers": [{
            "address": &share.host,
            "port": share.port,
            "password": password,
        }]
    });
    if let Some(client) = get(share, "client").or_else(|| get(share, "client_metadata")) {
        settings["client"] = Value::String(client.to_owned());
    }
    if let Some(padding) = get(share, "padding_scheme").or_else(|| get(share, "padding-scheme")) {
        settings["padding_scheme"] = Value::String(padding.to_owned());
    }
    json!({
        "protocol": "anytls",
        "settings": settings,
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn shadowtls_outbound(share: &Share) -> Value {
    let (user, rest) = userinfo(share);
    let password = rest.unwrap_or(user);
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut server = json!({
        "server": &share.host,
        "server_port": share.port,
        "password": password,
    });
    if let Some(version) = get(share, "version").and_then(|value| value.parse::<u64>().ok()) {
        server["version"] = Value::from(version);
    }
    let mut tls = json!({"serverName": sni});
    if truthy(get(share, "insecure").or_else(|| get(share, "allow_insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(pin) = get(share, "pinnedpeercertsha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    json!({
        "protocol": "shadowtls",
        "settings": {"servers": [server]},
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn snell_outbound(share: &Share) -> Value {
    let psk = if share.userinfo.is_empty() {
        get(share, "psk").unwrap_or_default().to_owned()
    } else {
        share.userinfo.clone()
    };
    let version = get(share, "version")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(4);
    let mut settings = json!({
        "version": version,
        "psk": psk,
        "server": &share.host,
        "server_port": share.port,
    });
    if let Some(userkey) = get(share, "userkey").or_else(|| get(share, "user_key")) {
        settings["userkey"] = Value::String(userkey.to_owned());
    }
    if truthy(get(share, "reuse")) {
        settings["reuse"] = Value::Bool(true);
    }
    if let Some(obfs) = get(share, "obfs").or_else(|| get(share, "obfs_mode")) {
        settings["obfs_mode"] = Value::String(obfs.to_owned());
    }
    if let Some(host) = get(share, "obfs-host").or_else(|| get(share, "obfs_host")) {
        settings["obfs_host"] = Value::String(host.to_owned());
    }
    if let Some(uri) = get(share, "obfs-uri").or_else(|| get(share, "obfs_uri")) {
        settings["obfs_uri"] = Value::String(uri.to_owned());
    }
    if let Some(mode) = get(share, "mode") {
        settings["mode"] = Value::String(mode.to_owned());
    }
    json!({"protocol": "snell", "settings": settings})
}

fn ssh_outbound(share: &Share) -> Result<Value, String> {
    let (user, password) = userinfo(share);
    if user.is_empty() {
        return Err("an ssh link needs a user; nothing was started.".to_owned());
    }
    if share.host.is_empty() {
        return Err("an ssh link needs a host; nothing was started.".to_owned());
    }
    let mut settings = json!({
        "address": &share.host,
        "port": share.port,
        "user": user,
    });
    if let Some(password) = password.filter(|value| !value.is_empty()) {
        settings["password"] = Value::String(password.to_owned());
    }
    if let Some(key) = get(share, "private_key") {
        settings["private_key"] = Value::String(key.to_owned());
    }
    if let Some(path) = get(share, "private_key_path") {
        settings["private_key_path"] = Value::String(path.to_owned());
    }
    if let Some(passphrase) = get(share, "private_key_passphrase") {
        settings["private_key_passphrase"] = Value::String(passphrase.to_owned());
    }
    if get(share, "host_key").is_none() {
        eprintln!(
            "warning: ssh link carries no host_key pin; the SSH host is unauthenticated encryption only"
        );
    }
    if let Some(host_key) = get(share, "host_key") {
        settings["host_key"] = json!(
            host_key
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .collect::<Vec<_>>()
        );
    }
    if let Some(algorithms) = get(share, "host_key_algorithms") {
        settings["host_key_algorithms"] = json!(
            algorithms
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .collect::<Vec<_>>()
        );
    }
    for name in ["client_version", "cipher", "mac", "kex_algorithm"] {
        if let Some(value) = get(share, name) {
            settings[name] = Value::String(value.to_owned());
        }
    }
    Ok(json!({"protocol": "ssh", "settings": settings}))
}

fn naive_outbound(share: &Share) -> Value {
    let (username, password) = userinfo(share);
    let sni = get(share, "sni").unwrap_or(share.host.as_str());
    let mut tls = json!({"serverName": sni});
    if truthy(get(share, "insecure").or_else(|| get(share, "allow_insecure"))) {
        tls["allowInsecure"] = Value::Bool(true);
    }
    if let Some(ech) = get(share, "ech") {
        tls["echConfigList"] = Value::String(ech.to_owned());
    }
    if let Some(pin) = get(share, "pinnedpeercertsha256").or_else(|| get(share, "pcs")) {
        tls["pinnedPeerCertSha256"] = Value::String(pin.to_owned());
    }
    if let Some(vcn) = get(share, "vcn") {
        tls["verifyPeerCertByName"] = Value::String(vcn.to_owned());
    }
    json!({
        "protocol": "naive",
        "settings": {
            "servers": [{
                "address": &share.host,
                "port": share.port,
                "username": username,
                "password": password.unwrap_or(""),
            }]
        },
        "streamSettings": {"security": "tls", "tlsSettings": tls}
    })
}

fn wireguard_outbound(share: &Share) -> Result<Value, String> {
    let secret = share.userinfo.as_str();
    if secret.is_empty() {
        return Err("a wireguard link needs a private key; nothing was started.".to_owned());
    }
    let public = get(share, "publickey")
        .or_else(|| get(share, "public-key"))
        .or_else(|| get(share, "peer"))
        .ok_or_else(|| "a wireguard link needs `publickey`; nothing was started.".to_owned())?;
    let endpoint = get(share, "endpoint").map_or_else(
        || {
            if share.host.contains(':') {
                format!("[{}]:{}", share.host, share.port)
            } else {
                format!("{}:{}", share.host, share.port)
            }
        },
        str::to_owned,
    );
    let mut settings = json!({
        "secretKey": secret,
        "address": get(share, "address").map_or_else(|| vec!["10.0.0.2/32".to_owned()], |value| value.split(',').map(str::to_owned).collect::<Vec<_>>()),
        "peers": [{"publicKey": public, "endpoint": endpoint}]
    });
    if let Some(psk) = get(share, "presharedkey")
        .or_else(|| get(share, "pre-shared-key"))
        .or_else(|| get(share, "psk"))
    {
        settings["peers"][0]["preSharedKey"] = Value::String(psk.to_owned());
    }
    if let Some(reserved) = get(share, "reserved") {
        // Every part must be a byte: dropping invalid parts would shift the remaining bytes' positions in the WireGuard reserved field.
        let mut bytes = Vec::new();
        for part in reserved.split(',') {
            let byte: u64 = part.trim().parse().map_err(|_| {
                "a wg link reserved entry is not a byte; nothing was started.".to_owned()
            })?;
            if byte > 255 {
                return Err(
                    "a wg link reserved entry is not a byte; nothing was started.".to_owned(),
                );
            }
            bytes.push(byte);
        }
        settings["peers"][0]["reserved"] = json!(bytes);
    }
    if let Some(allowed) = get(share, "allowedips") {
        settings["peers"][0]["allowedIPs"] =
            json!(allowed.split(',').map(str::trim).collect::<Vec<_>>());
    }
    if let Some(mtu_text) = get(share, "mtu") {
        let mtu: u16 = mtu_text.parse().map_err(|_| {
            "a wg link mtu is not a port-sized number; nothing was started.".to_owned()
        })?;
        if mtu == 0 {
            return Err(
                "a wg link mtu is not a port-sized number; nothing was started.".to_owned(),
            );
        }
        settings["mtu"] = json!(mtu);
    }
    if let Some(keepalive) = get(share, "persistentkeepalive")
        .or_else(|| get(share, "keepalive"))
        .and_then(|value| value.parse::<u64>().ok())
    {
        settings["peers"][0]["keepAlive"] = json!(keepalive);
    }
    Ok(json!({"protocol": "wireguard", "settings": settings}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protocol(value: &Value) -> &str {
        value["protocol"].as_str().unwrap_or_default()
    }

    #[test]
    fn portless_links_use_their_scheme_defaults() {
        let snell = outbound("snell://the-psk@example.com#S").expect("snell");
        assert_eq!(snell["settings"]["server_port"], 8388);
        let http = outbound("http://example.com#H").expect("http");
        assert_eq!(http["settings"]["servers"][0]["port"], 80);
    }

    #[test]
    fn a_legacy_shadowsocks_ipv6_host_loses_its_brackets() {
        let body = encode_base64(b"aes-256-gcm:the-password@[::1]:8388");
        let value = outbound(&format!("ss://{body}#legacy")).expect("parses");
        assert_eq!(value["settings"]["servers"][0]["address"], "::1");
        assert_eq!(value["settings"]["servers"][0]["port"], 8388);
    }

    #[test]
    fn a_legacy_shadowsocks_link_carries_its_whole_body() {
        let body = encode_base64(b"aes-256-gcm:the-password@example.com:8388");
        for scheme in ["ss", "ss2022", "shadowsocks"] {
            let value = outbound(&format!("{scheme}://{body}#legacy")).expect("parses");
            assert_eq!(protocol(&value), "shadowsocks");
            assert_eq!(value["settings"]["servers"][0]["address"], "example.com");
            assert_eq!(value["settings"]["servers"][0]["port"], 8388);
            assert_eq!(value["settings"]["servers"][0]["method"], "aes-256-gcm");
            assert_eq!(value["settings"]["servers"][0]["password"], "the-password");
        }
    }

    #[test]
    fn a_snell_link_becomes_a_snell_outbound() {
        let value = outbound(
            "snell://the-psk@example.com:8388?version=5&obfs=http&obfs-host=cdn.example&reuse=true",
        )
        .expect("parses");
        assert_eq!(protocol(&value), "snell");
        assert_eq!(value["settings"]["psk"], "the-psk");
        assert_eq!(value["settings"]["server"], "example.com");
        assert_eq!(value["settings"]["server_port"], 8388);
        assert_eq!(value["settings"]["version"], 5);
        assert_eq!(value["settings"]["obfs_mode"], "http");
        assert_eq!(value["settings"]["obfs_host"], "cdn.example");
        assert_eq!(value["settings"]["reuse"], true);
    }

    #[test]
    fn a_tuic_link_becomes_a_tuic_outbound() {
        let value = outbound("tuic://11111111-1111-1111-1111-111111111111:pw@example.com:443?sni=edge.example&congestion_control=bbr")
            .expect("parses");
        assert_eq!(protocol(&value), "tuic");
        assert_eq!(
            value["settings"]["uuid"],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(value["settings"]["password"], "pw");
        assert_eq!(value["settings"]["congestion_control"], "bbr");
        assert_eq!(
            value["streamSettings"]["tlsSettings"]["serverName"],
            "edge.example"
        );
    }

    #[test]
    fn a_juicity_link_becomes_a_juicity_outbound() {
        let value = outbound("juicity://11111111-1111-1111-1111-111111111111:pw@example.com:443?peer=edge.example&congestion_control=cubic&heartbeat=15&underlay=1&skipVerify=1&pinned_certchain_sha256=y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA%3D")
            .expect("parses");
        assert_eq!(protocol(&value), "juicity");
        assert_eq!(
            value["settings"]["uuid"],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(value["settings"]["password"], "pw");
        assert_eq!(value["settings"]["congestion_control"], "cubic");
        assert_eq!(value["settings"]["keep_alive_interval"], 15);
        assert_eq!(
            value["settings"]["pinned_certchain_sha256"],
            "y6a_I2P07FuA8XjUdFWfxZFoPSVK4V63XiVdRX2LseA="
        );
        assert_eq!(value["settings"]["underlay"], true);
        let off = outbound("juicity://u:p@h:1?enable_0rtt=OFF").expect("parses");
        assert_eq!(off["settings"]["enable_0rtt"], false);
        assert_eq!(value["streamSettings"]["security"], "tls");
        assert_eq!(
            value["streamSettings"]["tlsSettings"]["serverName"],
            "edge.example"
        );
        assert_eq!(
            value["streamSettings"]["tlsSettings"]["allowInsecure"],
            true
        );
    }

    #[test]
    fn an_anytls_link_becomes_an_anytls_outbound() {
        let value = outbound("anytls://pw@example.com:443?sni=edge.example").expect("parses");
        assert_eq!(protocol(&value), "anytls");
        assert_eq!(value["settings"]["servers"][0]["password"], "pw");
    }

    #[test]
    fn a_shadowtls_link_carries_its_version() {
        let value =
            outbound("shadowtls://pw@example.com:443?version=3&sni=edge.example").expect("parses");
        assert_eq!(protocol(&value), "shadowtls");
        assert_eq!(value["settings"]["servers"][0]["version"], 3);
    }

    #[test]
    fn a_vless_link_with_reality_keeps_the_public_key() {
        let value = outbound("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=KEY&sid=ab&type=ws&path=/ws#n")
            .expect("parses");
        assert_eq!(protocol(&value), "vless");
        assert_eq!(value["streamSettings"]["security"], "reality");
        assert_eq!(
            value["streamSettings"]["realitySettings"]["publicKey"],
            "KEY"
        );
        assert_eq!(value["streamSettings"]["wsSettings"]["path"], "/ws");
    }

    /// A trojan link without `security` is TLS with the whole decoded userinfo as its password (the reference default): never plaintext, never truncated at an encoded colon.
    #[test]
    fn a_trojan_link_without_security_is_tls_with_the_full_password() {
        let value = outbound("trojan://p%40ss%3Aword@example.com:443#x").expect("parses");
        assert_eq!(protocol(&value), "trojan");
        assert_eq!(value["settings"]["servers"][0]["password"], "p@ss:word");
        assert_eq!(value["streamSettings"]["security"], "tls");
    }

    /// The pinned-certificate hash survives conversion into tlsSettings instead of silently widening trust to any CA-valid cert.
    #[test]
    fn a_tls_pin_survives_share_conversion() {
        let value = outbound(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&pinnedPeerCertSha256=AB12CD",
        )
        .expect("parses");
        assert_eq!(
            value["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"],
            "AB12CD"
        );
    }

    /// The bespoke TLS builders (hysteria, tuic, anytls, shadowtls, naive) carry the pin too: dropping it would silently widen trust to any CA-valid certificate for that host.
    #[test]
    fn a_tls_pin_survives_the_bespoke_builders() {
        for link in [
            "hysteria2://pw@example.com:443?pinnedPeerCertSha256=AB12",
            "tuic://11111111-1111-1111-1111-111111111111:pw@example.com:443?pinnedPeerCertSha256=AB12",
            "anytls://pw@example.com:443?pinnedPeerCertSha256=AB12",
            "shadowtls://pw@example.com:443?pinnedPeerCertSha256=AB12",
            "naive+https://user:pass@example.com:443?pinnedPeerCertSha256=AB12",
        ] {
            let value = outbound(link).expect("parses");
            assert_eq!(
                value["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"], "AB12",
                "{link}"
            );
        }
    }

    /// A socks/http link's TLS request reaches the outbound: dialing plaintext under a link that asked for TLS exposes credentials the link meant to protect.
    #[test]
    fn a_socks_link_keeps_its_tls_settings() {
        let value =
            outbound("socks://u:p@example.com:1080?security=tls&sni=edge.example").expect("parses");
        assert_eq!(value["streamSettings"]["security"], "tls");
        assert_eq!(
            value["streamSettings"]["tlsSettings"]["serverName"],
            "edge.example"
        );
    }

    /// The base64 `VMess` spellings are case-insensitive like the standard URI path: `TLS`/`WS` must not downgrade to plaintext TCP.
    #[test]
    fn a_vmess_base64_link_honors_uppercase_net_and_tls() {
        let json = r#"{"v":"2","add":"example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"WS","path":"/ws","host":"cdn.example","tls":"TLS"}"#;
        let link = format!("vmess://{}", encode_base64(json.as_bytes()));
        let value = outbound(&link).expect("parses");
        assert_eq!(value["streamSettings"]["network"], "ws");
        assert_eq!(value["streamSettings"]["security"], "tls");
        assert_eq!(
            value["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example"
        );
    }

    /// An empty host or empty credentials is a malformed link, not a dialable outbound to a null address.
    #[test]
    fn a_link_needs_a_host_and_credentials() {
        assert!(outbound("vless://11111111-1111-1111-1111-111111111111@:443").is_err());
        assert!(outbound("trojan://@example.com:443").is_err());
        assert!(outbound("vless://@example.com:443").is_err());
    }

    /// An oversized link refuses before parsing allocates proportionally to it.
    #[test]
    fn an_oversized_link_is_refused() {
        let link = format!("vless://{}@example.com:443", "u".repeat(70_000));
        assert!(outbound(&link).is_err());
    }

    /// Canonical camelCase share parameters (serviceName, allowInsecure) and uppercase values convert the same as their lowercase spellings.
    #[test]
    fn camel_case_share_parameters_are_honored() {
        let value = outbound(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=TLS&type=GRPC&serviceName=svc&allowInsecure=1",
        )
        .expect("parses");
        assert_eq!(value["streamSettings"]["network"], "grpc");
        assert_eq!(
            value["streamSettings"]["grpcSettings"]["serviceName"],
            "svc"
        );
        assert_eq!(
            value["streamSettings"]["tlsSettings"]["allowInsecure"],
            true
        );
    }

    /// A hysteria2 salamander password reaches tlsSettings, without which the carrier is refused at dial time.
    #[test]
    fn a_hysteria2_obfs_password_survives_share_conversion() {
        let value = outbound(
            "hysteria2://pw@example.com:443?obfs=salamander&obfs-password=secret&insecure=1",
        )
        .expect("parses");
        assert_eq!(value["streamSettings"]["tlsSettings"]["obfs"], "salamander");
        assert_eq!(
            value["streamSettings"]["tlsSettings"]["obfs-password"],
            "secret"
        );
    }

    /// `WireGuard` share fields (preshared key, reserved bytes, allowed IPs) survive, and an IPv6 endpoint is bracketed.
    #[test]
    fn a_wireguard_link_keeps_psk_reserved_allowed_and_brackets_ipv6() {
        let value = outbound(
            "wg://privkey@[::1]:51820?publickey=PK&presharedkey=PSK&reserved=1,2,3&allowedIPs=10.0.0.0/24",
        )
        .expect("parses");
        let peer = &value["settings"]["peers"][0];
        assert_eq!(peer["endpoint"], "[::1]:51820");
        assert_eq!(peer["preSharedKey"], "PSK");
        assert!(peer.get("reserved").is_none());
        assert_eq!(value["settings"]["reserved"], json!([1, 2, 3]));
        assert_eq!(peer["allowedIPs"], json!(["10.0.0.0/24"]));
    }

    #[test]
    fn a_hysteria_auth_keeps_an_encoded_colon() {
        let value = outbound("hysteria2://user%3Apass@example.com:443#hysteria").expect("parses");
        assert_eq!(value["settings"]["auth"], "user:pass");
    }

    /// An uppercase VMESS scheme strips like the lowercase one.
    #[test]
    fn an_uppercase_vmess_scheme_parses() {
        let json = r#"{"v":"2","add":"example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"tcp","tls":""}"#;
        let link = format!("VMESS://{}", encode_base64(json.as_bytes()));
        let value = outbound(&link).expect("parses");
        assert_eq!(protocol(&value), "vmess");
    }

    /// An unknown scheme is refused by the builder itself, so `up --link` can reject it before stopping a running lane.
    #[test]
    fn an_unknown_scheme_is_refused_by_the_builder() {
        assert!(outbound("nosuch://u@example.com:443").is_err());
    }

    #[test]
    fn a_standard_vmess_uri_reads_its_query_instead_of_base64() {
        let link = concat!(
            "vmess://11111111-2222-3333-4444-555555555555@example.com:443",
            "?type=ws&security=tls&sni=example.com&host=example.com&path=%2Fv",
            "&encryption=aes-128-gcm#standard"
        );
        let value = outbound(link).expect("parses");
        assert_eq!(protocol(&value), "vmess");
        assert_eq!(value["settings"]["vnext"][0]["address"], "example.com");
        assert_eq!(value["settings"]["vnext"][0]["port"], 443);
        assert_eq!(
            value["settings"]["vnext"][0]["users"][0]["id"],
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(
            value["settings"]["vnext"][0]["users"][0]["security"],
            "aes-128-gcm"
        );
        assert_eq!(value["streamSettings"]["network"], "ws");
        assert_eq!(value["streamSettings"]["wsSettings"]["path"], "/v");
        assert_eq!(value["streamSettings"]["security"], "tls");
    }

    #[test]
    fn a_standard_vmess_uri_without_a_query_is_plain_tcp() {
        let value = outbound("vmess://11111111-2222-3333-4444-555555555555@192.0.2.18:80#plain")
            .expect("parses");
        assert_eq!(value["settings"]["vnext"][0]["address"], "192.0.2.18");
        assert_eq!(value["settings"]["vnext"][0]["port"], 80);
        assert_eq!(
            value["settings"]["vnext"][0]["users"][0]["security"],
            "auto"
        );
        assert_eq!(value["streamSettings"]["network"], "tcp");
        assert_eq!(value["streamSettings"]["security"], "none");
    }

    #[test]
    fn a_vmess_link_decodes_its_base64_body() {
        let json = r#"{"v":"2","ps":"N","add":"example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"ws","path":"/ws","host":"example.com","tls":"tls"}"#;
        let link = format!("vmess://{}", encode_base64(json.as_bytes()));
        let value = outbound(&link).expect("parses");
        assert_eq!(protocol(&value), "vmess");
        assert_eq!(value["settings"]["vnext"][0]["address"], "example.com");
        assert_eq!(value["settings"]["vnext"][0]["port"], 443);
        assert_eq!(value["streamSettings"]["network"], "ws");
        assert_eq!(value["streamSettings"]["security"], "tls");
    }

    fn encode_base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let second = *chunk.get(1).unwrap_or(&0);
            let third = *chunk.get(2).unwrap_or(&0);
            let n = (u32::from(chunk[0]) << 16) | (u32::from(second) << 8) | u32::from(third);
            let digit = |shift: u32| ALPHABET[((n >> shift) & 63) as usize] as char;
            out.push(digit(18));
            out.push(digit(12));
            out.push(if chunk.len() > 1 { digit(6) } else { '=' });
            out.push(if chunk.len() > 2 { digit(0) } else { '=' });
        }
        out
    }

    #[test]
    fn a_kcp_link_reads_a_camel_case_header_type() {
        let value = outbound(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=kcp&headerType=WeChat-Video",
        )
        .expect("parses");
        assert_eq!(
            value["streamSettings"]["kcpSettings"]["header"]["type"],
            "wechat-video"
        );
    }

    #[test]
    fn an_unknown_scheme_is_refused_by_name() {
        let error = outbound("hiddify://whatever").expect_err("refused");
        assert!(error.contains("hiddify://"));
    }
}

#[cfg(test)]
mod ssh_tests {
    use super::*;

    #[test]
    fn an_ssh_link_becomes_an_ssh_outbound() {
        let value = outbound(
            "ssh://root:pw@example.com?host_key=ssh-ed25519%20AAAA&host_key_algorithms=ssh-ed25519,rsa-sha2-256&client_version=SSH-2.0-Test",
        )
        .expect("parses");
        assert_eq!(value["protocol"], "ssh");
        assert_eq!(value["settings"]["address"], "example.com");
        assert_eq!(value["settings"]["port"], 22);
        assert_eq!(value["settings"]["user"], "root");
        assert_eq!(value["settings"]["password"], "pw");
        assert_eq!(value["settings"]["client_version"], "SSH-2.0-Test");
        assert_eq!(value["settings"]["host_key"][0], "ssh-ed25519 AAAA");
        assert_eq!(value["settings"]["host_key_algorithms"][1], "rsa-sha2-256");
    }

    #[test]
    fn an_ssh_link_splits_a_host_key_list() {
        let value = outbound("ssh://root@example.com?host_key=ssh-ed25519%20AAAA,ssh-rsa%20BBBB")
            .expect("parses");
        assert_eq!(value["settings"]["host_key"][0], "ssh-ed25519 AAAA");
        assert_eq!(value["settings"]["host_key"][1], "ssh-rsa BBBB");
    }

    #[test]
    fn an_ssh_link_needs_a_user_and_a_host() {
        assert!(outbound("ssh://example.com").is_err());
        assert!(outbound("ssh://root@").is_err());
    }
}
