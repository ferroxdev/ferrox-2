use crate::json::Json;
use ferrox_core::finalmask::Range;
use ferrox_core::kcp::{
    Item, Items, NoisePacket, NoiseSegment, NoiseSource, NoiseStage, SegmentKind,
};
use mlua::{
    Error as LuaError, HookTriggers, Lua, LuaOptions, StdLib, UserData, UserDataMethods, Value,
    Variadic, VmState,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const MAX_PACKETS: usize = 64;
const MAX_BYTES: usize = 65_535;
const MAX_VALUE: f64 = 65_535.0;
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub(crate) struct NoiseConfig {
    pub(crate) reset: Range,
    pub(crate) source: Arc<dyn NoiseSource>,
}

impl std::fmt::Debug for NoiseConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NoiseConfig")
            .field("reset", &self.reset)
            .finish_non_exhaustive()
    }
}

impl NoiseConfig {
    pub(crate) fn stage(
        &self,
        inner: ferrox_core::kcp::Mask,
        inner_noise: Option<Arc<NoiseStage>>,
    ) -> Arc<NoiseStage> {
        Arc::new(NoiseStage::new(
            Arc::clone(&self.source),
            self.reset,
            inner,
            inner_noise,
        ))
    }
}

/// Parse one `finalmask.udp` `noise` entry. `None` refuses the carrier rather
/// than dialing with a script or packet the reference would reject.
pub(crate) fn parse(settings: Option<&Json>) -> Option<NoiseConfig> {
    let settings = settings?;
    let reset = match settings.get("reset") {
        None | Some(Json::Null) => Range::ordered(0, 0),
        Some(value) => int32_range(value)?,
    };
    let script = match settings.get("script") {
        None | Some(Json::Null) => "",
        Some(value) => value.as_str()?,
    };
    let noise = match settings.get("noise") {
        None | Some(Json::Null) => Vec::new(),
        Some(value) => value.as_arr()?.to_vec(),
    };
    if !script.is_empty() {
        if !noise.is_empty() {
            return None;
        }
        let source = ScriptNoise::load(script).ok()?;
        return Some(NoiseConfig {
            reset,
            source: Arc::new(source),
        });
    }
    let items = noise.iter().map(parse_item).collect::<Option<Vec<_>>>()?;
    Some(NoiseConfig {
        reset,
        source: Arc::new(Items::new(items)),
    })
}

fn parse_item(item: &Json) -> Option<Item> {
    let rand = match item.get("rand") {
        None | Some(Json::Null) => Range::ordered(0, 0),
        Some(value) => int32_range(value)?,
    };
    let delay = match item.get("delay") {
        None | Some(Json::Null) => Range::ordered(0, 0),
        Some(value) => int32_range(value)?,
    };
    let kind = item
        .get("type")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_lowercase();
    let packet = item.get("packet");
    if packet.is_some_and(|value| !matches!(value, Json::Null)) && rand.high > 0 {
        return None;
    }
    if kind == "exp" {
        let exp = packet.and_then(Json::as_str)?;
        return Some(Item {
            segments: parse_exp(exp)?,
            packet: Vec::new(),
            rand,
            rand_range: Range::ordered(0, 255),
            delay,
        });
    }
    let rand_range = match item.get("randRange") {
        None | Some(Json::Null) => Range::ordered(0, 255),
        Some(value) => int32_range(value)?,
    };
    if rand_range.low < 0 || rand_range.high > 255 {
        return None;
    }
    Some(Item {
        segments: Vec::new(),
        packet: parse_bytes(packet, &kind)?,
        rand,
        rand_range,
        delay,
    })
}

fn parse_bytes(packet: Option<&Json>, kind: &str) -> Option<Vec<u8>> {
    match kind {
        "" | "array" => match packet {
            None | Some(Json::Null) => Some(Vec::new()),
            Some(Json::Str(text)) => decode_base64(text),
            Some(Json::Arr(items)) => items
                .iter()
                .map(|item| u8::try_from(item.as_u32()?).ok())
                .collect(),
            Some(_) => None,
        },
        "str" => packet
            .and_then(Json::as_str)
            .map(|text| text.as_bytes().to_vec()),
        "hex" => packet.and_then(Json::as_str).and_then(decode_hex),
        "base64" => packet.and_then(Json::as_str).and_then(decode_base64),
        _ => None,
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

fn int32_range(value: &Json) -> Option<Range> {
    match value {
        Json::Num(n) if n.fract() == 0.0 && (-2_147_483_648.0..=2_147_483_647.0).contains(n) => {
            Some(Range::ordered(*n as i64, *n as i64))
        }
        Json::Str(text) => range_text(text),
        _ => None,
    }
}

fn range_text(text: &str) -> Option<Range> {
    if let Ok(single) = text.parse::<i64>() {
        return Some(Range::ordered(single, single));
    }
    if text.is_empty() {
        return Some(Range::ordered(0, 0));
    }
    let leading = text.starts_with('-');
    let mut parts = text.strip_prefix('-').unwrap_or(text).splitn(2, '-');
    let low = parts.next()?.parse::<i64>().ok()?;
    let high = parts.next()?.parse::<i64>().ok()?;
    Some(Range::ordered(if leading { -low } else { low }, high))
}

fn parse_exp(exp: &str) -> Option<Vec<NoiseSegment>> {
    let pattern = regex::Regex::new(r"<\s*([a-z]+)(?:\s+([^>]*?))?\s*>").ok()?;
    let mut segments = Vec::new();
    let mut last = 0;
    for found in pattern.find_iter(exp) {
        if !exp[last..found.start()].trim().is_empty() {
            return None;
        }
        let captures = pattern.captures(found.as_str())?;
        let key = captures.get(1)?.as_str();
        let arg = captures.get(2).map_or("", |capture| capture.as_str());
        segments.push(segment(key, arg)?);
        last = found.end();
    }
    if !exp[last..].trim().is_empty() || segments.is_empty() {
        return None;
    }
    Some(segments)
}

fn segment(key: &str, arg: &str) -> Option<NoiseSegment> {
    let size = |kind| {
        let range = range_text(arg)?;
        if range.low < 0 || range.high < range.low || range.high > 65_535 {
            return None;
        }
        Some(NoiseSegment {
            kind,
            bytes: Vec::new(),
            // The reference draws a segment with `MaxSize + 1`, so store that exclusive top.
            size: Range::ordered(range.low, range.high + 1),
        })
    };
    match key {
        "b" => {
            let hex = arg
                .split_whitespace()
                .collect::<String>()
                .trim_start_matches("0x")
                .trim_start_matches("0X")
                .to_owned();
            if hex.is_empty() {
                return None;
            }
            Some(NoiseSegment {
                kind: SegmentKind::Bytes,
                bytes: decode_hex(&hex)?,
                size: Range::ordered(0, 0),
            })
        }
        "r" => size(SegmentKind::Random),
        "rc" => size(SegmentKind::RandomAscii),
        "rd" => size(SegmentKind::RandomDigit),
        "t" if arg.is_empty() => Some(NoiseSegment {
            kind: SegmentKind::Timestamp,
            bytes: Vec::new(),
            size: Range::ordered(0, 0),
        }),
        "c" if arg.is_empty() => Some(NoiseSegment {
            kind: SegmentKind::Counter,
            bytes: Vec::new(),
            size: Range::ordered(0, 0),
        }),
        "n" if arg.is_empty() => Some(NoiseSegment {
            kind: SegmentKind::Nonce,
            bytes: Vec::new(),
            size: Range::ordered(0, 0),
        }),
        _ => None,
    }
}

#[derive(Default)]
struct PlanState {
    packets: Mutex<Vec<NoisePacket>>,
    bytes: AtomicUsize,
}

struct Plan(Arc<PlanState>);

impl Plan {
    fn push(&self, bytes: Vec<u8>, delay: Option<f64>) -> mlua::Result<()> {
        let delay = parse_delay(delay)?;
        let mut packets = self
            .0
            .packets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if packets.len() >= MAX_PACKETS {
            return Err(LuaError::RuntimeError(format!(
                "the plan takes at most {MAX_PACKETS} packets per call"
            )));
        }
        let total = self.0.bytes.load(Ordering::Relaxed) + bytes.len();
        if total > MAX_BYTES {
            return Err(LuaError::RuntimeError(format!(
                "the plan takes at most {MAX_BYTES} bytes of noise per call"
            )));
        }
        self.0.bytes.store(total, Ordering::Relaxed);
        packets.push(NoisePacket { bytes, delay });
        Ok(())
    }
}

impl UserData for Plan {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method(
            "Add",
            |_, this, (packet, delay): (mlua::LuaString, Option<f64>)| {
                this.push(packet.as_bytes().to_vec(), delay)
            },
        );
        methods.add_method("AddRandom", |_, this, (size, delay): (f64, Option<f64>)| {
            this.push(random_bytes(size)?, delay)
        });
    }
}

fn parse_delay(delay: Option<f64>) -> mlua::Result<Duration> {
    match delay {
        None => Ok(Duration::ZERO),
        Some(value) if value.is_finite() && (0.0..=MAX_VALUE).contains(&value) => {
            Ok(Duration::from_millis(value as u64))
        }
        Some(_) => Err(LuaError::RuntimeError(
            "the delay must be 0 to 65535 milliseconds".to_owned(),
        )),
    }
}

fn random_bytes(size: f64) -> mlua::Result<Vec<u8>> {
    if !size.is_finite() || !(0.0..=MAX_VALUE).contains(&size) {
        return Err(LuaError::RuntimeError(
            "noise.Random requires a size of 0 to 65535".to_owned(),
        ));
    }
    let mut bytes = vec![0u8; size as usize];
    getrandom::fill(&mut bytes)
        .map_err(|error| LuaError::RuntimeError(format!("noise.Random failed: {error}")))?;
    Ok(bytes)
}

fn install(lua: &Lua) -> mlua::Result<()> {
    let noise = lua.create_table()?;
    noise.set(
        "Random",
        lua.create_function(|lua, size: f64| {
            let bytes = random_bytes(size)?;
            lua.create_string(&bytes)
        })?,
    )?;
    noise.set(
        "RandomBetween",
        lua.create_function(|_, (from, to): (f64, f64)| {
            if !from.is_finite() || !to.is_finite() || from < 0.0 || from > to || to > MAX_VALUE {
                return Err(LuaError::RuntimeError(
                    "noise.RandomBetween requires 0 <= from <= to <= 65535".to_owned(),
                ));
            }
            let from = from as u32;
            let span = to as u32 - from + 1;
            let limit = (u32::from(u16::MAX) + 1) / span * span;
            loop {
                let mut raw = [0u8; 2];
                getrandom::fill(&mut raw).map_err(|error| {
                    LuaError::RuntimeError(format!("noise.RandomBetween failed: {error}"))
                })?;
                let drawn = u32::from(u16::from_le_bytes(raw));
                if drawn < limit {
                    return Ok(f64::from(from + drawn % span));
                }
            }
        })?,
    )?;
    let log = lua.create_table()?;
    for name in ["Debug", "Info", "Warning", "Error"] {
        log.set(name, lua.create_function(|_, _: Variadic<Value>| Ok(()))?)?;
    }
    let require = lua.create_function(move |_, name: String| match name.as_str() {
        "xray.finalmask.noise" => Ok(Value::Table(noise.clone())),
        "xray.log" => Ok(Value::Table(log.clone())),
        _ => Err(LuaError::RuntimeError(format!("module '{name}' not found"))),
    })?;
    lua.globals().set("require", require)?;
    for name in [
        "dofile",
        "loadfile",
        "load",
        "loadstring",
        "print",
        "getfenv",
        "setfenv",
        "getmetatable",
        "setmetatable",
        "rawget",
        "rawset",
        "collectgarbage",
        "module",
        "newproxy",
        "package",
    ] {
        lua.globals().set(name, Value::Nil)?;
    }
    if let Ok(table) = lua.globals().get::<mlua::Table>("os") {
        for name in [
            "execute",
            "exit",
            "getenv",
            "remove",
            "rename",
            "tmpname",
            "setlocale",
        ] {
            table.set(name, Value::Nil)?;
        }
    }
    if let Ok(table) = lua.globals().get::<mlua::Table>("string") {
        table.set("dump", Value::Nil)?;
    }
    Ok(())
}

#[derive(Debug)]
struct ScriptNoise {
    lua: Mutex<Lua>,
    source: Vec<u8>,
    name: String,
}

impl ScriptNoise {
    fn load(path: &str) -> Result<Self, String> {
        let name = resolve(path)?;
        let source = std::fs::read(&name)
            .map_err(|error| format!("noise script `{}`: {error}", name.display()))?;
        let lua = state(&source, &name.display().to_string())?;
        Ok(Self {
            lua: Mutex::new(lua),
            source,
            name: name.display().to_string(),
        })
    }

    fn fresh(&self) -> Result<Lua, String> {
        state(&self.source, &self.name)
    }
}

impl NoiseSource for ScriptNoise {
    fn packets(&self, addr: &str) -> Vec<NoisePacket> {
        let mut lua = self.lua.lock().unwrap_or_else(PoisonError::into_inner);
        let plan = Arc::new(PlanState::default());
        match call(&lua, &plan, addr) {
            Ok(()) => plan
                .packets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            Err(ScriptError::Reported(error)) => {
                eprintln!("noise script: {error}");
                Vec::new()
            }
            Err(ScriptError::Lua(error)) => {
                eprintln!("noise script: {error}");
                if let Ok(fresh) = self.fresh() {
                    *lua = fresh;
                }
                Vec::new()
            }
        }
    }
}

enum ScriptError {
    Reported(String),
    Lua(LuaError),
}

fn call(lua: &Lua, state: &Arc<PlanState>, addr: &str) -> Result<(), ScriptError> {
    let handle = lua
        .globals()
        .get::<Value>("HandleNoise")
        .map_err(ScriptError::Lua)?;
    let Value::Function(handle) = handle else {
        return Err(ScriptError::Reported(
            "noise script must define HandleNoise(...)".to_owned(),
        ));
    };
    let plan = lua
        .create_userdata(Plan(Arc::clone(state)))
        .map_err(ScriptError::Lua)?;
    let deadline = Arc::new(Mutex::new(Instant::now() + SCRIPT_TIMEOUT));
    let watch = Arc::clone(&deadline);
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(10_000),
        move |_, _| {
            if Instant::now() >= *watch.lock().unwrap_or_else(PoisonError::into_inner) {
                Err(LuaError::RuntimeError(
                    "the noise script exceeded its 1 second budget".to_owned(),
                ))
            } else {
                Ok(VmState::Continue)
            }
        },
    )
    .map_err(ScriptError::Lua)?;
    *deadline.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now() + SCRIPT_TIMEOUT;
    let result = handle.call::<Value>((plan, addr));
    lua.remove_hook();
    match result.map_err(ScriptError::Lua)? {
        Value::String(error) => Err(ScriptError::Reported(error.to_string_lossy())),
        _ => Ok(()),
    }
}

fn state(source: &[u8], name: &str) -> Result<Lua, String> {
    let lua = Lua::new_with(
        StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::OS,
        LuaOptions::default(),
    )
    .map_err(|error| format!("noise script `{name}`: {error}"))?;
    install(&lua).map_err(|error| format!("noise script `{name}`: {error}"))?;
    lua.load(source)
        .set_name(name)
        .set_mode(mlua::chunk::ChunkMode::Text)
        .exec()
        .map_err(|error| format!("noise script `{name}`: {error}"))?;
    let handle = lua
        .globals()
        .get::<Value>("HandleNoise")
        .map_err(|error| format!("noise script `{name}`: {error}"))?;
    if !matches!(handle, Value::Function(_)) {
        return Err(format!(
            "noise script `{name}` must define HandleNoise(...)"
        ));
    }
    Ok(lua)
}

fn resolve(path: &str) -> Result<PathBuf, String> {
    if !Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("lua"))
    {
        return Err(format!("noise script `{path}` must have a .lua extension"));
    }
    let named = PathBuf::from(path);
    let mut candidates = Vec::new();
    if named.is_absolute() {
        candidates.push(named);
    } else {
        for name in [
            "xray.location.confdir",
            "XRAY_LOCATION_CONFDIR",
            "xray.location.config",
            "XRAY_LOCATION_CONFIG",
        ] {
            if let Some(dir) = std::env::var_os(name) {
                candidates.push(PathBuf::from(dir).join(path));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join(path));
        }
        if let Some(parent) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(PathBuf::from))
        {
            candidates.push(parent.join(path));
        }
    }
    for candidate in candidates {
        match std::fs::metadata(&candidate) {
            Ok(metadata) if metadata.is_file() => return Ok(candidate),
            Ok(_) => return Err(format!("noise script `{path}` is not a regular file")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("noise script `{path}`: {error}")),
        }
    }
    Err(format!("noise script `{path}`: file not found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Json {
        crate::json::parse(text).expect("json")
    }

    #[test]
    fn a_static_item_is_its_packet() {
        let config = parse(Some(&json(
            r#"{"noise":[{"type":"str","packet":"hello"}]}"#,
        )))
        .expect("noise");
        assert_eq!(config.source.packets("peer")[0].bytes, b"hello");
    }

    #[test]
    fn an_expression_builds_every_segment() {
        let config = parse(Some(&json(
            r#"{"noise":[{"type":"exp","packet":"<b 0d0a><c><r 4-4>"}]}"#,
        )))
        .expect("noise");
        let packet = config.source.packets("peer")[0].bytes.clone();
        assert_eq!(&packet[..2], &[0x0d, 0x0a]);
        assert_eq!(&packet[2..6], &1u32.to_be_bytes());
        assert_eq!(packet.len(), 10);
    }

    #[test]
    fn an_expression_size_includes_its_top() {
        let mut items = String::from(r#"{"noise":["#);
        for at in 0..128 {
            if at > 0 {
                items.push(',');
            }
            items.push_str(r#"{"type":"exp","packet":"<r 0-1>"}"#);
        }
        items.push_str("]}");
        let config = parse(Some(&json(&items))).expect("noise");
        let packets = config.source.packets("peer");
        assert!(
            packets.iter().any(|packet| packet.bytes.len() == 1),
            "the top of <r 0-1> is drawn"
        );
        assert!(packets.iter().all(|packet| packet.bytes.len() <= 1));
    }

    #[test]
    fn the_reset_window_keeps_one_send_per_peer() {
        let config =
            parse(Some(&json(r#"{"noise":[{"type":"str","packet":"n"}]}"#))).expect("noise");
        let stage = config.stage(ferrox_core::kcp::Mask::default(), None);
        let mut sent = Vec::new();
        stage.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        stage.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        stage.ensure_noise("b", &mut |wire| sent.push(wire.to_vec()));
        assert_eq!(sent, vec![b"n".to_vec(), b"n".to_vec()]);
    }

    #[test]
    fn noise_passes_through_the_inner_mask() {
        let config =
            parse(Some(&json(r#"{"noise":[{"type":"str","packet":"n"}]}"#))).expect("noise");
        let inner = ferrox_core::kcp::Mask::from_spec(&[ferrox_core::kcp::Spec::Salamander {
            password: "mask".to_owned(),
        }])
        .expect("mask");
        let stage = config.stage(inner.clone(), None);
        let mut sent = Vec::new();
        stage.ensure_noise("a", &mut |wire| sent.push(wire.to_vec()));
        assert_eq!(sent.len(), 1);
        let mut wire = sent[0].clone();
        assert_eq!(inner.decode_in_place(&mut wire).expect("decodes"), b"n");
    }

    #[test]
    fn a_script_gets_the_plan_and_address() {
        let path =
            std::env::temp_dir().join(format!("ferrox-noise-script-{}.lua", std::process::id()));
        std::fs::write(
            &path,
            r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add(address)
    plan:AddRandom(4, 0)
    plan:Add(string.char(noise.RandomBetween(65, 65)), 0)
end
"#,
        )
        .expect("write");
        let text = format!(r#"{{"script":{:?}}}"#, path.to_string_lossy().into_owned());
        let config = parse(Some(&json(&text))).expect("noise");
        let packets = config.source.packets("192.0.2.1:443");
        let _ = std::fs::remove_file(&path);
        assert_eq!(packets[0].bytes, b"192.0.2.1:443");
        assert_eq!(packets[1].bytes.len(), 4);
        assert_eq!(packets[2].bytes, b"A", "RandomBetween answers its top");
    }

    #[test]
    fn a_script_that_never_returns_is_cut() {
        let path =
            std::env::temp_dir().join(format!("ferrox-noise-loop-{}.lua", std::process::id()));
        std::fs::write(
            &path,
            "function HandleNoise(plan, address)\nwhile true do end\nend\n",
        )
        .expect("write");
        let text = format!(r#"{{"script":{:?}}}"#, path.to_string_lossy().into_owned());
        let config = parse(Some(&json(&text))).expect("noise");
        let started = Instant::now();
        let packets = config.source.packets("peer");
        let _ = std::fs::remove_file(&path);
        assert_eq!(packets.len(), 0);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn script_and_items_are_refused_together() {
        assert!(
            parse(Some(&json(
                r#"{"script":"noise.lua","noise":[{"type":"str","packet":"n"}]}"#
            )))
            .is_none()
        );
    }

    #[test]
    fn an_unknown_item_type_is_refused() {
        assert!(parse(Some(&json(r#"{"noise":[{"type":"nope"}]}"#))).is_none());
    }
}
