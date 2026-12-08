use crate::json::Json;
use ferrox_core::finalmask::Range;
use ferrox_core::kcp::{
    Item, Items, NoisePacket, NoiseSegment, NoiseSource, NoiseStage, SegmentKind,
};
#[cfg(not(target_os = "ios"))]
use mlua::{
    Error as LuaError, HookTriggers, Lua, LuaOptions, StdLib, UserData, UserDataMethods, Value,
    Variadic, VmState,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
#[cfg(not(target_os = "ios"))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(not(target_os = "ios"))]
use std::sync::{Mutex, PoisonError};
#[cfg(not(target_os = "ios"))]
use std::time::{Duration, Instant};

#[cfg(not(target_os = "ios"))]
const MAX_PACKETS: usize = 64;
#[cfg(not(target_os = "ios"))]
const MAX_BYTES: usize = 65_535;
#[cfg(not(target_os = "ios"))]
const MAX_VALUE: f64 = 65_535.0;
#[cfg(not(target_os = "ios"))]
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(not(target_os = "ios"))]
const SCRIPT_INIT_TIMEOUT: Duration = Duration::from_secs(120);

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
    if settings.is_some_and(|settings| !matches!(settings, Json::Null | Json::Obj(_))) {
        return None;
    }
    let reset = match settings.and_then(|settings| settings.get("reset")) {
        None | Some(Json::Null) => Range::ordered(0, 0),
        Some(value) => int32_range(value)?,
    };
    let script = match settings.and_then(|settings| settings.get("script")) {
        None | Some(Json::Null) => "",
        Some(value) => value.as_str()?,
    };
    let noise = match settings.and_then(|settings| settings.get("noise")) {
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
    if matches!(item, Json::Null) {
        return Some(Item {
            segments: Vec::new(),
            packet: Vec::new(),
            rand: Range::ordered(0, 0),
            rand_range: Range::ordered(0, 255),
            delay: Range::ordered(0, 0),
        });
    }
    if !matches!(item, Json::Obj(_)) {
        return None;
    }
    let rand = match item.get("rand") {
        None | Some(Json::Null) => Range::ordered(0, 0),
        Some(value) => int32_range(value)?,
    };
    let delay = match item.get("delay") {
        None | Some(Json::Null) => Range::ordered(0, 0),
        Some(value) => int32_range(value)?,
    };
    let kind = item.get("type").and_then(Json::as_str).unwrap_or("");
    let packet = item.get("packet");
    if packet.is_some() && rand.high > 0 {
        return None;
    }
    if kind.eq_ignore_ascii_case("exp") {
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
        packet: parse_bytes(packet, kind)?,
        rand,
        rand_range,
        delay,
    })
}

fn parse_bytes(packet: Option<&Json>, kind: &str) -> Option<Vec<u8>> {
    if kind.is_empty() || kind.eq_ignore_ascii_case("array") {
        return match packet {
            None | Some(Json::Null) => Some(Vec::new()),
            Some(Json::Str(text)) => decode_base64(text),
            Some(Json::Arr(items)) => items
                .iter()
                .map(|item| match item {
                    Json::Null => Some(0),
                    item => item.as_u32().and_then(|number| u8::try_from(number).ok()),
                })
                .collect(),
            Some(_) => None,
        };
    }
    if kind.eq_ignore_ascii_case("str") {
        return match packet {
            Some(Json::Null) => Some(Vec::new()),
            packet => packet
                .and_then(Json::as_str)
                .map(|text| text.as_bytes().to_vec()),
        };
    }
    if kind.eq_ignore_ascii_case("hex") {
        return match packet {
            Some(Json::Null) => Some(Vec::new()),
            packet => packet.and_then(Json::as_str).and_then(decode_hex),
        };
    }
    if kind.eq_ignore_ascii_case("base64") {
        return match packet {
            Some(Json::Null) => Some(Vec::new()),
            packet => packet.and_then(Json::as_str).and_then(decode_base64),
        };
    }
    None
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.as_bytes().contains(&b'+') {
        return ferrox_core::hex::decode(text.as_bytes());
    }
    decode_hex_with_plus(text)
}

fn decode_hex_with_plus(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let text = text
        .bytes()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect::<Vec<_>>();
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
    let (low, high) = range_bounds(text)?;
    Some(Range::ordered(low, high))
}

fn range_bounds(text: &str) -> Option<(i64, i64)> {
    let range = if let Ok(single) = text.parse::<i64>() {
        (single, single)
    } else if text.is_empty() {
        (0, 0)
    } else {
        let leading = text.starts_with('-');
        let mut parts = text.strip_prefix('-').unwrap_or(text).splitn(2, '-');
        let low = parts.next()?.parse::<i64>().ok()?;
        let high = parts.next()?.parse::<i64>().ok()?;
        (if leading { -low } else { low }, high)
    };
    Some((i64::from(range.0 as i32), i64::from(range.1 as i32)))
}

fn exp_pattern() -> Option<&'static regex::Regex> {
    static PATTERN: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    PATTERN
        .get_or_init(|| {
            regex::Regex::new(r"<[ \t\n\x0c\r]*([a-z]+)(?:[ \t\n\x0c\r]+([^>]*?))?[ \t\n\x0c\r]*>")
                .ok()
        })
        .as_ref()
}

fn parse_exp(exp: &str) -> Option<Vec<NoiseSegment>> {
    parse_exp_with(exp_pattern()?, exp)
}

fn parse_exp_with(pattern: &regex::Regex, exp: &str) -> Option<Vec<NoiseSegment>> {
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
        if arg.is_empty() {
            return None;
        }
        let (low, high) = range_bounds(arg)?;
        if low < 0 || high < low || high > 65_535 {
            return None;
        }
        Some(NoiseSegment {
            kind,
            bytes: Vec::new(),
            // The reference draws a segment with `MaxSize + 1`, so store that exclusive top.
            size: Range::ordered(low, high + 1),
        })
    };
    match key {
        "b" => {
            let mut hex = String::with_capacity(arg.len());
            for character in arg.chars() {
                if !character.is_whitespace() {
                    hex.push(character);
                }
            }
            let hex = hex.strip_prefix("0x").unwrap_or(&hex);
            let hex = hex.strip_prefix("0X").unwrap_or(hex);
            if hex.is_empty() {
                return None;
            }
            Some(NoiseSegment {
                kind: SegmentKind::Bytes,
                bytes: decode_hex(hex)?,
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

#[cfg(not(target_os = "ios"))]
#[derive(Debug, Default)]
struct PlanState {
    packets: Mutex<Vec<NoisePacket>>,
    bytes: AtomicUsize,
    open: AtomicBool,
}

#[cfg(not(target_os = "ios"))]
impl PlanState {
    fn reset(&self) {
        self.packets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.bytes.store(0, Ordering::Relaxed);
        self.open.store(false, Ordering::Relaxed);
    }

    fn drain(&self) -> Vec<NoisePacket> {
        std::mem::take(&mut *self.packets.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

#[cfg(not(target_os = "ios"))]
struct Plan(Arc<PlanState>);

#[cfg(not(target_os = "ios"))]
impl Plan {
    fn room(&self, bytes: usize) -> mlua::Result<()> {
        if !self.0.open.load(Ordering::Relaxed) {
            return Err(LuaError::RuntimeError(
                "the plan only takes packets while HandleNoise runs".to_owned(),
            ));
        }
        let packets = self
            .0
            .packets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if packets.len() >= MAX_PACKETS {
            return Err(LuaError::RuntimeError(format!(
                "the plan takes at most {MAX_PACKETS} packets per call"
            )));
        }
        let total = self.0.bytes.load(Ordering::Relaxed) + bytes;
        if total > MAX_BYTES {
            return Err(LuaError::RuntimeError(format!(
                "the plan takes at most {MAX_BYTES} bytes of noise per call"
            )));
        }
        Ok(())
    }

    fn push(&self, bytes: Vec<u8>, delay: Option<f64>) -> mlua::Result<()> {
        let delay = parse_delay(delay)?;
        self.room(bytes.len())?;
        let mut packets = self
            .0
            .packets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.0.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        packets.push(NoisePacket { bytes, delay });
        Ok(())
    }
}

#[cfg(not(target_os = "ios"))]
impl UserData for Plan {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Add", |_, this, (packet, delay): (Value, Option<Value>)| {
            let Value::String(packet) = packet else {
                return Err(LuaError::RuntimeError(
                    "Add requires a packet string".to_owned(),
                ));
            };
            let delay = optional_delay(delay.as_ref())?;
            this.push(packet.as_bytes().to_vec(), delay)
        });
        methods.add_method(
            "AddRandom",
            |_, this, (size, delay): (Value, Option<Value>)| {
                let size = required_number(&size, "AddRandom requires a size of 0 to 65535")?;
                if !size.is_finite() || !(0.0..=MAX_VALUE).contains(&size) {
                    return Err(LuaError::RuntimeError(
                        "AddRandom requires a size of 0 to 65535".to_owned(),
                    ));
                }
                let delay = optional_delay(delay.as_ref())?;
                this.room(size as usize)?;
                this.push(random_bytes(size, "AddRandom")?, delay)
            },
        );
    }
}

#[cfg(not(target_os = "ios"))]
fn number_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => Some(*number),
        Value::Integer(number) => i32::try_from(*number).ok().map(f64::from),
        _ => None,
    }
}

#[allow(clippy::cast_precision_loss)]
#[cfg(not(target_os = "ios"))]
fn script_number(value: &Value) -> Option<f64> {
    match value {
        Value::String(text) => {
            let text = text.to_str().ok()?;
            parse_script_int(&text)
                .map(|number| number as f64)
                .or_else(|| text.parse::<f64>().ok())
        }
        value => number_value(value),
    }
}

#[cfg(not(target_os = "ios"))]
fn parse_script_int(text: &str) -> Option<i64> {
    let (negative, text) = match text.as_bytes().first()? {
        b'+' => (false, &text[1..]),
        b'-' => (true, &text[1..]),
        _ => (false, text),
    };
    let (radix, digits) =
        if let Some(digits) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (16, digits)
        } else if let Some(digits) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
            (2, digits)
        } else if let Some(digits) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
            (8, digits)
        } else if text.len() > 1 && text.starts_with('0') {
            (8, &text[1..])
        } else {
            (10, text)
        };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let digits = digits
        .chars()
        .filter(|character| *character != '_')
        .collect::<String>();
    let number = i64::from_str_radix(&digits, radix).ok()?;
    Some(if negative { -number } else { number })
}

#[cfg(not(target_os = "ios"))]
fn required_number(value: &Value, message: &str) -> mlua::Result<f64> {
    script_number(value).ok_or_else(|| LuaError::RuntimeError(message.to_owned()))
}

#[cfg(not(target_os = "ios"))]
fn optional_delay(value: Option<&Value>) -> mlua::Result<Option<f64>> {
    match value {
        None | Some(Value::Nil) => Ok(None),
        Some(value) => number_value(value).map(Some).ok_or_else(|| {
            LuaError::RuntimeError("the delay must be a number of milliseconds".to_owned())
        }),
    }
}

#[cfg(not(target_os = "ios"))]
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

#[cfg(not(target_os = "ios"))]
fn random_bytes(size: f64, what: &str) -> mlua::Result<Vec<u8>> {
    if !size.is_finite() || !(0.0..=MAX_VALUE).contains(&size) {
        return Err(LuaError::RuntimeError(format!(
            "{what} requires a size of 0 to 65535"
        )));
    }
    let mut bytes = vec![0u8; size as usize];
    getrandom::fill(&mut bytes)
        .map_err(|error| LuaError::RuntimeError(format!("{what} failed: {error}")))?;
    Ok(bytes)
}

#[cfg(not(target_os = "ios"))]
fn install(lua: &Lua) -> mlua::Result<()> {
    let noise = lua.create_table()?;
    noise.set(
        "Random",
        lua.create_function(|lua, size: Value| {
            let size = required_number(&size, "noise.Random requires a size of 0 to 65535")?;
            let bytes = random_bytes(size, "noise.Random")?;
            lua.create_string(&bytes)
        })?,
    )?;
    noise.set(
        "RandomBetween",
        lua.create_function(|_, (from, to): (Value, Value)| {
            let from = required_number(
                &from,
                "noise.RandomBetween requires 0 <= from <= to <= 65535",
            )?;
            let to = required_number(&to, "noise.RandomBetween requires 0 <= from <= to <= 65535")?;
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
    sandbox(lua)
}

#[cfg(not(target_os = "ios"))]
fn sandbox(lua: &Lua) -> mlua::Result<()> {
    lua.load(
        r##"
local real_tostring = tostring
local real_format = string.format
local real_pcall = pcall
local real_xpcall = xpcall
local function pack(...)
    return { n = select("#", ...), ... }
end
local function unpack_args(args, n)
    return unpack(args, 1, n)
end
local function opaque(value)
    local kind = type(value)
    if kind == "table" or kind == "function" or kind == "thread" or kind == "userdata" then
        return "<opaque>"
    end
    return value
end
local function convert(value)
    local kind = type(value)
    if kind == "table" or kind == "function" or kind == "thread" or kind == "userdata" then
        return "<opaque>"
    end
    return real_tostring(value)
end
local function redact_error(value)
    if type(value) ~= "string" then
        return value
    end
    return (value:gsub("0[xX][0-9a-fA-F]+", "<address>"))
end
tostring = convert
string.format = function(format, ...)
    local n = select("#", ...)
    local args = pack(...)
    for at = 1, n do
        args[at] = opaque(args[at])
    end
    return real_format(format, unpack_args(args, n))
end
pcall = function(call, ...)
    local result = pack(real_pcall(call, ...))
    if result[1] == false then
        result[2] = redact_error(result[2])
    end
    return unpack_args(result, result.n)
end
xpcall = function(call, handler, ...)
    return real_xpcall(call, function(error)
        return handler(redact_error(error))
    end, ...)
end
math.randomseed = nil
"##,
    )
    .exec()
}

#[derive(Debug)]
#[cfg_attr(
    target_os = "ios",
    allow(dead_code, reason = "ios has no Lua runtime; load always refuses")
)]
struct ScriptNoise {
    #[cfg(not(target_os = "ios"))]
    lua: Mutex<Lua>,
    source: Vec<u8>,
    name: String,
    #[cfg(not(target_os = "ios"))]
    plan: Arc<PlanState>,
}

#[cfg(not(target_os = "ios"))]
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
            plan: Arc::new(PlanState::default()),
        })
    }

    fn fresh(&self) -> Result<Lua, String> {
        state(&self.source, &self.name)
    }
}

#[cfg(not(target_os = "ios"))]
impl NoiseSource for ScriptNoise {
    fn emit(&self, addr: &str, _counter: &AtomicU32, send: &mut dyn FnMut(NoisePacket)) {
        let mut lua = self.lua.lock().unwrap_or_else(PoisonError::into_inner);
        self.plan.reset();
        let (deliver, fresh) = match call(&lua, &self.plan, addr) {
            Ok(()) => (true, false),
            Err(ScriptError::Reported(error)) => {
                eprintln!("noise script: {error}");
                (false, false)
            }
            Err(ScriptError::Missing(error)) => {
                eprintln!("noise script: {error}");
                (false, true)
            }
            Err(ScriptError::Lua(error)) => {
                eprintln!("noise script: {error}");
                (false, true)
            }
        };
        let packets = if deliver {
            self.plan.drain()
        } else {
            self.plan.reset();
            Vec::new()
        };
        if fresh && let Ok(fresh) = self.fresh() {
            *lua = fresh;
        }
        drop(lua);
        for packet in packets {
            send(packet);
        }
    }
}

#[cfg(target_os = "ios")]
impl ScriptNoise {
    fn load(path: &str) -> Result<Self, String> {
        let _ = resolve(path)?;
        Err(format!(
            "noise script `{path}`: this platform has no Lua runtime, so the script cannot run"
        ))
    }
}

#[cfg(target_os = "ios")]
impl NoiseSource for ScriptNoise {
    fn emit(&self, _addr: &str, _counter: &AtomicU32, _send: &mut dyn FnMut(NoisePacket)) {}
}

#[cfg(not(target_os = "ios"))]
enum ScriptError {
    Reported(String),
    Missing(String),
    Lua(LuaError),
}

#[cfg(not(target_os = "ios"))]
fn call(lua: &Lua, state: &Arc<PlanState>, addr: &str) -> Result<(), ScriptError> {
    let handle = lua
        .globals()
        .get::<Value>("HandleNoise")
        .map_err(ScriptError::Lua)?;
    let Value::Function(handle) = handle else {
        return Err(ScriptError::Missing(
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
    state.open.store(true, Ordering::Relaxed);
    let result = handle.call::<Value>((plan, addr));
    state.open.store(false, Ordering::Relaxed);
    lua.remove_hook();
    match result.map_err(ScriptError::Lua)? {
        Value::Nil => Ok(()),
        Value::String(error) => Err(ScriptError::Reported(error.to_string_lossy())),
        _ => Err(ScriptError::Reported(
            "noise script error must be an error or a string".to_owned(),
        )),
    }
}

#[cfg(not(target_os = "ios"))]
fn state(source: &[u8], name: &str) -> Result<Lua, String> {
    state_with(source, name, SCRIPT_INIT_TIMEOUT)
}

#[cfg(not(target_os = "ios"))]
fn state_with(source: &[u8], name: &str, timeout: Duration) -> Result<Lua, String> {
    let lua = Lua::new_with(
        StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::OS,
        LuaOptions::default(),
    )
    .map_err(|error| format!("noise script `{name}`: {error}"))?;
    install(&lua).map_err(|error| format!("noise script `{name}`: {error}"))?;
    let deadline = Arc::new(Mutex::new(Instant::now() + timeout));
    let watch = Arc::clone(&deadline);
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(10_000),
        move |_, _| {
            if Instant::now() >= *watch.lock().unwrap_or_else(PoisonError::into_inner) {
                Err(LuaError::RuntimeError(
                    "the noise script exceeded its initialization budget".to_owned(),
                ))
            } else {
                Ok(VmState::Continue)
            }
        },
    )
    .map_err(|error| format!("noise script `{name}`: {error}"))?;
    let executed = lua
        .load(source)
        .set_name(name)
        .set_mode(mlua::chunk::ChunkMode::Text)
        .exec();
    lua.remove_hook();
    executed.map_err(|error| format!("noise script `{name}`: {error}"))?;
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

#[cfg(all(test, not(target_os = "ios")))]
mod tests {
    use super::*;

    fn json(text: &str) -> Json {
        crate::json::parse(text).expect("json")
    }

    fn source_packets(source: &dyn NoiseSource, addr: &str) -> Vec<NoisePacket> {
        source.packets(addr, &AtomicU32::new(0))
    }

    fn script_packets(tag: &str, source: &str) -> Vec<NoisePacket> {
        let path =
            std::env::temp_dir().join(format!("ferrox-noise-{tag}-{}.lua", std::process::id()));
        std::fs::write(&path, source).expect("write");
        let text = format!(r#"{{"script":{:?}}}"#, path.to_string_lossy().into_owned());
        let config = parse(Some(&json(&text))).expect("noise script");
        let packets = source_packets(config.source.as_ref(), "peer");
        let _ = std::fs::remove_file(&path);
        packets
    }

    #[test]
    fn missing_settings_build_an_empty_stage() {
        let config = parse(None).expect("noise");
        assert_eq!(source_packets(config.source.as_ref(), "peer").len(), 0);
    }

    #[test]
    fn a_static_item_is_its_packet() {
        let config = parse(Some(&json(
            r#"{"noise":[{"type":"str","packet":"hello"}]}"#,
        )))
        .expect("noise");
        assert_eq!(
            source_packets(config.source.as_ref(), "peer")[0].bytes,
            b"hello"
        );
    }

    #[test]
    fn an_expression_builds_every_segment() {
        let config = parse(Some(&json(
            r#"{"noise":[{"type":"exp","packet":"<b 0d0a><c><r 4-4>"}]}"#,
        )))
        .expect("noise");
        let packet = source_packets(config.source.as_ref(), "peer")[0]
            .bytes
            .clone();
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
        let packets = source_packets(config.source.as_ref(), "peer");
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
        let packets = source_packets(config.source.as_ref(), "192.0.2.1:443");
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
        let packets = source_packets(config.source.as_ref(), "peer");
        let _ = std::fs::remove_file(&path);
        assert_eq!(packets.len(), 0);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_null_array_byte_is_zero() {
        let config = parse(Some(&json(
            r#"{"noise":[{"type":"array","packet":[null,1,255]}]}"#,
        )))
        .expect("noise");
        assert_eq!(
            source_packets(config.source.as_ref(), "peer")[0].bytes,
            [0, 1, 255]
        );
    }

    #[test]
    fn a_null_packet_is_empty_for_string_carriers() {
        for kind in ["str", "hex", "base64"] {
            let text = format!(r#"{{"noise":[{{"type":"{kind}","packet":null}}]}}"#);
            let config = parse(Some(&json(&text))).expect(kind);
            assert_eq!(
                source_packets(config.source.as_ref(), "peer")[0]
                    .bytes
                    .len(),
                0,
                "{kind}"
            );
        }
    }

    #[test]
    fn malformed_settings_and_items_are_refused_but_a_null_item_is_zero() {
        for text in [
            r"[]",
            r#"{"noise":[1]}"#,
            r#"{"noise":[{"type":"str","packet":"x"},1]}"#,
        ] {
            assert!(parse(Some(&json(text))).is_none(), "{text}");
        }
        let config = parse(Some(&json(r#"{"noise":[null]}"#))).expect("null item");
        assert_eq!(
            source_packets(config.source.as_ref(), "peer")[0]
                .bytes
                .len(),
            0
        );
    }

    #[test]
    fn a_string_range_truncates_through_int32_like_the_reference() {
        let config = parse(Some(&json(
            r#"{"noise":[{"type":"str","packet":"x","delay":"4294967297"}]}"#,
        )))
        .expect("noise");
        assert_eq!(
            source_packets(config.source.as_ref(), "peer")[0].delay,
            Duration::from_millis(1)
        );
    }

    #[test]
    fn base64_ignores_crlf_and_exp_whitespace_is_ascii() {
        let config = parse(Some(&json(
            r#"{"noise":[{"type":"base64","packet":"aGVs\r\nbG8="}]}"#,
        )))
        .expect("base64");
        assert_eq!(
            source_packets(config.source.as_ref(), "peer")[0].bytes,
            b"hello"
        );
        assert!(
            parse(Some(&json(
                r#"{"noise":[{"type":"exp","packet":"<\u00a0b 41>"}]}"#
            )))
            .is_none()
        );
    }

    #[test]
    fn the_reference_rejects_bad_expressions_and_a_non_ascii_hex_packet() {
        for text in [
            r#"{"noise":[{"type":"exp","packet":"<r>"}]}"#,
            r#"{"noise":[{"type":"exp","packet":"<r 40-20>"}]}"#,
            r#"{"noise":[{"type":"exp","packet":"<b 0x0x41>"}]}"#,
            r#"{"noise":[{"type":"hex","packet":"€a"}]}"#,
            r#"{"noise":[{"type":"str","packet":null,"rand":"1-2"}]}"#,
        ] {
            assert!(parse(Some(&json(text))).is_none(), "{text}");
        }
    }

    #[test]
    fn a_top_level_loop_is_cut() {
        let started = Instant::now();
        assert!(state_with(b"while true do end", "loop.lua", Duration::from_millis(20)).is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_script_must_return_nil_or_a_string() {
        let packets = script_packets(
            "return",
            "function HandleNoise(plan, address)\nplan:Add(\"x\")\nreturn true\nend\n",
        );
        assert_eq!(packets.len(), 0);
    }

    #[test]
    fn script_packet_sizes_take_numeric_strings_and_delays_do_not() {
        for source in [
            "function HandleNoise(plan, address) plan:Add(65) end",
            "function HandleNoise(plan, address) plan:Add(\"x\", \"0\") end",
        ] {
            assert_eq!(script_packets("strict", source).len(), 0, "{source}");
        }
        for source in [
            "function HandleNoise(plan, address) plan:AddRandom(\"4\", 0) end",
            "function HandleNoise(plan, address) plan:Add(require(\"xray.finalmask.noise\").Random(\"4\")) end",
            "function HandleNoise(plan, address) plan:Add(string.rep(\"x\", require(\"xray.finalmask.noise\").RandomBetween(\"1\", \"2\"))) end",
        ] {
            assert_ne!(script_packets("strings", source).len(), 0, "{source}");
        }
    }

    #[test]
    fn a_saved_plan_works_on_the_next_call() {
        let path =
            std::env::temp_dir().join(format!("ferrox-noise-saved-{}.lua", std::process::id()));
        std::fs::write(
            &path,
            r#"
local saved
function HandleNoise(plan, address)
    if saved then
        saved:Add("late")
    end
    saved = plan
    plan:Add("ok")
end
"#,
        )
        .expect("write");
        let text = format!(r#"{{"script":{:?}}}"#, path.to_string_lossy().into_owned());
        let config = parse(Some(&json(&text))).expect("noise script");
        let first = source_packets(config.source.as_ref(), "peer");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].bytes, b"ok");
        let second = source_packets(config.source.as_ref(), "peer");
        assert_eq!(second.len(), 2);
        assert_eq!(second[0].bytes, b"late");
        assert_eq!(second[1].bytes, b"ok");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_sandbox_redacts_addresses_and_seeding() {
        let packets = script_packets(
            "sandbox",
            r#"
local noise = require("xray.finalmask.noise")
assert(math.randomseed == nil)
assert(tostring(42) == "42" and tostring(true) == "true")
assert(not tostring({}):find("0x"))
assert(not string.format("%s", {}):find("0x"))
local ok, message = pcall(function() error("at 0x12Ab", 0) end)
assert(not ok and not message:find("0x") and message:find("<address>"))
ok, message = xpcall(function() error("at 0x12Ab", 0) end, function(caught)
    assert(not caught:find("0x"))
    return caught
end)
assert(not ok and not message:find("0x"))
function HandleNoise(plan, address)
    assert(not tostring(plan):find("0x"))
    plan:Add("sandbox")
end
"#,
        );
        assert_eq!(packets[0].bytes, b"sandbox");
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

#[cfg(test)]
mod math_more_cost {
    use super::*;

    #[inline(never)]
    fn hex_fast(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(decode_hex(std::hint::black_box(text)))
                    .map_or(0, |bytes| bytes.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn hex_old(text: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(decode_hex_with_plus(std::hint::black_box(text)))
                    .map_or(0, |bytes| bytes.len()),
            );
        }
        total
    }

    #[test]
    fn the_hex_packet_costs_the_table() {
        let text = "0d0a".repeat(256);
        assert_eq!(hex_fast(&text, 8), hex_old(&text, 8));
        assert_eq!(decode_hex(&text), decode_hex_with_plus(&text));
        assert_eq!(decode_hex("+1"), decode_hex_with_plus("+1"));
    }

    const PATTERN: &str = r"<[ \t\n\x0c\r]*([a-z]+)(?:[ \t\n\x0c\r]+([^>]*?))?[ \t\n\x0c\r]*>";

    #[inline(never)]
    fn expression_fast(exp: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(parse_exp(std::hint::black_box(exp)))
                    .map_or(0, |segments| segments.len()),
            );
        }
        total
    }

    #[inline(never)]
    #[allow(clippy::regex_creation_in_loops)]
    fn expression_old(exp: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let pattern = regex::Regex::new(PATTERN).expect("pattern");
            total = total.wrapping_add(
                std::hint::black_box(parse_exp_with(&pattern, std::hint::black_box(exp)))
                    .map_or(0, |segments| segments.len()),
            );
        }
        total
    }

    #[test]
    fn the_expression_costs_one_pattern_build() {
        let exp = "<b 0d0a><r 4-4><t><c><rc 2-3>";
        assert_eq!(expression_fast(exp, 8), expression_old(exp, 8));
        assert_eq!(parse_exp(exp), parse_exp_with(exp_pattern().unwrap(), exp));
    }

    #[inline(never)]
    fn type_fast(kind: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let kind = std::hint::black_box(kind);
            total += usize::from(kind.eq_ignore_ascii_case("exp"))
                + usize::from(kind.eq_ignore_ascii_case("array"))
                + usize::from(kind.eq_ignore_ascii_case("str"))
                + usize::from(kind.eq_ignore_ascii_case("hex"))
                + usize::from(kind.eq_ignore_ascii_case("base64"));
        }
        total
    }

    #[inline(never)]
    fn type_old(kind: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            let kind = std::hint::black_box(kind).to_lowercase();
            total += usize::from(kind == "exp")
                + usize::from(kind == "array")
                + usize::from(kind == "str")
                + usize::from(kind == "hex")
                + usize::from(kind == "base64");
        }
        total
    }

    #[test]
    fn the_item_type_costs_no_fold() {
        for kind in ["EXP", "Array", "STR", "Hex", "BASE64", "other"] {
            assert_eq!(type_fast(kind, 8), type_old(kind, 8));
        }
    }

    fn segment_old(arg: &str) -> Option<NoiseSegment> {
        let hex = arg.split_whitespace().collect::<String>();
        let hex = hex.strip_prefix("0x").map(str::to_owned).unwrap_or(hex);
        let hex = hex.strip_prefix("0X").map(str::to_owned).unwrap_or(hex);
        if hex.is_empty() {
            return None;
        }
        Some(NoiseSegment {
            kind: SegmentKind::Bytes,
            bytes: decode_hex_with_plus(&hex)?,
            size: Range::ordered(0, 0),
        })
    }

    #[inline(never)]
    fn segment_fast(arg: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(segment("b", std::hint::black_box(arg)))
                    .map_or(0, |segment| segment.bytes.len()),
            );
        }
        total
    }

    #[inline(never)]
    fn segment_slow(arg: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                std::hint::black_box(segment_old(std::hint::black_box(arg)))
                    .map_or(0, |segment| segment.bytes.len()),
            );
        }
        total
    }

    #[test]
    fn the_hex_segment_costs_one_filtered_string() {
        let mut arg = String::from("0x");
        for _ in 0..128 {
            arg.push_str("0d 0a ");
        }
        assert_eq!(segment_fast(&arg, 8), segment_slow(&arg, 8));
        assert_eq!(segment("b", &arg), segment_old(&arg));
    }
}
