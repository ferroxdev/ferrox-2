//! The top-level `geodata` block: the reference's build checks every asset and the cron, and a cron
//! schedules a download through the named outbound and a reload of the rule table.

use crate::conn::HttpUrl;
use crate::json::Json;
use crate::proxy::{Destination, Outbound, RouteShared};
use ferrox_core::tls::TlsProvider as _;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const IDLE: Duration = Duration::from_secs(30);
/// One budget covers a remote rule set from lookup to the last body byte, so a server that drips
/// below the idle timeout cannot hold startup open.
const FETCH_BUDGET: Duration = Duration::from_secs(60);
pub(crate) const MAX_DOWNLOAD: u64 = 256 * 1024 * 1024;
/// Chunk framing and trailers may add this much to the wire without letting a peer spend it without bound.
const MAX_WIRE: u64 = MAX_DOWNLOAD + 16 * 1024 * 1024;
/// One decompressed asset is written in chunks of this size, never as one buffer.
const COPY_BUFFER: usize = 64 * 1024;
const MAX_HEAD_LINE: usize = 8192;
const MAX_HEADERS: usize = 128;
const MAX_TRAILERS: usize = 128;
/// The peer's frame size until a SETTINGS names another; we advertise none, so the default holds.
const H2_FRAME_MAX: usize = 16_384;
const H2_STREAM: u32 = 1;
const LUA_GUARD: &[u8] = b"\x12\x01\x00";
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144 Safari/537.36";

/// One validated `geodata` block a cron will drive.
#[derive(Debug)]
pub(crate) struct Config {
    schedule: Schedule,
    outbound: String,
    assets: Vec<Asset>,
}

impl Config {
    pub(crate) fn outbound(&self) -> &str {
        &self.outbound
    }
}

#[derive(Debug)]
struct Asset {
    url: String,
    file: String,
}

/// Validate the `geodata` block as the reference's build does: an HTTPS URL for every asset, a
/// robfig standard cron, and — only when a cron will run — a statable `.dat` file per asset. An
/// unknown field is inert, as the reference's decoder leaves it.
pub(crate) fn parse(root: &Json, dirs: &[PathBuf]) -> Result<Option<Config>, String> {
    let Some(section) = root.get("geodata") else {
        return Ok(None);
    };
    let Json::Obj(pairs) = section else {
        return match section {
            Json::Null => Ok(None),
            _ => Err("`geodata` is not an object".to_owned()),
        };
    };
    let mut cron = None;
    let mut outbound = String::new();
    let mut assets = Vec::new();
    for (key, value) in pairs {
        match key.as_str() {
            "cron" => cron = text(value, key)?.map(str::to_owned),
            "outbound" => text(value, key)?
                .unwrap_or_default()
                .clone_into(&mut outbound),
            "assets" if matches!(value, Json::Null) => {}
            "assets" => {
                let items = value
                    .as_arr()
                    .ok_or_else(|| format!("`geodata.{key}` is not an array"))?;
                for asset in items {
                    assets.push(asset_config(asset)?);
                }
            }
            _ => {}
        }
    }
    let schedule = match cron {
        Some(cron) => Some(
            parse_standard(&cron).map_err(|reason| format!("invalid geodata cron: {reason}"))?,
        ),
        None => None,
    };
    for asset in &mut assets {
        asset.url = migrate_url(https_url(&asset.url)?);
    }
    let Some(schedule) = schedule else {
        return Ok(None);
    };
    if assets.len() > 100 {
        return Err("geodata supports at most 100 assets".to_owned());
    }
    for asset in &assets {
        if !asset_extension_ok(&asset.file, &asset.url) {
            return Err("geodata asset file extension must be .dat".to_owned());
        }
        check_asset_file(&asset.file, dirs)?;
    }
    if schedule
        .every
        .is_some_and(|every| every < Duration::from_secs(60))
    {
        return Err("geodata cron interval must be at least 1 minute".to_owned());
    }
    Ok(Some(Config {
        schedule,
        outbound,
        assets,
    }))
}

/// A string field, where the reference's JSON decoder treats `null` as absent.
fn text<'a>(value: &'a Json, field: &str) -> Result<Option<&'a str>, String> {
    match value {
        Json::Null => Ok(None),
        Json::Str(text) => Ok(Some(text)),
        _ => Err(format!("`geodata.{field}` is not a string")),
    }
}

/// One `{url, file}` asset. The URL is validated after the cron, as the reference's config build
/// does, and even when no cron names it.
fn asset_config(asset: &Json) -> Result<Asset, String> {
    let Json::Obj(pairs) = asset else {
        return Err("`geodata.assets` holds an entry that is not an object".to_owned());
    };
    let mut url = "";
    let mut file = "";
    for (key, value) in pairs {
        match key.as_str() {
            "url" if !matches!(value, Json::Null) => {
                url = value
                    .as_str()
                    .ok_or_else(|| "`geodata.assets` url is not a string".to_owned())?;
            }
            "file" if !matches!(value, Json::Null) => {
                file = value
                    .as_str()
                    .ok_or_else(|| "`geodata.assets` file is not a string".to_owned())?;
            }
            _ => {}
        }
    }
    Ok(Asset {
        url: url.to_owned(),
        file: file.to_owned(),
    })
}

/// The reference rewrites a `.dat` URL under its rules dataset to the `.gz` asset it publishes.
fn migrate_url(url: String) -> String {
    let dat = url.len() >= 4
        && url
            .get(url.len() - 4..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".dat"));
    if rules_dataset(&url) && dat {
        eprintln!("geodata: {url} is deprecated; use {url}.gz");
        return format!("{url}.gz");
    }
    url
}

fn rules_dataset(url: &str) -> bool {
    let starts = |prefix: &str| {
        url.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    starts("https://github.com/xtls/xray-rules-dat/")
        || starts("https://raw.githubusercontent.com/xtls/xray-rules-dat/")
}

/// `.dat` anywhere, and the rules dataset's `.dat.gz` form, which is always stored decompressed.
fn asset_extension_ok(file: &str, url: &str) -> bool {
    let path = Path::new(file);
    let extension = |path: &Path, wanted: &str| {
        path.extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case(wanted))
    };
    extension(path, "dat")
        || (rules_dataset(url)
            && extension(path, "gz")
            && path
                .file_stem()
                .is_some_and(|stem| extension(Path::new(stem), "dat")))
}

/// A local regular file the asset directories can find, as the reference's `ResolveAsset` reads them.
fn check_asset_file(file: &str, dirs: &[PathBuf]) -> Result<(), String> {
    if !crate::router::is_local_asset(file) {
        return Err(format!(
            "invalid geodata asset file: {file}: asset path must stay in asset directory"
        ));
    }
    asset_path(file, dirs).ok_or_else(|| {
        format!("invalid geodata asset file: {file}: the file is not a regular file under the asset directories")
    })?;
    Ok(())
}

fn asset_path(file: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(file))
        .find(|path| path.is_file())
}

/// The reference's `validateHTTPS`: the scheme compared without case, as Go's URL parser lowercases it, and a host that is not empty. The normalized URL is what the downloader later parses.
fn https_url(url: &str) -> Result<String, String> {
    let refused = |reason: &str| format!("invalid geodata asset url: {url}: {reason}");
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(refused("URL names no scheme"));
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(refused("scheme must be https"));
    }
    let normalized = format!("https://{rest}");
    crate::conn::HttpUrl::parse(&normalized).map_err(|error| refused(&error))?;
    Ok(normalized)
}

/// One cron field's bounds and the names it accepts, in the reference's parser's own ranges.
#[derive(Clone, Copy)]
struct Bounds {
    min: u32,
    max: u32,
    names: &'static [(&'static str, u32)],
}

const MINUTES: Bounds = Bounds {
    min: 0,
    max: 59,
    names: &[],
};
const HOURS: Bounds = Bounds {
    min: 0,
    max: 23,
    names: &[],
};
const DOM: Bounds = Bounds {
    min: 1,
    max: 31,
    names: &[],
};
const MONTH_NAMES: [(&str, u32); 12] = [
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("may", 5),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("oct", 10),
    ("nov", 11),
    ("dec", 12),
];
const MONTHS: Bounds = Bounds {
    min: 1,
    max: 12,
    names: &MONTH_NAMES,
};
const DOW_NAMES: [(&str, u32); 7] = [
    ("sun", 0),
    ("mon", 1),
    ("tue", 2),
    ("wed", 3),
    ("thu", 4),
    ("fri", 5),
    ("sat", 6),
];
const DOW: Bounds = Bounds {
    min: 0,
    max: 6,
    names: &DOW_NAMES,
};

/// A parsed robfig standard schedule: the five field bitsets, the day fields' `*` marker, or the
/// fixed delay an `@every` descriptor carries.
#[derive(Clone, Copy, Debug)]
struct Schedule {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    dom_star: bool,
    dow_star: bool,
    every: Option<Duration>,
}

impl Schedule {
    fn delay(&self, now: SystemTime) -> Option<Duration> {
        if let Some(every) = self.every {
            return Some(every);
        }
        let mut candidate = next_minute(now);
        for _ in 0..(366 * 24 * 60 * 8) {
            if local_parts(candidate).is_some_and(|parts| self.matches(parts)) {
                return Some(candidate.duration_since(now).unwrap_or(Duration::ZERO));
            }
            candidate += Duration::from_secs(60);
        }
        None
    }

    fn advance(&self, anchor: SystemTime, now: SystemTime) -> Option<SystemTime> {
        let mut next = anchor;
        for _ in 0..(366 * 24 * 60 * 8) {
            if next > now {
                return Some(next);
            }
            let delay = self.delay(next)?;
            if delay.is_zero() {
                return None;
            }
            next = next.checked_add(delay)?;
        }
        None
    }

    fn matches(&self, parts: Parts) -> bool {
        if self.months & (1 << parts.month) == 0
            || self.hours & (1 << parts.hour) == 0
            || self.minutes & (1 << parts.minute) == 0
        {
            return false;
        }
        let day = self.days & (1 << parts.day) != 0;
        let weekday = self.weekdays & (1 << parts.weekday) != 0;
        match (self.dom_star, self.dow_star) {
            (true, true) => true,
            (true, false) => weekday,
            (false, true) => day,
            (false, false) => day || weekday,
        }
    }
}

#[derive(Clone, Copy)]
struct Parts {
    minute: u32,
    hour: u32,
    day: u32,
    month: u32,
    weekday: u32,
}

fn next_minute(now: SystemTime) -> SystemTime {
    let seconds = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    UNIX_EPOCH + Duration::from_secs((seconds / 60 + 1) * 60)
}

#[cfg(unix)]
fn local_parts(now: SystemTime) -> Option<Parts> {
    let seconds = libc::time_t::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&raw const seconds, &raw mut tm) }.is_null() {
        return None;
    }
    Some(Parts {
        minute: u32::try_from(tm.tm_min).ok()?,
        hour: u32::try_from(tm.tm_hour).ok()?,
        day: u32::try_from(tm.tm_mday).ok()?,
        month: u32::try_from(tm.tm_mon + 1).ok()?,
        weekday: u32::try_from(tm.tm_wday).ok()?,
    })
}

#[cfg(windows)]
fn local_parts(now: SystemTime) -> Option<Parts> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let intervals = now.duration_since(UNIX_EPOCH).ok()?.as_nanos() / 100 + 116_444_736_000_000_000;
    let filetime = FILETIME {
        dwLowDateTime: intervals as u32,
        dwHighDateTime: (intervals >> 32) as u32,
    };
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    if unsafe { FileTimeToSystemTime(&raw const filetime, &raw mut utc) } == 0 {
        return None;
    }
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    if unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &raw const utc, &raw mut local) }
        == 0
    {
        return None;
    }
    Some(Parts {
        minute: u32::from(local.wMinute),
        hour: u32::from(local.wHour),
        day: u32::from(local.wDay),
        month: u32::from(local.wMonth),
        weekday: u32::from(local.wDayOfWeek),
    })
}

#[cfg(not(any(unix, windows)))]
fn local_parts(_now: SystemTime) -> Option<Parts> {
    None
}

/// robfig's standard parser's language — five fields, names, steps, lists, `?` for `*`, the `@`
/// descriptors and a `TZ=`/`CRON_TZ=` zone — so a schedule the reference accepts is not refused.
fn parse_standard(spec: &str) -> Result<Schedule, String> {
    let mut spec = spec;
    for prefix in ["CRON_TZ=", "TZ="] {
        let Some(rest) = spec.strip_prefix(prefix) else {
            continue;
        };
        let (zone, tail) = rest.split_once(char::is_whitespace).ok_or_else(|| {
            "provided bad location: the spec names no schedule after the zone".to_owned()
        })?;
        if !zone.is_empty() {
            // Only the host zone is carried; a named zone would run at the wrong hour if dropped.
            return Err(format!("cron timezone `{zone}` is not carried"));
        }
        spec = tail.trim();
        break;
    }
    if spec.is_empty() {
        return Err("empty spec string".to_owned());
    }
    if spec.starts_with('@') {
        return parse_descriptor(spec);
    }
    let fields: Vec<&str> = spec.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "expected exactly 5 fields, found {}: {spec}",
            fields.len()
        ));
    }
    fields_schedule(&fields)
}

fn fields_schedule(fields: &[&str]) -> Result<Schedule, String> {
    let minutes = parse_field(fields[0], MINUTES)?;
    let hours = parse_field(fields[1], HOURS)?;
    let days = parse_field(fields[2], DOM)?;
    let months = parse_field(fields[3], MONTHS)?;
    let weekdays = parse_field(fields[4], DOW)?;
    Ok(Schedule {
        minutes,
        hours,
        days,
        months,
        weekdays,
        dom_star: is_star(fields[2]),
        dow_star: is_star(fields[4]),
        every: None,
    })
}

/// robfig's star bit: a `*`/`?` range whose step is absent or 1. A step above 1 clears it, so the
/// day fields then combine with OR rather than AND.
fn is_star(field: &str) -> bool {
    field.split(',').any(|expr| {
        let (range, step) = expr
            .split_once('/')
            .map_or((expr, None), |(range, step)| (range, Some(step)));
        let low = range.split('-').next().unwrap_or(range);
        matches!(low, "*" | "?") && step.is_none_or(|step| parse_uint(step).ok() == Some(1))
    })
}

fn parse_descriptor(spec: &str) -> Result<Schedule, String> {
    match spec {
        "@yearly" | "@annually" => fields_schedule(&["0", "0", "1", "1", "*"]),
        "@monthly" => fields_schedule(&["0", "0", "1", "*", "*"]),
        "@weekly" => fields_schedule(&["0", "0", "*", "*", "0"]),
        "@daily" | "@midnight" => fields_schedule(&["0", "0", "*", "*", "*"]),
        "@hourly" => fields_schedule(&["0", "*", "*", "*", "*"]),
        _ => match spec.strip_prefix("@every ") {
            Some(duration) => parse_duration(duration)
                .map(|every| Schedule {
                    minutes: 0,
                    hours: 0,
                    days: 0,
                    months: 0,
                    weekdays: 0,
                    dom_star: true,
                    dow_star: true,
                    every: Some(every),
                })
                .ok_or_else(|| format!("failed to parse duration {duration}")),
            None => Err(format!("unrecognized descriptor: {spec}")),
        },
    }
}

/// A comma-separated list of ranges; an empty piece is refused, as the reference's parser refuses it.
fn parse_field(field: &str, bounds: Bounds) -> Result<u64, String> {
    let mut mask = 0;
    for expr in field.split(',') {
        if expr.is_empty() {
            return Err(format!("empty expression: {field}"));
        }
        mask |= parse_range(expr, bounds)?;
    }
    Ok(mask)
}

fn parse_range(expr: &str, bounds: Bounds) -> Result<u64, String> {
    let (range, step) = match expr.split_once('/') {
        Some((range, step)) if !step.contains('/') => (range, Some(parse_uint(step)?)),
        Some(_) => return Err(format!("too many slashes: {expr}")),
        None => (expr, None),
    };
    let mut hyphenated = range.split('-');
    let low = hyphenated.next().unwrap_or_default();
    let high = hyphenated.next();
    if hyphenated.next().is_some() {
        return Err(format!("too many hyphens: {expr}"));
    }
    let (start, end) = if low == "*" || low == "?" {
        (bounds.min, bounds.max)
    } else {
        let start = parse_value(low, bounds)?;
        let end = match high {
            Some(high) => parse_value(high, bounds)?,
            None => start,
        };
        (start, end)
    };
    let end = if high.is_none() && step.is_some() {
        bounds.max
    } else {
        end
    };
    let step = step.unwrap_or(1);
    if start < bounds.min {
        return Err(format!(
            "beginning of range ({start}) below minimum ({}): {expr}",
            bounds.min
        ));
    }
    if end > bounds.max {
        return Err(format!(
            "end of range ({end}) above maximum ({}): {expr}",
            bounds.max
        ));
    }
    if start > end {
        return Err(format!(
            "beginning of range ({start}) beyond end of range ({end}): {expr}"
        ));
    }
    if step == 0 {
        return Err(format!("step of range should be a positive number: {expr}"));
    }
    let mut mask = 0;
    let mut value = start;
    while value <= end {
        mask |= 1u64 << value;
        value = match value.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(mask)
}

fn parse_value(text: &str, bounds: Bounds) -> Result<u32, String> {
    if let Some((_, value)) = bounds
        .names
        .iter()
        .find(|(name, _)| (*name).eq_ignore_ascii_case(text))
    {
        return Ok(*value);
    }
    parse_uint(text)
}

fn parse_uint(text: &str) -> Result<u32, String> {
    let digits = text.strip_prefix('+').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("failed to parse int from {text}"));
    }
    digits
        .parse()
        .map_err(|_| format!("failed to parse int from {text}"))
}

/// Go's `time.ParseDuration` grammar, which an `@every` descriptor carries: unit groups of decimal
/// and optional fractional numbers, with `0` as the one unitless form.
#[allow(clippy::cast_precision_loss)]
fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.strip_prefix('+').unwrap_or(text);
    if text.starts_with('-') {
        return None;
    }
    if text == "0" {
        return Some(Duration::ZERO);
    }
    let mut total: u128 = 0;
    let mut at = 0;
    let mut groups = 0;
    while at < text.len() {
        let digits_start = at;
        while text.as_bytes().get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        if text.as_bytes().get(at) == Some(&b'.') {
            at += 1;
            while text.as_bytes().get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
        }
        if at == digits_start || &text[digits_start..at] == "." {
            return None;
        }
        let number: f64 = text[digits_start..at].parse().ok()?;
        let rest = &text[at..];
        let (unit, nanos) = if rest.starts_with("ns") {
            ("ns", 1u128)
        } else if rest.starts_with("us") {
            ("us", 1_000)
        } else if rest.starts_with("µs") {
            ("µs", 1_000)
        } else if rest.starts_with("μs") {
            ("μs", 1_000)
        } else if rest.starts_with("ms") {
            ("ms", 1_000_000)
        } else if rest.starts_with('s') {
            ("s", 1_000_000_000)
        } else if rest.starts_with('m') {
            ("m", 60 * 1_000_000_000)
        } else if rest.starts_with('h') {
            ("h", 3_600 * 1_000_000_000)
        } else {
            return None;
        };
        at += unit.len();
        total = total.checked_add((number * nanos as f64) as u128)?;
        groups += 1;
    }
    if groups == 0 {
        return None;
    }
    Some(Duration::from_nanos(u64::try_from(total).ok()?))
}

/// Start the cron the block names. The thread is the process's own lifetime, as the reference's
/// scheduler is, and a refresh that fails leaves the table and the files as they were.
pub(crate) fn start(
    config: Config,
    route: Option<Arc<RouteShared>>,
    default: Option<Outbound>,
    root: Json,
) {
    let Config {
        schedule,
        outbound,
        assets,
    } = config;
    let _ = std::thread::Builder::new()
        .name("geodata".to_owned())
        .spawn(move || {
            let mut anchor = SystemTime::now();
            loop {
                let now = SystemTime::now();
                let Some(next) = schedule.advance(anchor, now) else {
                    return;
                };
                anchor = next;
                std::thread::sleep(anchor.duration_since(now).unwrap_or_default());
                if let Err(reason) = run(
                    &assets,
                    route.as_deref(),
                    default.as_ref(),
                    &outbound,
                    &root,
                ) {
                    eprintln!("geodata: scheduled reload failed: {reason}");
                }
            }
        });
}

#[allow(clippy::too_many_lines)]
fn run(
    assets: &[Asset],
    route: Option<&RouteShared>,
    default: Option<&Outbound>,
    tag: &str,
    root: &Json,
) -> Result<(), String> {
    retry_pending_restores()?;
    let outbound_opt = match route {
        Some(route) => route.outbound_for(tag),
        None => default.cloned(),
    };
    // Prefetch through the same outbound the assets will use: a direct rule-set fetch would tell its host the real IP (and SNI) on every scheduled reload.
    let remote = match route {
        Some(_) => crate::router::Routing::prefetch_remote_sets(root, outbound_opt.as_ref()),
        None => std::collections::HashMap::new(),
    };
    if assets.is_empty() {
        return reload(route, root, &remote);
    }
    let outbound = outbound_opt.ok_or_else(|| format!("geodata outbound `{tag}` is not found"))?;
    let staged = download_all(assets, &outbound)?;
    // One directory entry can be named twice; both spellings publish the last download, so the candidate matches the file that lands.
    let mut final_temp = std::collections::HashMap::with_capacity(staged.len());
    for stage in &staged {
        if let Some(key) = crate::router::entry_key(&stage.target) {
            final_temp.insert(key, stage.temp.clone());
        }
    }
    let mut candidates = std::collections::HashMap::with_capacity(staged.len() * 2);
    for stage in &staged {
        let temp = crate::router::entry_key(&stage.target)
            .and_then(|key| final_temp.get(&key))
            .cloned()
            .unwrap_or_else(|| stage.temp.clone());
        candidates.insert(stage.target.clone(), temp.clone());
        if let Some(key) = crate::router::entry_key(&stage.target) {
            candidates.insert(key, temp);
        }
    }
    let (next, cache_writes, cache_inputs) = match route {
        Some(route) => {
            let (next, writes, inputs) = crate::router::with_candidate_assets(candidates, || {
                route.prepare_routing(root, &remote)
            });
            match next {
                Ok(next) => (next, writes, inputs),
                Err(reason) => {
                    clean(&staged);
                    return Err(reason);
                }
            }
        }
        None => (None, Vec::new(), crate::router::CacheInputs::new()),
    };
    // A cache and a geodata asset that name one entry would overwrite each other; refuse before either write.
    for write in &cache_writes {
        let path = &write.target;
        let Some(key) = crate::router::entry_key(path) else {
            continue;
        };
        if staged
            .iter()
            .any(|stage| crate::router::entry_key(&stage.target).as_ref() == Some(&key))
        {
            clean(&staged);
            return Err(format!(
                "routing rule set cache `{}` is also a geodata asset",
                path.display()
            ));
        }
    }
    // Cache files the candidate read must land before its rules do, or an offline restart routes by the old bytes. The swap stays open so a failed routing publication can put them back.
    let (cache, cache_failed) = write_cache(cache_writes);
    if let Some((_, path)) = cache_failed
        .iter()
        .find(|(id, _)| cache_inputs.contains(id))
    {
        let reason = format!(
            "routing rule set cache `{}` could not be written after the candidate read it",
            path.display()
        );
        let rollback = cache.rollback();
        clean(&staged);
        return match rollback {
            Ok(()) => Err(reason),
            Err(error) => Err(format!("{reason}; cache rollback failed: {error}")),
        };
    }
    let transaction = crate::router_script::refresh_assets(|| {
        let transaction = swap_all(&staged)?;
        if let Some(route) = route
            && let Some(next) = next
            && let Err(reason) = route.publish_routing(Some(next))
        {
            return match transaction.rollback() {
                Ok(()) => Err(reason),
                Err(rollback) => Err(format!("{reason}; rollback failed: {rollback}")),
            };
        }
        Ok(transaction)
    });
    match transaction {
        Ok(transaction) => {
            // The new files and table are live; removing an obsolete backup stays best-effort.
            if let Some(error) = transaction.cleanup() {
                eprintln!("geodata: asset backup cleanup failed: {error}");
            }
            if let Some(error) = cache.cleanup() {
                eprintln!("geodata: routing rule set cache backup cleanup failed: {error}");
            }
            Ok(())
        }
        Err(reason) => {
            let rollback = cache.rollback();
            clean(&staged);
            match rollback {
                Ok(()) => Err(reason),
                Err(error) => Err(format!("{reason}; cache rollback failed: {error}")),
            }
        }
    }
}

fn reload(
    route: Option<&RouteShared>,
    root: &Json,
    remote: &crate::router::RemoteSetCache,
) -> Result<(), String> {
    if let Some(route) = route {
        // Parse before either writer lock, then publish under the asset write guard so a flow's router clone reads one generation.
        let (prepared, cache_writes, cache_inputs) =
            crate::router::with_candidate_assets(HashMap::new(), || {
                route.prepare_routing(root, remote)
            });
        let next = prepared?;
        let (cache, cache_failed) = write_cache(cache_writes);
        if let Some((_, path)) = cache_failed
            .iter()
            .find(|(id, _)| cache_inputs.contains(id))
        {
            let reason = format!(
                "routing rule set cache `{}` could not be written after the candidate read it",
                path.display()
            );
            return match cache.rollback() {
                Ok(()) => Err(reason),
                Err(error) => Err(format!("{reason}; cache rollback failed: {error}")),
            };
        }
        if let Err(reason) = crate::router_script::refresh_assets(|| route.publish_routing(next)) {
            return match cache.rollback() {
                Ok(()) => Err(reason),
                Err(error) => Err(format!("{reason}; cache rollback failed: {error}")),
            };
        }
        if let Some(error) = cache.cleanup() {
            eprintln!("geodata: routing rule set cache backup cleanup failed: {error}");
        }
    }
    Ok(())
}

/// Publish each cache independently and best-effort, as the reference does: one unwritable path is named and skipped, while every writable cache still lands for an offline restart.
fn write_cache(writes: crate::router::CacheWrites) -> (Transaction, Vec<(u64, PathBuf)>) {
    let mut transaction = Transaction { swaps: Vec::new() };
    let mut failed = Vec::new();
    for write in writes {
        let target = write.target;
        let stage = match stage_cache(&target, write.body) {
            Ok(stage) => stage,
            Err(reason) => {
                eprintln!("geodata: routing rule set cache not written: {reason}");
                failed.push((write.id, target));
                continue;
            }
        };
        match swap_one(&stage) {
            Ok(swap) => transaction.swaps.push(swap),
            Err(reason) => {
                let _ = std::fs::remove_file(&stage.temp);
                eprintln!("geodata: routing rule set cache not written: {reason}");
                failed.push((write.id, target));
            }
        }
    }
    (transaction, failed)
}

fn stage_cache(target: &std::path::Path, body: crate::router::CacheBody) -> Result<Stage, String> {
    let bytes = body
        .into_bytes()
        .map_err(|reason| format!("routing rule set cache: {reason}"))?;
    if target.is_dir() {
        return Err(format!(
            "routing rule set cache: {} is a directory",
            target.display()
        ));
    }
    let temp = unique_path(target, ".tmp")
        .map_err(|reason| format!("routing rule set cache: {reason}"))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|error| format!("cannot create {}: {error}", temp.display()))?;
    let result = (|| {
        file.write_all(&bytes)
            .map_err(|error| format!("cannot write {}: {error}", target.display()))?;
        file.flush()
            .map_err(|error| format!("cannot flush {}: {error}", target.display()))
    })();
    if let Err(reason) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("routing rule set cache: {reason}"));
    }
    Ok(Stage {
        target: target.to_owned(),
        temp,
    })
}

#[derive(Debug)]
struct Stage {
    target: PathBuf,
    temp: PathBuf,
}

/// The staged bytes so far, summed over the temp files: the aggregate budget is charged on what is actually on disk, independent of how many assets the config names.
fn staged_bytes(staged: &[Stage]) -> u64 {
    staged.iter().fold(0u64, |sum, stage| {
        sum.saturating_add(std::fs::metadata(&stage.temp).map_or(0, |meta| meta.len()))
    })
}

fn download_all(assets: &[Asset], outbound: &Outbound) -> Result<Vec<Stage>, String> {
    let dirs = crate::router::asset_dirs();
    let mut staged = Vec::with_capacity(assets.len());
    for asset in assets {
        match download_one(asset, outbound, &dirs) {
            Ok(stage) => {
                staged.push(stage);
                // Aggregate staging budget: the per-asset cap alone lets a hundred assets stage unbounded disk before any swap.
                if staged_bytes(&staged) > MAX_DOWNLOAD {
                    clean(&staged);
                    return Err("staged geodata assets exceed the aggregate size budget".to_owned());
                }
            }
            Err(reason) => {
                clean(&staged);
                return Err(reason);
            }
        }
    }
    Ok(staged)
}

fn download_one(asset: &Asset, outbound: &Outbound, dirs: &[PathBuf]) -> Result<Stage, String> {
    let target = asset_path(&asset.file, dirs).ok_or_else(|| {
        format!(
            "invalid geodata asset file: {}: the file is not a regular file under the asset directories",
            asset.file
        )
    })?;
    let temp = unique_path(&target, ".tmp")?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|error| format!("cannot create {}: {error}", temp.display()))?;
    let result = (|| {
        file.write_all(LUA_GUARD)
            .map_err(|error| error.to_string())?;
        fetch(&asset.url, outbound, &mut file)?;
        file.flush().map_err(|error| error.to_string())
    })();
    if let Err(reason) = result {
        drop(file);
        let _ = std::fs::remove_file(&temp);
        return Err(reason);
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o644));
    }
    Ok(Stage { target, temp })
}

fn unique_path(target: &Path, suffix: &str) -> Result<PathBuf, String> {
    let directory = target
        .parent()
        .ok_or_else(|| format!("{} names no directory", target.display()))?;
    let base = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("asset");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0..100 {
        let candidate = directory.join(format!(
            ".{base}.{}.{nanos}.{attempt}{suffix}",
            std::process::id()
        ));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "cannot name a temporary file beside {}",
        target.display()
    ))
}

fn clean(staged: &[Stage]) {
    for stage in staged {
        let _ = std::fs::remove_file(&stage.temp);
    }
}

static PENDING_RESTORES: OnceLock<Mutex<Vec<(PathBuf, PathBuf)>>> = OnceLock::new();

fn pending_restores() -> &'static Mutex<Vec<(PathBuf, PathBuf)>> {
    PENDING_RESTORES.get_or_init(|| Mutex::new(Vec::new()))
}

fn remember_restore(target: PathBuf, backup: PathBuf) {
    let Ok(mut pending) = pending_restores().lock() else {
        return;
    };
    pending.retain(|(known_target, _)| known_target != &target);
    pending.push((target, backup));
}

fn forget_restore(target: &Path) {
    let Ok(mut pending) = pending_restores().lock() else {
        return;
    };
    pending.retain(|(known_target, _)| known_target != target);
}

/// A failed rollback leaves the backup in place; retry it before a refresh moves the asset again,
/// refuse while a backup still cannot be restored, and forget one that is gone for good.
fn retry_pending_restores() -> Result<(), String> {
    let Ok(mut pending) = pending_restores().lock() else {
        return Err("geodata pending restore lock is poisoned".to_owned());
    };
    let mut failures = Vec::new();
    pending.retain(|(target, backup)| match replace_file(backup, target) {
        Ok(()) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            failures.push(format!(
                "cannot restore {} from {}: {error}",
                target.display(),
                backup.display()
            ));
            true
        }
    });
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "geodata pending restore failed: {}",
            failures.join("; ")
        ))
    }
}

#[cfg(test)]
fn pending_restore_count() -> usize {
    pending_restores().lock().map_or(0, |pending| pending.len())
}

#[cfg(test)]
fn clear_pending_restores() {
    if let Ok(mut pending) = pending_restores().lock() {
        pending.clear();
    }
}

struct Transaction {
    swaps: Vec<Swap>,
}

struct Swap {
    target: PathBuf,
    backup: Option<PathBuf>,
}

fn swap_all(staged: &[Stage]) -> Result<Transaction, String> {
    let mut transaction = Transaction { swaps: Vec::new() };
    for stage in staged {
        match swap_one(stage) {
            Ok(swap) => transaction.swaps.push(swap),
            Err(reason) => {
                return match transaction.rollback() {
                    Ok(()) => Err(reason),
                    Err(rollback) => Err(format!("{reason}; rollback failed: {rollback}")),
                };
            }
        }
    }
    Ok(transaction)
}

#[allow(clippy::too_many_lines)]
fn swap_one(stage: &Stage) -> Result<Swap, String> {
    let meta = match std::fs::symlink_metadata(&stage.target) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!(
                "cannot inspect {}: {error}",
                stage.target.display()
            ));
        }
    };
    let backup = if let Some(meta) = meta {
        let backup = unique_path(&stage.target, ".bak")?;
        // Swap the old inode into the temporary path, then move it to the backup, so the public path changes atomically even when a hard link is refused for a root-owned asset.
        if exchange_paths(&stage.temp, &stage.target).is_ok() {
            match std::fs::rename(&stage.temp, &backup) {
                Ok(()) => {
                    return Ok(Swap {
                        target: stage.target.clone(),
                        backup: Some(backup),
                    });
                }
                Err(error) => {
                    if exchange_paths(&stage.temp, &stage.target).is_err() {
                        let kept = unique_path(&stage.target, ".bak")?;
                        if std::fs::rename(&stage.temp, &kept).is_err() {
                            std::fs::copy(&stage.temp, &kept).map_err(|copy| {
                                format!(
                                    "cannot move the old {} aside: {error}; cannot keep it at {}: {copy}",
                                    stage.target.display(),
                                    kept.display()
                                )
                            })?;
                            let _ = std::fs::remove_file(&stage.temp);
                        }
                        return Err(format!(
                            "cannot move the old {} aside: {error}; kept it at {}",
                            stage.target.display(),
                            kept.display()
                        ));
                    }
                }
            }
        }
        // Link or copy the old entry aside, so the public path keeps a complete entry until the atomic replace; a crash cannot leave it absent.
        if std::fs::hard_link(&stage.target, &backup).is_err() {
            if meta.file_type().is_symlink() {
                #[cfg(unix)]
                {
                    let target = std::fs::read_link(&stage.target).map_err(|error| {
                        format!("cannot back up {}: {error}", stage.target.display())
                    })?;
                    if let Err(error) = std::os::unix::fs::symlink(&target, &backup) {
                        let _ = std::fs::remove_file(&backup);
                        return Err(format!(
                            "cannot back up {}: {error}",
                            stage.target.display()
                        ));
                    }
                }
                #[cfg(not(unix))]
                return Err(format!(
                    "cannot back up the symlink {}",
                    stage.target.display()
                ));
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let meta = std::fs::metadata(&stage.target).map_err(|error| {
                        format!("cannot back up {}: {error}", stage.target.display())
                    })?;
                    let owned = meta.uid() == unsafe { libc::geteuid() }
                        && meta.gid() == unsafe { libc::getegid() };
                    if !owned {
                        return Err(format!(
                            "cannot back up {}: hard link refused and a copy would change its owner",
                            stage.target.display()
                        ));
                    }
                }
                if let Err(error) = std::fs::copy(&stage.target, &backup) {
                    let _ = std::fs::remove_file(&backup);
                    return Err(format!(
                        "cannot back up {}: {error}",
                        stage.target.display()
                    ));
                }
            }
        }
        Some(backup)
    } else {
        None
    };
    if let Err(error) = replace_file(&stage.temp, &stage.target) {
        if let Some(backup) = &backup {
            let _ = std::fs::remove_file(backup);
        }
        return Err(format!(
            "cannot move {} into place: {error}",
            stage.temp.display()
        ));
    }
    Ok(Swap {
        target: stage.target.clone(),
        backup,
    })
}

impl Transaction {
    fn rollback(self) -> Result<(), String> {
        let mut failure = None;
        for swap in self.swaps.into_iter().rev() {
            match swap.backup {
                Some(backup) => {
                    if let Err(error) = replace_file(&backup, &swap.target) {
                        failure.get_or_insert(format!(
                            "cannot restore {} from {}: {error}",
                            swap.target.display(),
                            backup.display()
                        ));
                        remember_restore(swap.target.clone(), backup);
                    } else {
                        forget_restore(&swap.target);
                    }
                }
                None => {
                    if let Err(error) = std::fs::remove_file(&swap.target)
                        && error.kind() != std::io::ErrorKind::NotFound
                    {
                        failure.get_or_insert(format!(
                            "cannot remove {}: {error}",
                            swap.target.display()
                        ));
                    }
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn cleanup(self) -> Option<String> {
        let mut failures = Vec::new();
        for swap in self.swaps {
            if let Some(backup) = swap.backup
                && let Err(error) = std::fs::remove_file(&backup)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                failures.push(format!("{}: {error}", backup.display()));
            }
        }
        (!failures.is_empty()).then(|| failures.join("; "))
    }
}

/// `fetch` for callers that already hold a byte sink (rule-set prefetch through the asset outbound).
pub(crate) fn fetch_via(
    url: &str,
    outbound: &Outbound,
    writer: &mut Vec<u8>,
) -> Result<(), String> {
    fetch(url, outbound, writer)
}

fn fetch(url: &str, outbound: &Outbound, writer: &mut impl Write) -> Result<(), String> {
    // One absolute budget across every redirect hop, as in `fetch_remote`: a server dripping below the idle timeout must not pin the refresh thread forever.
    let deadline = Instant::now()
        .checked_add(FETCH_BUDGET)
        .ok_or_else(|| "fetch budget overflows".to_owned())?;
    let mut current = url.to_owned();
    let mut redirects = 0;
    loop {
        let mut redirect: Option<Option<String>> = None;
        request_any(
            &current,
            Some(outbound),
            Some(deadline),
            false,
            &[],
            &mut |head, body| {
                if (300..400).contains(&head.status) {
                    redirect = Some(head.header("location").map(str::to_owned));
                    return Ok(());
                }
                check_body_status(head)?;
                write_stream_body(head, body, writer)
            },
        )?;
        if let Some(location) = redirect {
            if redirects >= 20 {
                return Err("stopped after 20 redirects".to_owned());
            }
            redirects += 1;
            let location =
                location.ok_or_else(|| "redirected without a Location header".to_owned())?;
            current = resolve_location(&current, &location)?;
            continue;
        }
        return Ok(());
    }
}

/// A remote rule set's bytes, dialled directly rather than through an outbound: the routing block
/// is parsed before the outbound registry exists, so the fetch cannot name a lane yet.
pub(crate) fn fetch_remote(url: &str) -> Result<Vec<u8>, String> {
    fetch_remote_with(url, &[])
}

pub(crate) fn fetch_remote_header(url: &str, name: &str, value: &str) -> Result<Vec<u8>, String> {
    fetch_remote_with(url, &[(name.to_owned(), value.to_owned())])
}

fn fetch_remote_with(url: &str, extra: &[(String, String)]) -> Result<Vec<u8>, String> {
    let deadline = Instant::now()
        .checked_add(FETCH_BUDGET)
        .ok_or_else(|| "remote fetch budget overflows".to_owned())?;
    let mut current = url.to_owned();
    let mut redirects = 0;
    // The configured URL may be LAN-hosted; a cross-origin hop may not resolve locally.
    let mut global_only = false;
    loop {
        let mut redirect: Option<Option<String>> = None;
        let mut answer = None;
        request_any(
            &current,
            None,
            Some(deadline),
            global_only,
            extra,
            &mut |head, body| {
                if (300..400).contains(&head.status) {
                    redirect = Some(head.header("location").map(str::to_owned));
                    return Ok(());
                }
                check_body_status(head)?;
                let mut bytes = Vec::new();
                write_stream_body(head, body, &mut bytes)?;
                answer = Some(bytes);
                Ok(())
            },
        )?;
        if let Some(location) = redirect {
            if redirects >= 20 {
                return Err("stopped after 20 redirects".to_owned());
            }
            redirects += 1;
            let location =
                location.ok_or_else(|| "redirected without a Location header".to_owned())?;
            let resolved = resolve_remote_location(&current, &location)?;
            let same = HttpUrl::parse(&current).is_ok_and(|from| {
                HttpUrl::parse(&resolved)
                    .is_ok_and(|to| from.authority.eq_ignore_ascii_case(&to.authority))
            });
            if !same {
                global_only = true;
            }
            current = resolved;
            continue;
        }
        return answer.ok_or_else(|| "the fetch answered no body".to_owned());
    }
}

fn check_body_status(response: &ResponseHead) -> Result<(), String> {
    if response.status == 206 {
        let range = response
            .header("content-range")
            .ok_or_else(|| "partial content without Content-Range".to_owned())?;
        if !full_content_range(range) {
            return Err(format!("partial content is not the full body: {range}"));
        }
        return Ok(());
    }
    if !(200..300).contains(&response.status) {
        return Err(format!("unexpected status code: {}", response.status));
    }
    Ok(())
}

fn full_content_range(value: &str) -> bool {
    let mut words = value.split_whitespace();
    if !words
        .next()
        .is_some_and(|unit| unit.eq_ignore_ascii_case("bytes"))
    {
        return false;
    }
    let Some(range) = words.next() else {
        return false;
    };
    let Some((span, total)) = range.split_once('/') else {
        return false;
    };
    let Some((start, end)) = span.split_once('-') else {
        return false;
    };
    let (Ok(start), Ok(end), Ok(total)) = (
        start.trim().parse::<u64>(),
        end.trim().parse::<u64>(),
        total.trim().parse::<u64>(),
    ) else {
        return false;
    };
    start == 0 && end.checked_add(1) == Some(total)
}

/// A stable, bounded listing of the directories a lookup searched, for an actionable error.
fn searched(dirs: &[PathBuf]) -> String {
    const MAX: usize = 8;
    let mut shown = dirs
        .iter()
        .take(MAX)
        .map(|dir| dir.display().to_string())
        .collect::<Vec<_>>();
    if dirs.len() > MAX {
        shown.push(format!("and {} more", dirs.len() - MAX));
    }
    shown.join(", ")
}

/// Stage a missing `geosite.dat` or `geoip.dat` once, from the pinned rules dataset, into the
/// first asset directory this process can write; the caller retries its lookup afterwards.
pub(crate) fn ensure_asset(file: &str, dirs: &[PathBuf]) -> Result<PathBuf, String> {
    static STAGED: std::sync::OnceLock<std::sync::Mutex<HashMap<String, PathBuf>>> =
        std::sync::OnceLock::new();
    if std::env::var_os("FERROX_GEO_NO_FETCH").is_some() {
        return Err("asset staging is disabled by FERROX_GEO_NO_FETCH".to_owned());
    }
    let name = Path::new(file)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("asset `{file}` is not a file name"))?;
    if name != "geosite.dat" && name != "geoip.dat" {
        return Err(format!("asset `{file}` has no pinned download source"));
    }
    let staged = STAGED.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    if let Some(path) = staged
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(name)
        .cloned()
    {
        return Ok(path);
    }
    let base = std::env::var("FERROX_GEO_BASE_URL_PREFIX")
        .ok()
        .filter(|base| !base.trim().is_empty())
        .unwrap_or_else(|| {
            "https://github.com/XTLS/Xray-rules-dat/releases/latest/download".to_owned()
        });
    let url = format!("{base}/{name}.gz");
    // fetch_remote already streams the gzip body decompressed.
    let bytes = fetch_remote(&url).map_err(|error| {
        format!(
            "could not download `{name}`: {error}; place it in one of {} or set FERROX_ASSET_DIR",
            searched(dirs)
        )
    })?;
    if bytes.len() as u64 > MAX_DOWNLOAD {
        return Err(format!("downloaded `{name}` exceeds the size bound"));
    }
    if bytes.len() < 1024 {
        return Err(format!(
            "downloaded `{name}` is too small to be a geo asset"
        ));
    }
    let mut last = None;
    for dir in dirs {
        if std::fs::create_dir_all(dir).is_err() {
            continue;
        }
        let path = dir.join(name);
        match write_atomic(&path, &bytes) {
            Ok(()) => {
                staged
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(name.to_owned(), path.clone());
                return Ok(path);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last.map_or_else(
        || {
            format!(
                "no asset directory was writable; searched {}; set FERROX_ASSET_DIR to a writable directory",
                searched(dirs)
            )
        },
        |error| {
            format!(
                "no asset directory was writable: {error}; searched {}; set FERROX_ASSET_DIR",
                searched(dirs)
            )
        },
    ))
}

/// Publish a cache only after its bytes have been validated, and never leave a half-written file:
/// the temp lives beside the target and the previous file is moved aside only after the write ends.
pub(crate) fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if target.is_dir() {
        return Err(format!("{} is a directory", target.display()));
    }
    let temp = unique_path(target, ".tmp")?;
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| format!("cannot create {}: {error}", temp.display()))?;
        file.write_all(bytes).map_err(|error| error.to_string())?;
        file.flush().map_err(|error| error.to_string())
    })();
    if let Err(reason) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(reason);
    }
    if let Err(error) = replace_file(&temp, target) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("cannot replace {}: {error}", target.display()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn exchange_paths(left: &Path, right: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    let left = CString::new(left.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    let right = CString::new(right.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            left.as_ptr(),
            libc::AT_FDCWD,
            right.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn exchange_paths(left: &Path, right: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    let left = CString::new(left.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    let right = CString::new(right.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL"))?;
    let result = unsafe { libc::renamex_np(left.as_ptr(), right.as_ptr(), libc::RENAME_SWAP) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn exchange_paths(_left: &Path, _right: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic exchange is not supported",
    ))
}

#[cfg(not(windows))]
fn replace_file(temp: &Path, target: &Path) -> io::Result<()> {
    std::fs::rename(temp, target)
}

#[cfg(windows)]
fn replace_file(temp: &Path, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let from: Vec<u16> = temp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let replaced = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if replaced == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[derive(Debug)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[cfg(test)]
impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug)]
struct ResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
}

impl ResponseHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }
}

fn request_any(
    url: &str,
    outbound: Option<&Outbound>,
    deadline: Option<Instant>,
    global_only: bool,
    extra: &[(String, String)],
    consume: &mut dyn FnMut(&ResponseHead, &mut dyn BufRead) -> Result<(), String>,
) -> Result<(), String> {
    let url = HttpUrl::parse(url)?;
    if outbound.is_some() && !url.tls {
        return Err("geodata asset url must be https".to_owned());
    }
    let stream = match outbound {
        Some(outbound) => {
            let destination = Destination::Name(url.host.clone(), url.port);
            crate::proxy::probe_stream(outbound, &destination, fetch_budget(deadline)?)
                .ok_or_else(|| format!("cannot dial {}", url.authority))?
        }
        None => direct_stream(&url, deadline, global_only)?,
    };
    let mut stream = DeadlineIo::new(stream, deadline);
    if !url.tls {
        write_request(&url, &mut stream, extra)?;
        stream.end_request();
        let mut reader = BufReader::new(stream);
        let head = read_head(&mut reader)?;
        return consume(&head, &mut reader);
    }
    let config = ferrox_core::tls::TlsConfig {
        server_name: url.host.clone(),
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()].into(),
        roots: crate::quic::system_roots(),
        resumption: true,
        ..ferrox_core::tls::TlsConfig::default()
    };
    let mut session = ferrox_core::tls::RustlsProvider::connect(&config, stream)
        .map_err(|error| error.to_string())?;
    session.handshake().map_err(|error| error.to_string())?;
    if session.alpn() == Some(b"h2") {
        return request_h2(&url, &mut session, extra, consume);
    }
    write_request(&url, &mut session, extra)?;
    let mut reader = BufReader::new(session);
    let head = read_head(&mut reader)?;
    consume(&head, &mut reader)
}

struct H2Frame {
    len: usize,
    kind: u8,
    flags: u8,
    id: u32,
    body: Vec<u8>,
}

fn read_h2_frame(stream: &mut impl Read) -> io::Result<H2Frame> {
    let mut head = [0u8; 9];
    stream.read_exact(&mut head)?;
    let len = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
    if len > H2_FRAME_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "geodata h2 frame exceeds the frame size",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(H2Frame {
        len,
        kind: head[3],
        flags: head[4],
        id: u32::from_be_bytes(head[5..9].try_into().unwrap()) & 0x7FFF_FFFF,
        body,
    })
}

fn write_h2_frame(
    stream: &mut impl Write,
    kind: u8,
    flags: u8,
    id: u32,
    body: &[u8],
) -> io::Result<()> {
    stream.write_all(&crate::h2::frame_head(body.len(), kind, flags, id))?;
    stream.write_all(body)
}

fn h2_window(stream: &mut impl Write, id: u32, increment: u32) -> io::Result<()> {
    write_h2_frame(stream, crate::h2::T_WINDOW, 0, id, &increment.to_be_bytes())
}

/// Strip the padding a frame's flags add, and a HEADERS frame's priority field, without copying.
fn h2_payload(flags: u8, body: &[u8], headers: bool) -> Option<&[u8]> {
    let mut rest = body;
    if flags & crate::h2::F_PADDED != 0 {
        let (&pad, tail) = rest.split_first()?;
        let pad = usize::from(pad);
        if pad > tail.len() {
            return None;
        }
        rest = &tail[..tail.len() - pad];
    }
    if headers && flags & crate::h2::F_PRIORITY != 0 {
        if rest.len() < 5 {
            return None;
        }
        rest = &rest[5..];
    }
    Some(rest)
}

fn decode_h2_headers(
    decoder: &mut crate::h2::Decoder,
    block: &[u8],
    status: &mut Option<u16>,
    headers: &mut Vec<(String, String)>,
    fields: &mut usize,
) -> Result<(), String> {
    let mut refused = None;
    let complete = decoder.decode(block, &mut |name, value| {
        if refused.is_some() {
            return;
        }
        if name == b":status" {
            let code = std::str::from_utf8(value)
                .ok()
                .and_then(|value| value.parse::<u16>().ok());
            if code.is_some_and(|code| (100..=999).contains(&code)) {
                *status = code;
            } else {
                refused = Some("geodata h2 response carries an invalid :status".to_owned());
            }
            return;
        }
        if name.starts_with(b":") {
            return;
        }
        *fields += 1;
        if *fields > MAX_HEADERS {
            refused = Some(format!(
                "geodata h2 response carries more than {MAX_HEADERS} headers"
            ));
            return;
        }
        headers.push((
            String::from_utf8_lossy(name).to_ascii_lowercase(),
            String::from_utf8_lossy(value).into_owned(),
        ));
    });
    if complete.is_none() && refused.is_none() {
        refused = Some("geodata h2 response has malformed headers".to_owned());
    }
    refused.map_or(Ok(()), Err)
}

#[allow(clippy::too_many_lines)]
fn read_h2_head(stream: &mut (impl Read + Write)) -> Result<(ResponseHead, bool, u64), String> {
    let mut decoder = crate::h2::Decoder::default();
    let mut block = Vec::new();
    let mut status = None;
    let mut headers = Vec::new();
    let mut fields = 0;
    let mut end_stream = false;
    let mut wire = 0u64;
    loop {
        let frame =
            read_h2_frame(stream).map_err(|error| format!("geodata h2 response: {error}"))?;
        wire = wire.saturating_add((frame.len + 9) as u64);
        if wire > MAX_WIRE {
            return Err("geodata h2 response exceeds the wire limit".to_owned());
        }
        match frame.kind {
            crate::h2::T_SETTINGS => {
                if frame.flags & crate::h2::F_ACK == 0 {
                    write_h2_frame(stream, crate::h2::T_SETTINGS, crate::h2::F_ACK, 0, &[])
                        .map_err(|error| error.to_string())?;
                    stream.flush().map_err(|error| error.to_string())?;
                }
            }
            crate::h2::T_PING => {
                if frame.flags & crate::h2::F_ACK == 0 {
                    write_h2_frame(stream, crate::h2::T_PING, crate::h2::F_ACK, 0, &frame.body)
                        .map_err(|error| error.to_string())?;
                    stream.flush().map_err(|error| error.to_string())?;
                }
            }
            crate::h2::T_HEADERS | crate::h2::T_CONT => {
                if frame.id != H2_STREAM {
                    continue;
                }
                if frame.kind == crate::h2::T_HEADERS {
                    end_stream = frame.flags & crate::h2::F_END != 0;
                }
                let payload = if frame.kind == crate::h2::T_HEADERS {
                    h2_payload(frame.flags, &frame.body, true)
                        .ok_or_else(|| "geodata h2 response has malformed headers".to_owned())?
                } else {
                    &frame.body
                };
                if block.len() + payload.len() > crate::h2::HEAD_CAP {
                    return Err(format!(
                        "geodata h2 response headers exceed {} bytes",
                        crate::h2::HEAD_CAP
                    ));
                }
                block.extend_from_slice(payload);
                if frame.flags & crate::h2::F_END_HEADERS == 0 {
                    continue;
                }
                decode_h2_headers(&mut decoder, &block, &mut status, &mut headers, &mut fields)?;
                match status {
                    Some(code) if (100..200).contains(&code) => {
                        if end_stream {
                            return Err(
                                "geodata h2 response ended on an informational response".to_owned()
                            );
                        }
                        status = None;
                        headers.clear();
                        fields = 0;
                        block.clear();
                        end_stream = false;
                    }
                    Some(code) => {
                        return Ok((
                            ResponseHead {
                                status: code,
                                headers,
                            },
                            end_stream,
                            wire,
                        ));
                    }
                    None => {
                        return Err("geodata h2 response headers carry no :status".to_owned());
                    }
                }
            }
            crate::h2::T_RST => {
                if frame.id == H2_STREAM {
                    return Err("geodata h2 stream was reset".to_owned());
                }
            }
            crate::h2::T_GOAWAY if frame.body.len() >= 8 => {
                let last = u32::from_be_bytes(frame.body[..4].try_into().unwrap()) & 0x7FFF_FFFF;
                if last < H2_STREAM {
                    return Err("geodata h2 connection closed before the response".to_owned());
                }
            }
            crate::h2::T_DATA if frame.id == H2_STREAM => {
                return Err("geodata h2 response body arrived before its headers".to_owned());
            }
            _ => {}
        }
    }
}

fn request_h2(
    url: &HttpUrl,
    stream: &mut (impl Read + Write),
    extra: &[(String, String)],
    consume: &mut dyn FnMut(&ResponseHead, &mut dyn BufRead) -> Result<(), String>,
) -> Result<(), String> {
    stream
        .write_all(crate::h2::MAGIC)
        .map_err(|error| error.to_string())?;
    let mut settings = Vec::with_capacity(6);
    settings.extend_from_slice(&crate::h2::S_PUSH.to_be_bytes());
    settings.extend_from_slice(&0u32.to_be_bytes());
    write_h2_frame(stream, crate::h2::T_SETTINGS, 0, 0, &settings)
        .map_err(|error| error.to_string())?;
    let mut headers: Vec<(&str, &str)> = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":path", url.path.as_str()),
        (":authority", url.authority.as_str()),
        ("user-agent", USER_AGENT),
        ("accept", "*/*"),
        ("accept-encoding", "gzip"),
    ];
    for (name, value) in extra {
        headers.push((name.as_str(), value.as_str()));
    }
    let block = crate::h2::block_encode(&headers);
    if block.len() > crate::h2::HEAD_CAP {
        return Err(format!(
            "geodata h2 request headers exceed {} bytes",
            crate::h2::HEAD_CAP
        ));
    }
    let first = block.len().min(H2_FRAME_MAX);
    let (head, mut rest) = block.split_at(first);
    write_h2_frame(
        stream,
        crate::h2::T_HEADERS,
        crate::h2::F_END
            | if rest.is_empty() {
                crate::h2::F_END_HEADERS
            } else {
                0
            },
        H2_STREAM,
        head,
    )
    .map_err(|error| error.to_string())?;
    while !rest.is_empty() {
        let take = rest.len().min(H2_FRAME_MAX);
        let (chunk, tail) = rest.split_at(take);
        write_h2_frame(
            stream,
            crate::h2::T_CONT,
            if tail.is_empty() {
                crate::h2::F_END_HEADERS
            } else {
                0
            },
            H2_STREAM,
            chunk,
        )
        .map_err(|error| error.to_string())?;
        rest = tail;
    }
    stream.flush().map_err(|error| error.to_string())?;
    let (head, done, wire) = read_h2_head(&mut *stream)?;
    let mut body = BufReader::new(H2Body::new(stream, done, wire));
    consume(&head, &mut body)
}

struct H2Body<'a, S> {
    stream: &'a mut S,
    pending: Vec<u8>,
    at: usize,
    wire: u64,
    done: bool,
}

impl<'a, S: Read + Write> H2Body<'a, S> {
    fn new(stream: &'a mut S, done: bool, wire: u64) -> Self {
        Self {
            stream,
            pending: Vec::new(),
            at: 0,
            wire,
            done,
        }
    }
}

impl<S: Read + Write> Read for H2Body<'_, S> {
    #[allow(clippy::too_many_lines)]
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.at < self.pending.len() {
                let len = (self.pending.len() - self.at).min(buffer.len());
                buffer[..len].copy_from_slice(&self.pending[self.at..self.at + len]);
                self.at += len;
                return Ok(len);
            }
            self.pending.clear();
            self.at = 0;
            if self.done {
                return Ok(0);
            }
            let frame = read_h2_frame(self.stream)?;
            self.wire = self.wire.saturating_add((frame.len + 9) as u64);
            if self.wire > MAX_WIRE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "geodata h2 body exceeds the wire limit",
                ));
            }
            match frame.kind {
                crate::h2::T_SETTINGS => {
                    if frame.flags & crate::h2::F_ACK == 0 {
                        write_h2_frame(
                            self.stream,
                            crate::h2::T_SETTINGS,
                            crate::h2::F_ACK,
                            0,
                            &[],
                        )?;
                        self.stream.flush()?;
                    }
                }
                crate::h2::T_PING => {
                    if frame.flags & crate::h2::F_ACK == 0 {
                        write_h2_frame(
                            self.stream,
                            crate::h2::T_PING,
                            crate::h2::F_ACK,
                            0,
                            &frame.body,
                        )?;
                        self.stream.flush()?;
                    }
                }
                crate::h2::T_DATA => {
                    if frame.id != H2_STREAM {
                        continue;
                    }
                    let payload = h2_payload(frame.flags, &frame.body, false).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "geodata h2 body has malformed padding",
                        )
                    })?;
                    if frame.flags & crate::h2::F_END != 0 {
                        self.done = true;
                    }
                    if frame.len > 0 {
                        if !self.done {
                            h2_window(self.stream, H2_STREAM, frame.len as u32)?;
                        }
                        h2_window(self.stream, 0, frame.len as u32)?;
                        self.stream.flush()?;
                    }
                    self.pending = payload.to_vec();
                    self.at = 0;
                }
                crate::h2::T_HEADERS | crate::h2::T_CONT => {
                    if frame.id == H2_STREAM && frame.flags & crate::h2::F_END != 0 {
                        self.done = true;
                    }
                }
                crate::h2::T_RST => {
                    if frame.id == H2_STREAM {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "geodata h2 stream was reset",
                        ));
                    }
                }
                crate::h2::T_GOAWAY if frame.body.len() >= 8 => {
                    let last =
                        u32::from_be_bytes(frame.body[..4].try_into().unwrap()) & 0x7FFF_FFFF;
                    if last < H2_STREAM {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "geodata h2 connection closed before the body",
                        ));
                    }
                }
                _ => {}
            }
        }
    }
}

fn fetch_budget(deadline: Option<Instant>) -> Result<Duration, String> {
    let Some(deadline) = deadline else {
        return Ok(IDLE);
    };
    let now = Instant::now();
    if now >= deadline {
        return Err("remote fetch outlasted its budget".to_owned());
    }
    Ok(deadline - now)
}

fn fetch_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "remote fetch outlasted its budget")
}

/// macOS refuses a socket timeout once the peer has gone, with EINVAL; such a socket is terminal,
/// so the read that follows cannot block and the deadline is still checked for it afterwards.
fn arm_timeout(result: io::Result<()>) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if result
        .as_ref()
        .is_err_and(|error| error.kind() == io::ErrorKind::InvalidInput)
    {
        return Ok(());
    }
    result
}

/// The dial's socket with one absolute deadline over every read and write, so a peer that keeps
/// trickling below the idle timeout still runs out of the fetch's budget.
struct DeadlineIo {
    inner: crate::conn::Connection,
    deadline: Option<Instant>,
}

impl DeadlineIo {
    fn new(inner: crate::conn::Connection, deadline: Option<Instant>) -> Self {
        Self { inner, deadline }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let Some(deadline) = self.deadline else {
            return Ok(IDLE);
        };
        let now = Instant::now();
        if now >= deadline {
            return Err(fetch_timeout());
        }
        Ok(deadline - now)
    }

    fn expired(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// The request is whole: half-close so a server that answers before reading it sees end of
    /// stream instead of aborting the connection, which on BSD discards the reply it already sent.
    fn end_request(&self) {
        let _ = self.inner.shutdown(Shutdown::Write);
    }
}

impl Read for DeadlineIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.deadline.is_some() {
            let left = self.remaining()?;
            arm_timeout(
                self.inner
                    .set_read_timeout(Some(left.max(Duration::from_millis(1)))),
            )?;
            self.inner.set_read_until(self.deadline);
        }
        let read = self.inner.read(buf)?;
        if self.expired() {
            return Err(fetch_timeout());
        }
        Ok(read)
    }
}

impl Write for DeadlineIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.deadline.is_some() {
            let left = self.remaining()?;
            arm_timeout(
                self.inner
                    .set_write_timeout(Some(left.max(Duration::from_millis(1)))),
            )?;
        }
        let written = self.inner.write(buf)?;
        if self.expired() {
            return Err(fetch_timeout());
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()?;
        if self.expired() {
            return Err(fetch_timeout());
        }
        Ok(())
    }
}

fn direct_stream(
    url: &HttpUrl,
    deadline: Option<Instant>,
    global_only: bool,
) -> Result<crate::conn::Connection, String> {
    // A redirect hop skips the hop so the global-only filter below decides where the name may land.
    let proxy = if global_only {
        None
    } else {
        proxy_for(url.tls, &url.host, &|key| std::env::var(key).ok())
    };
    direct_stream_with_proxy(url, deadline, global_only, proxy.as_ref())
}

fn direct_stream_with_proxy(
    url: &HttpUrl,
    deadline: Option<Instant>,
    global_only: bool,
    proxy: Option<&crate::foxy::UpstreamProxy>,
) -> Result<crate::conn::Connection, String> {
    use std::net::ToSocketAddrs as _;
    if !global_only && let Some(proxy) = proxy {
        // The hop resolves the destination; its failure is the error, never a direct dial past it.
        return crate::foxy::tcp_via(proxy, &url.host, url.port)
            .map_err(|_| format!("cannot dial {} through the configured proxy", url.authority));
    }
    let budget = fetch_budget(deadline)?;
    let addresses = crate::proxy::resolve_bounded(&url.host, url.port, budget, |host, port| {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(vec![std::net::SocketAddr::new(ip, port)]);
        }
        if let Some(resolver) = crate::dnsapp::installed()
            .filter(|resolver| !resolver.is_tun_hijack() || crate::tun_route::live_capture())
        {
            return resolver
                .lookup_local(host)
                .map(|(ips, _)| {
                    ips.into_iter()
                        .map(|ip| std::net::SocketAddr::new(ip, port))
                        .collect()
                })
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound));
        }
        (host, port)
            .to_socket_addrs()
            .map(std::iter::Iterator::collect)
    })
    .ok_or_else(|| format!("cannot resolve {} within its budget", url.authority))?;
    let mut addresses = addresses;
    if global_only {
        addresses.retain(|address| crate::proxy::is_global_ip(address.ip()));
        if addresses.is_empty() {
            return Err(format!(
                "{} resolves only to local addresses; refuses a redirect there",
                url.authority
            ));
        }
    }
    let mut last = None;
    for address in addresses {
        let left = fetch_budget(deadline)?
            .min(IDLE)
            .max(Duration::from_millis(1));
        match std::net::TcpStream::connect_timeout(&address, left) {
            Ok(stream) => {
                arm_timeout(stream.set_read_timeout(Some(left)))
                    .map_err(|error| error.to_string())?;
                arm_timeout(stream.set_write_timeout(Some(left)))
                    .map_err(|error| error.to_string())?;
                return Ok(crate::conn::Connection::Tcp(stream));
            }
            Err(error) => last = Some(error),
        }
    }
    Err(match last {
        Some(error) => format!("cannot dial {}: {error}", url.authority),
        None => format!("cannot resolve {}", url.authority),
    })
}

/// The configured hop for a fetch: `HTTPS_PROXY` for an https asset, `HTTP_PROXY` for a plain one,
/// and `ALL_PROXY` when neither names one. A host listed in `NO_PROXY` dials direct instead.
fn proxy_for(
    tls: bool,
    host: &str,
    get: &dyn Fn(&str) -> Option<String>,
) -> Option<crate::foxy::UpstreamProxy> {
    if no_proxy_matches(host, get("NO_PROXY").or_else(|| get("no_proxy")).as_deref()) {
        return None;
    }
    let keys: &[&str] = if tls {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    let raw = keys
        .iter()
        .find_map(|key| get(key))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())?;
    // A bare `host:port` names an HTTP proxy; an `https://` hop is still plain CONNECT to it.
    let text = if raw.contains("://") {
        raw
    } else {
        format!("http://{raw}")
    };
    crate::foxy::upstream_proxy(&text)
}

/// Whether a `NO_PROXY` list exempts a host: a bare `*` exempts everything, an entry matches the
/// host itself or any subdomain of it, and a port or bracket in the entry does not change the host.
fn no_proxy_matches(host: &str, list: Option<&str>) -> bool {
    let Some(list) = list else {
        return false;
    };
    let host = host.trim_matches('.').to_ascii_lowercase();
    list.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .any(|entry| {
            if entry == "*" {
                return true;
            }
            let entry = entry.trim_start_matches('.').to_ascii_lowercase();
            let entry = entry.split('/').next().unwrap_or("");
            let entry = entry
                .strip_prefix('[')
                .map_or(entry, |rest| rest.split(']').next().unwrap_or(""));
            let entry = entry.split(':').next().unwrap_or("");
            !entry.is_empty() && (host == entry || host.ends_with(&format!(".{entry}")))
        })
}

fn write_request(
    url: &HttpUrl,
    stream: &mut impl Write,
    extra: &[(String, String)],
) -> Result<(), String> {
    let mut head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nAccept-Encoding: gzip\r\n",
        url.path, url.authority
    );
    for (name, value) in extra {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(head.as_bytes())
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

/// One head line, bounded: `read_line` grows a `String` without limit, so a malicious
/// server pads a status, header, chunk-size or trailer line until the process is out
/// of memory. The take caps the bytes the read may consume, and a line that does not
/// end inside them is refused; a clean end of stream reads as an empty line, as before.
fn capped_line(reader: &mut dyn BufRead, what: &str) -> Result<String, String> {
    Ok(capped_line_eof(reader, what)?.unwrap_or_default())
}

fn capped_line_eof(reader: &mut dyn BufRead, what: &str) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let read = (&mut *reader)
        .take((MAX_HEAD_LINE + 2) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|error| error.to_string())?;
    if read == 0 {
        return Ok(None);
    }
    if !buf.ends_with(b"\n") {
        return Err(format!("geodata {what} exceeds {MAX_HEAD_LINE} bytes"));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| format!("geodata {what} is not UTF-8"))
}

fn contains_ignore_ascii_case(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    text.as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

#[allow(clippy::too_many_lines)]
fn read_head(reader: &mut impl BufRead) -> Result<ResponseHead, String> {
    let line = capped_line(reader, "status line")?;
    let mut status = line.split_whitespace();
    let version = status.next().unwrap_or_default();
    let code = status
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {line}"))?;
    if !version.starts_with("HTTP/") {
        return Err(format!("invalid HTTP status line: {line}"));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut lines = 0usize;
    loop {
        let line = capped_line(reader, "header line")?;
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        lines += 1;
        if lines > MAX_HEADERS {
            return Err(format!("geodata response headers exceed {MAX_HEADERS}"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some((_, value)) = headers.last_mut() else {
                return Err(format!("invalid HTTP header continuation: {line}"));
            };
            value.push(' ');
            value.push_str(line.trim());
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("invalid HTTP header line: {line}"));
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(ResponseHead {
        status: code,
        headers,
    })
}

#[cfg(test)]
fn read_response(reader: &mut impl Read) -> Result<Response, String> {
    let mut reader = BufReader::new(reader);
    let head = read_head(&mut reader)?;
    let body = read_body(&head, &mut reader)?;
    Ok(Response {
        status: head.status,
        headers: head.headers,
        body,
    })
}

/// Write the staged asset, decompressing a gzip body as it is read so the whole
/// decompressed set is never held beside the archive.
#[cfg(test)]
fn write_body(response: &Response, writer: &mut impl Write) -> Result<(), String> {
    let mut headers = response.headers.clone();
    headers.retain(|(name, _)| name != "transfer-encoding" && name != "content-length");
    let head = ResponseHead {
        status: response.status,
        headers,
    };
    let mut reader = BufReader::new(response.body.as_slice());
    write_stream_body(&head, &mut reader, writer)
}

fn write_stream_body(
    head: &ResponseHead,
    reader: &mut dyn BufRead,
    writer: &mut impl Write,
) -> Result<(), String> {
    let mut source = body_reader(head, reader)?;
    let mut prefix = [0u8; 2];
    let mut got = 0usize;
    while got < prefix.len() {
        let read = source
            .read(&mut prefix[got..])
            .map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        got += read;
    }
    let gzip = head.header("content-encoding").is_some_and(|value| {
        value
            .split(',')
            .any(|encoding| encoding.trim().eq_ignore_ascii_case("gzip"))
    }) || (got == 2 && prefix == [0x1f, 0x8b]);
    let mut chained = std::io::Cursor::new(prefix[..got].to_vec()).chain(source);
    let written = if gzip {
        let mut decoder = flate2::read::MultiGzDecoder::new(&mut chained);
        copied(&mut decoder, writer)?
    } else {
        copied(&mut chained, writer)?
    };
    if written == 0 {
        return Err("empty response body".to_owned());
    }
    Ok(())
}

#[cfg(test)]
fn read_body(head: &ResponseHead, reader: &mut dyn BufRead) -> Result<Vec<u8>, String> {
    let mut source = body_reader(head, reader)?;
    let mut body = Vec::new();
    let mut buffer = vec![0u8; COPY_BUFFER];
    let mut total = 0u64;
    loop {
        let read = source
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_DOWNLOAD {
            return Err("geodata download exceeds 256 MiB".to_owned());
        }
        body.extend_from_slice(&buffer[..read]);
    }
    Ok(body)
}

fn body_reader<'a>(
    head: &ResponseHead,
    reader: &'a mut dyn BufRead,
) -> Result<BodyReader<'a>, String> {
    if head
        .header("transfer-encoding")
        .is_some_and(|value| contains_ignore_ascii_case(value, "chunked"))
    {
        return Ok(BodyReader::Chunked(Chunked {
            reader,
            left: 0,
            total: 0,
            wire: 0,
            done: false,
        }));
    }
    if let Some(length) = head
        .header("content-length")
        .and_then(|value| value.parse::<u64>().ok())
    {
        if length > MAX_DOWNLOAD {
            return Err("geodata download exceeds 256 MiB".to_owned());
        }
        return Ok(BodyReader::Exact(Exact {
            reader,
            left: length,
        }));
    }
    Ok(BodyReader::UntilEof(reader.take(MAX_DOWNLOAD + 1)))
}

enum BodyReader<'a> {
    Exact(Exact<'a>),
    Chunked(Chunked<'a>),
    UntilEof(std::io::Take<&'a mut dyn BufRead>),
}

struct Exact<'a> {
    reader: &'a mut dyn BufRead,
    left: u64,
}

impl Read for Exact<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let take = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.reader.read(&mut buf[..take])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "response body is shorter than Content-Length",
            ));
        }
        self.left -= read as u64;
        Ok(read)
    }
}

impl Read for BodyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Exact(reader) => reader.read(buf),
            Self::UntilEof(reader) => reader.read(buf),
            Self::Chunked(reader) => reader.read(buf),
        }
    }
}

struct Chunked<'a> {
    reader: &'a mut dyn BufRead,
    left: u64,
    total: u64,
    wire: u64,
    done: bool,
}

impl Chunked<'_> {
    fn charge(&mut self, bytes: usize) -> io::Result<()> {
        self.wire = self.wire.saturating_add(bytes as u64);
        if self.wire > MAX_WIRE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geodata download exceeds the wire limit",
            ));
        }
        Ok(())
    }
}

impl Read for Chunked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        while self.left == 0 {
            let line = capped_line(&mut *self.reader, "chunk size line")
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            self.charge(line.len())?;
            let size = line
                .trim()
                .split(';')
                .next()
                .and_then(|size| u64::from_str_radix(size, 16).ok())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid chunk size: {line}"),
                    )
                })?;
            if size == 0 {
                let mut trailers = 0;
                loop {
                    let Some(trailer) = capped_line_eof(&mut *self.reader, "chunk trailer")
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "geodata chunk trailer is truncated",
                        ));
                    };
                    self.charge(trailer.len())?;
                    if trailer.trim().is_empty() {
                        break;
                    }
                    trailers += 1;
                    if trailers > MAX_TRAILERS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("geodata chunk trailers exceed {MAX_TRAILERS}"),
                        ));
                    }
                }
                self.done = true;
                return Ok(0);
            }
            self.total = self.total.saturating_add(size);
            if self.total > MAX_DOWNLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "geodata download exceeds 256 MiB",
                ));
            }
            self.left = size;
        }
        let take = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.reader.read(&mut buf[..take])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "geodata chunk is truncated",
            ));
        }
        self.charge(read)?;
        self.left -= read as u64;
        if self.left == 0 {
            let mut terminator = [0u8; 2];
            self.reader.read_exact(&mut terminator)?;
            self.charge(terminator.len())?;
            if terminator != *b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid chunk terminator",
                ));
            }
        }
        Ok(read)
    }
}

fn copied(reader: &mut impl Read, writer: &mut impl Write) -> Result<usize, String> {
    let limit = usize::try_from(MAX_DOWNLOAD).unwrap_or(usize::MAX);
    let mut buffer = vec![0u8; COPY_BUFFER];
    let mut total = 0usize;
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Ok(total);
        }
        total = total.saturating_add(read);
        if total > limit {
            return Err("geodata download exceeds 256 MiB".to_owned());
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|error| error.to_string())?;
    }
}

fn resolve_location(base: &str, location: &str) -> Result<String, String> {
    resolve_location_any(base, location, false)
}

fn resolve_remote_location(base: &str, location: &str) -> Result<String, String> {
    let resolved = resolve_location_any(base, location, true)?;
    let from = HttpUrl::parse(base)?;
    let to = HttpUrl::parse(&resolved)?;
    if !to.authority.eq_ignore_ascii_case(&from.authority)
        && crate::conn::host_is_local_literal(&to.host)
    {
        return Err("redirected to a local address".to_owned());
    }
    Ok(resolved)
}

fn resolve_location_any(base: &str, location: &str, allow_http: bool) -> Result<String, String> {
    if location
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return Ok(location.to_owned());
    }
    if location
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        if allow_http && !HttpUrl::parse(base)?.tls {
            return Ok(location.to_owned());
        }
        return Err("redirected to non-https URL".to_owned());
    }
    let url = HttpUrl::parse(base)?;
    let scheme = if url.tls { "https" } else { "http" };
    if let Some(rest) = location.strip_prefix("//") {
        return Ok(format!("{scheme}://{rest}"));
    }
    let (path, query) = match url.path.split_once('?') {
        Some((path, query)) => (path, format!("?{query}")),
        None => (url.path.as_str(), String::new()),
    };
    if location.starts_with('?') {
        return Ok(format!("{scheme}://{}{}{}", url.authority, path, location));
    }
    if location.starts_with('#') {
        return Ok(format!(
            "{scheme}://{}{}{}{}",
            url.authority, path, query, location
        ));
    }
    let path = if location.starts_with('/') {
        location.to_owned()
    } else {
        let directory = path
            .rsplit_once('/')
            .map_or("/", |(directory, _)| directory);
        format!("{directory}/{location}")
    };
    Ok(format!("{scheme}://{}{}", url.authority, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ferrox-geodata-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("creates the asset directory");
        std::fs::write(dir.join("geosite.dat"), b"").expect("writes the asset");
        dir
    }

    fn config(geodata: &str) -> Json {
        crate::json::parse(&format!(r#"{{"geodata": {geodata}}}"#)).expect("parses")
    }

    struct H2Wire {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for H2Wire {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for H2Wire {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn h2_wire_frame(kind: u8, flags: u8, id: u32, body: &[u8]) -> Vec<u8> {
        let mut frame = crate::h2::frame_head(body.len(), kind, flags, id).to_vec();
        frame.extend_from_slice(body);
        frame
    }

    /// CWE-400: the downloader read status, header and chunk lines with an unbounded
    /// `read_line`, so one malicious geo server grew a line or header run without limit.
    #[test]
    fn a_geodata_response_over_an_oversized_head_line_is_refused() {
        let long = "x".repeat(8193);
        for (name, wire) in [
            (
                "status line",
                format!("HTTP/1.1 200 {long}\r\nContent-Length: 3\r\n\r\nabc"),
            ),
            (
                "header line",
                format!("HTTP/1.1 200 OK\r\nServer: {long}\r\nContent-Length: 3\r\n\r\nabc"),
            ),
            (
                "chunk size line",
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{long}\r\nabc\r\n0\r\n\r\n"
                ),
            ),
            (
                "chunk trailer line",
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trailer: {long}\r\n\r\n"
                ),
            ),
        ] {
            let mut cursor = std::io::Cursor::new(wire.into_bytes());
            let error = read_response(&mut cursor).expect_err(name);
            assert!(error.contains("8192"), "{name}: {error}");
        }
    }

    /// CWE-400: a header block with an unbounded field count grew without limit.
    #[test]
    fn a_geodata_response_over_a_header_run_is_refused() {
        let heads: Vec<String> = (0..129)
            .map(|index| format!("X-Head-{index}: v\r\n"))
            .collect();
        let wire = format!(
            "HTTP/1.1 200 OK\r\n{}Content-Length: 3\r\n\r\nabc",
            heads.join("")
        );
        let mut cursor = std::io::Cursor::new(wire.into_bytes());
        let error = read_response(&mut cursor).expect_err("a header run is refused");
        assert!(error.contains("128"), "{error}");
    }

    /// CWE-400: continuation lines were exempt from the field-count cap, so one field could carry an unbounded run of lines.
    #[test]
    fn a_geodata_response_over_a_header_line_run_including_continuations_is_refused() {
        let heads: Vec<String> = (0..126)
            .map(|index| format!("X-Head-{index}: v\r\n"))
            .collect();
        let wire = format!(
            "HTTP/1.1 200 OK\r\n{}X-Test: one\r\n two\r\n two\r\n two\r\n two\r\n two\r\nContent-Length: 3\r\n\r\nabc",
            heads.join("")
        );
        let mut cursor = std::io::Cursor::new(wire.into_bytes());
        let error = read_response(&mut cursor).expect_err("the continuation is counted");
        assert!(error.contains("128"), "{error}");
    }

    #[test]
    fn a_geodata_response_with_a_malformed_header_is_refused() {
        let mut cursor = std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nnot a header\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
        );
        let error = read_response(&mut cursor).expect_err("a malformed header is refused");
        assert!(error.contains("header line"), "{error}");
    }

    #[test]
    fn a_folded_geodata_header_keeps_its_continuation() {
        let mut cursor = std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nX-Test: one\r\n two\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
        );
        let response = read_response(&mut cursor).expect("a folded header reads");
        assert_eq!(response.header("x-test"), Some("one two"));
    }

    /// A small well-formed response still reads: the caps only bite the runs above them.
    #[test]
    fn a_geodata_response_within_the_caps_still_reads() {
        let mut cursor =
            std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc".to_vec());
        let response = read_response(&mut cursor).expect("small head reads");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"abc");
    }

    #[test]
    fn a_geodata_asset_url_must_be_https() {
        let root = config(
            r#"{"assets": [{"url": "http://example.test/geosite.dat", "file": "geosite.dat"}]}"#,
        );
        let error = parse(&root, &[asset_dir()]).expect_err("http is refused");
        assert!(
            error.contains("invalid geodata asset url") && error.contains("https"),
            "{error}"
        );
    }

    /// The scheme is case-insensitive, and the config stores the normalized URL.
    #[test]
    fn a_geodata_asset_url_scheme_is_read_without_case() {
        let dir = asset_dir();
        for (url, normalized) in [
            (
                "HTTPS://example.test/geosite.dat",
                "https://example.test/geosite.dat",
            ),
            ("Https://example.test/a/b", "https://example.test/a/b"),
        ] {
            assert_eq!(
                https_url(url).expect("Go's URL parser lowercases the scheme"),
                normalized
            );
            let root = config(&format!(
                r#"{{"cron": "0 3 * * *", "assets": [{{"url": "{url}", "file": "geosite.dat"}}]}}"#
            ));
            let parsed = parse(&root, std::slice::from_ref(&dir))
                .expect("the reference accepts the mixed-case scheme")
                .expect("a cron builds the config");
            assert_eq!(parsed.assets[0].url, normalized);
        }
        let root =
            config(r#"{"assets": [{"url": "https:///geosite.dat", "file": "geosite.dat"}]}"#);
        let error = parse(&root, &[dir]).expect_err("a URL with no host is refused");
        assert!(error.contains("invalid geodata asset url"), "{error}");
    }

    #[test]
    fn a_geodata_asset_file_must_be_statable() {
        let missing = format!("geodata-missing-{}.dat", std::process::id());
        let root = config(&format!(
            r#"{{"cron": "0 3 * * *", "assets": [{{"url": "https://example.test/geoip.dat", "file": "{missing}"}}]}}"#
        ));
        let error = parse(&root, &[asset_dir()]).expect_err("a missing file is refused");
        assert!(
            error.contains("invalid geodata asset file") && error.contains(&missing),
            "{error}"
        );
        let root = config(&format!(
            r#"{{"cron": "0 3 * * *", "assets": [{{"url": "https://example.test/geoip.dat", "file": "../{missing}"}}]}}"#
        ));
        let error = parse(&root, &[asset_dir()])
            .expect_err("a file outside the asset directory is refused");
        assert!(
            error.contains("asset path must stay in asset directory"),
            "{error}"
        );
    }

    #[test]
    fn a_geodata_asset_without_a_cron_is_only_url_checked() {
        let missing = format!("geodata-missing-{}.dat", std::process::id());
        let root = config(&format!(
            r#"{{"assets": [{{"url": "https://example.test/geoip.dat", "file": "{missing}"}}]}}"#
        ));
        parse(&root, &[asset_dir()])
            .expect("the reference builds no downloader when no cron is named");
    }

    #[test]
    fn the_references_geodata_block_is_accepted() {
        let root = config(
            r#"{"cron": "0 3 * * *", "outbound": "direct", "assets": [{"url": "https://example.test/geosite.dat", "file": "geosite.dat"}]}"#,
        );
        parse(&root, &[asset_dir()]).expect("the reference's example is accepted");
    }

    #[test]
    fn a_geodata_cron_outside_the_standard_grammar_is_refused() {
        let error =
            parse(&config(r#"{"cron": "0 3 * *"}"#), &[]).expect_err("four fields are refused");
        assert!(error.contains("invalid geodata cron"), "{error}");
    }

    #[test]
    fn a_geodata_cron_interval_below_a_minute_is_refused() {
        let error = parse(&config(r#"{"cron": "@every 30s"}"#), &[])
            .expect_err("a sub-minute interval is refused");
        assert!(error.contains("at least 1 minute"), "{error}");
    }

    #[test]
    fn a_geodata_asset_must_be_a_dat_file() {
        let root = config(
            r#"{"cron": "0 3 * * *", "assets": [{"url": "https://example.test/geosite.txt", "file": "geosite.txt"}]}"#,
        );
        let error = parse(&root, &[asset_dir()]).expect_err("a non-dat asset is refused");
        assert!(error.contains(".dat"), "{error}");
    }

    #[test]
    fn a_null_geodata_block_is_no_block() {
        parse(
            &crate::json::parse(r#"{"geodata": null}"#).expect("parses"),
            &[],
        )
        .expect("the reference's pointer stays nil, so this config runs");
    }

    #[test]
    fn an_unknown_geodata_field_is_ignored() {
        parse(&config(r#"{"schedule": "0 3 * * *"}"#), &[])
            .expect("the reference's decoder ignores an unknown field, so this config runs");
    }

    #[test]
    fn the_cron_grammar_matches_the_references_standard_parser() {
        for spec in [
            "0 3 * * *",
            "* * * * *",
            "? ? ? ? ?",
            "*/15 0-6,22 1 jan-mar mon-fri",
            "5/10 * * * *",
            "+5 * * * *",
            "TZ= 0 3 * * *",
            "@yearly",
            "@annually",
            "@monthly",
            "@weekly",
            "@daily",
            "@midnight",
            "@hourly",
            "@every 1h30m",
            "@every .5s",
            "@every 0",
        ] {
            assert!(
                parse_standard(spec).is_ok(),
                "{spec} is accepted by the reference"
            );
        }
        for spec in [
            "",
            "0 3 * *",
            "0 3 * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 7",
            "5-1 * * * *",
            "*/0 * * * *",
            "1-2-3 * * * *",
            "1/2/3 * * * *",
            "x * * * *",
            "@sometimes",
            "@every 5",
            "@every",
            "@every -5m",
            "TZ=UTC 0 3 * * *",
            "CRON_TZ=Europe/Berlin @hourly",
        ] {
            assert!(
                parse_standard(spec).is_err(),
                "{spec} is refused by the reference"
            );
        }
    }

    #[test]
    fn a_chunked_gzip_response_is_decoded() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"geosite").expect("compresses");
        let compressed = encoder.finish().expect("finishes");
        let mut response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
                .to_vec();
        for chunk in compressed.chunks(3) {
            response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            response.extend_from_slice(chunk);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\n\r\n");
        let parsed = read_response(&mut &response[..]).expect("reads");
        assert_eq!(parsed.status, 200);
        let mut decoded = Vec::new();
        write_body(&parsed, &mut decoded).expect("decodes");
        assert_eq!(decoded, b"geosite");
    }

    #[test]
    fn a_chunked_body_past_the_wire_limit_is_refused() {
        let mut wire = std::io::Cursor::new(b"1\r\nx\r\n".to_vec());
        let mut body = Chunked {
            reader: &mut wire,
            left: 0,
            total: 0,
            wire: MAX_WIRE,
            done: false,
        };
        let error = body
            .read(&mut [0u8; 1])
            .expect_err("the framing cannot spend past the wire limit");
        assert!(error.to_string().contains("wire"), "{error}");
    }

    struct Recording {
        bytes: Vec<u8>,
        largest: usize,
    }

    impl Write for Recording {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.largest = self.largest.max(buffer.len());
            self.bytes.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The aggregate staging charge sums the temp files on disk, so repeated just-under-cap assets cross the budget without any single asset refusing.
    #[test]
    fn staged_bytes_sums_the_temp_files_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "ferrox-geodata-stage-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dirs");
        let mut staged = Vec::new();
        for index in 0..3 {
            let temp = dir.join(format!("stage-{index}.tmp"));
            let file = std::fs::File::create(&temp).expect("creates");
            file.set_len(MAX_DOWNLOAD / 2).expect("sparses");
            drop(file);
            staged.push(Stage {
                target: dir.join(format!("asset-{index}.dat")),
                temp,
            });
        }
        assert_eq!(staged_bytes(&staged), MAX_DOWNLOAD / 2 * 3);
        assert!(
            staged_bytes(&staged) > MAX_DOWNLOAD,
            "three half-cap assets exceed the aggregate budget"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_gzipped_asset_is_written_while_it_is_decompressed() {
        let payload = vec![0x5au8; 1024 * 1024 + 7];
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&payload).expect("compresses");
        let response = Response {
            status: 200,
            headers: Vec::new(),
            body: encoder.finish().expect("finishes"),
        };
        let mut sink = Recording {
            bytes: Vec::new(),
            largest: 0,
        };
        write_body(&response, &mut sink).expect("streams");
        assert_eq!(sink.bytes, payload);
        assert!(
            sink.largest <= COPY_BUFFER,
            "the decoded asset was staged whole: a {} byte write",
            sink.largest
        );
    }

    #[test]
    fn a_plain_asset_is_written_in_bounded_chunks() {
        let payload = vec![0x41u8; COPY_BUFFER * 2 + 7];
        let response = Response {
            status: 200,
            headers: Vec::new(),
            body: payload.clone(),
        };
        let mut sink = Recording {
            bytes: Vec::new(),
            largest: 0,
        };
        write_body(&response, &mut sink).expect("streams");
        assert_eq!(sink.bytes, payload);
        assert!(
            sink.largest <= COPY_BUFFER,
            "the plain asset was written whole: a {} byte write",
            sink.largest
        );
    }

    #[test]
    fn every_member_of_a_concatenated_gzip_asset_is_decoded() {
        let mut body = Vec::new();
        for part in [b"geosite".as_slice(), b"geoip".as_slice()] {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(part).expect("compresses");
            body.extend_from_slice(&encoder.finish().expect("finishes"));
        }
        let response = Response {
            status: 200,
            headers: Vec::new(),
            body,
        };
        let mut decoded = Vec::new();
        write_body(&response, &mut decoded).expect("decodes every member");
        assert_eq!(decoded, b"geositegeoip");
    }

    #[test]
    fn a_rules_dataset_url_is_migrated_to_its_gz_form() {
        for (url, migrated) in [
            (
                "https://github.com/xtls/XRAY-rules-dat/a/geosite.dat",
                "https://github.com/xtls/XRAY-rules-dat/a/geosite.dat.gz",
            ),
            (
                "https://raw.githubusercontent.com/xtls/xray-rules-dat/main/geoip.dat",
                "https://raw.githubusercontent.com/xtls/xray-rules-dat/main/geoip.dat.gz",
            ),
            (
                "https://example.test/geosite.dat",
                "https://example.test/geosite.dat",
            ),
            (
                "https://github.com/xtls/xray-rules-dat/a/geosite.dat.gz",
                "https://github.com/xtls/xray-rules-dat/a/geosite.dat.gz",
            ),
        ] {
            assert_eq!(migrate_url(url.to_owned()), migrated, "{url}");
        }
    }

    #[test]
    fn a_rules_url_is_recognised_without_a_lowercase_copy() {
        let url = "https://github.com/xtls/XRAY-rules-dat/a/geosite.dat";
        let (rules, counts) = ferrox_core::alloc_count::measure(|| rules_dataset(url));
        assert!(rules, "the case-folded prefix is the rules dataset");
        assert_eq!(
            counts.allocs, 0,
            "the prefix is compared in place: {counts:?}"
        );
    }

    #[test]
    fn an_absolute_redirect_costs_only_its_result() {
        let (url, counts) = ferrox_core::alloc_count::measure(|| {
            resolve_location("https://example.test/a", "HTTPS://example.test/b")
                .expect("an absolute location is taken as it stands")
        });
        assert_eq!(url, "HTTPS://example.test/b");
        assert_eq!(
            counts.allocs, 1,
            "only the returned string is allocated: {counts:?}"
        );
    }

    #[test]
    fn a_rules_dataset_dat_gz_asset_is_accepted() {
        let dir = asset_dir();
        std::fs::write(dir.join("geosite.dat.gz"), b"").expect("writes the asset");
        let root = config(
            r#"{"cron": "0 3 * * *", "assets": [{"url": "https://github.com/xtls/xray-rules-dat/releases/download/1.0/geosite.dat", "file": "geosite.dat.gz"}]}"#,
        );
        let parsed = parse(&root, std::slice::from_ref(&dir))
            .expect("the reference accepts a rules dataset asset")
            .expect("a cron builds the config");
        assert_eq!(
            parsed.assets[0].url,
            "https://github.com/xtls/xray-rules-dat/releases/download/1.0/geosite.dat.gz"
        );
        assert_eq!(parsed.assets[0].file, "geosite.dat.gz");
    }

    #[test]
    fn a_dat_gz_asset_outside_the_rules_dataset_is_refused() {
        let dir = asset_dir();
        std::fs::write(dir.join("geosite.dat.gz"), b"").expect("writes the asset");
        let root = config(
            r#"{"cron": "0 3 * * *", "assets": [{"url": "https://example.test/geosite.dat.gz", "file": "geosite.dat.gz"}]}"#,
        );
        let error = parse(&root, &[dir]).expect_err("only the rules dataset carries .dat.gz");
        assert!(error.contains(".dat"), "{error}");
    }

    #[test]
    fn a_query_redirect_replaces_the_query_it_names() {
        assert_eq!(
            resolve_location("https://example.test/a?old=1", "?new=2").expect("joined"),
            "https://example.test/a?new=2"
        );
        assert_eq!(
            resolve_location("https://example.test/a?old=1", "#part").expect("joined"),
            "https://example.test/a?old=1#part"
        );
        assert_eq!(
            resolve_location("https://example.test/a", "#part").expect("joined"),
            "https://example.test/a#part"
        );
        assert_eq!(
            resolve_location(
                "https://example.test/releases/old.srs?next=/archive",
                "new.srs"
            )
            .expect("joined"),
            "https://example.test/releases/new.srs"
        );
    }

    #[test]
    fn a_remote_redirect_keeps_the_scheme_it_started_with() {
        assert_eq!(
            resolve_remote_location("http://example.test/a/b", "c").expect("joined"),
            "http://example.test/a/c"
        );
        assert_eq!(
            resolve_remote_location("https://example.test/a/b", "//cdn.test/c").expect("joined"),
            "https://cdn.test/c"
        );
        assert_eq!(
            resolve_remote_location("http://example.test/a", "http://cdn.test/b").expect("joined"),
            "http://cdn.test/b"
        );
        let error = resolve_remote_location("https://example.test/a", "http://cdn.test/b")
            .expect_err("an https source cannot downgrade");
        assert!(error.contains("non-https"), "{error}");
        let local = resolve_remote_location("https://example.test/a", "https://127.0.0.1:2379/x")
            .expect_err("a redirect landing on a local address is refused");
        assert!(local.contains("local address"), "{local}");
        let metadata = resolve_remote_location("http://example.test/a", "//169.254.170.170/x")
            .expect_err("a scheme-relative local target is refused");
        assert!(metadata.contains("local address"), "{metadata}");
    }

    #[test]
    fn a_cache_target_that_is_a_directory_is_refused() {
        let dir = asset_dir();
        let target = dir.join("cache");
        std::fs::create_dir_all(&target).expect("directory");
        let error = write_atomic(&target, b"rules").expect_err("refused");
        assert!(error.contains("directory"), "{error}");
        assert!(target.is_dir());
    }

    #[test]
    fn a_remote_fetch_follows_twenty_redirects_and_refuses_the_next() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_stop = std::sync::Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            use std::io::{ErrorKind, Read as _, Write as _};
            use std::sync::atomic::Ordering;
            use std::time::{Duration, Instant};
            listener.set_nonblocking(true).expect("nonblocking");
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut at = 0;
            while at < 21 && !server_stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("accepts: {error}"),
                };
                stream.set_nonblocking(false).expect("blocking");
                arm_timeout(stream.set_read_timeout(Some(Duration::from_secs(1))))
                    .expect("read timeout");
                let mut request = [0u8; 1024];
                let mut filled = 0;
                while filled < request.len() {
                    match stream.read(&mut request[filled..]) {
                        Ok(0) => break,
                        Ok(read) => {
                            filled += read;
                            if request[..filled].ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(error) => panic!("reads request: {error}"),
                    }
                }
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: /{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    at + 1
                );
                stream.write_all(response.as_bytes()).expect("redirect");
                at += 1;
            }
        });
        let error = fetch_remote(&format!("http://127.0.0.1:{port}/0")).expect_err("refused");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().expect("server");
        assert!(error.contains("20 redirects"), "{error}");
    }

    #[test]
    fn a_remote_fetch_closes_its_write_side_after_the_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let (mut stream, _) = listener.accept().expect("accepts");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("timeout");
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .expect("the request arrives whole");
            assert!(request.ends_with(b"\r\n\r\n"), "the head is complete");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("replies");
        });
        let body = fetch_remote(&format!("http://127.0.0.1:{port}/rules")).expect("fetches");
        server.join().expect("server");
        assert_eq!(body, b"ok");
    }

    fn remote_response(reply: Vec<u8>) -> Result<Vec<u8>, String> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .expect("the request arrives whole");
            stream.write_all(&reply).expect("replies");
        });
        let answer = fetch_remote(&format!("http://127.0.0.1:{port}/rules"));
        server.join().expect("server");
        answer
    }

    #[test]
    fn a_partial_remote_response_is_refused() {
        let error = remote_response(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1-2/3\r\nContent-Length: 2\r\n\r\nok"
                .to_vec(),
        )
        .expect_err("partial content is refused");
        assert_eq!(error, "partial content is not the full body: bytes 1-2/3");
    }

    #[test]
    fn a_full_body_206_still_reads() {
        let body = remote_response(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1/2\r\nContent-Length: 2\r\n\r\nok"
                .to_vec(),
        )
        .expect("a full-body 206 reads");
        assert_eq!(body, b"ok");
    }

    /// A cross-origin redirect names the next host: a name resolving only to this host's own
    /// addresses must not land the fetch there, whatever the literal check passes. The
    /// configured URL keeps the unfiltered dial, so a LAN-hosted rule set still fetches.
    #[test]
    fn a_redirect_name_resolving_only_locally_is_refused() {
        let url = HttpUrl::parse("http://localhost:9/rules").expect("parses");
        let refused = direct_stream(&url, None, true).err();
        assert!(
            refused
                .as_deref()
                .is_some_and(|error| error.contains("resolves only to local addresses")),
            "localhost resolves only locally and must be refused: {refused:?}"
        );
        let unfiltered = direct_stream(&url, None, false).err();
        assert!(
            unfiltered
                .as_deref()
                .is_some_and(|error| !error.contains("resolves only to local addresses")),
            "the configured URL keeps the unfiltered dial: {unfiltered:?}"
        );
    }

    #[test]
    fn a_configured_proxy_failure_is_the_error_not_a_direct_dial() {
        let url = HttpUrl::parse("http://example.com/rules").expect("parses");
        let proxy = crate::foxy::upstream_proxy("http://127.0.0.1:9").expect("proxy");
        let refused = direct_stream_with_proxy(&url, None, false, Some(&proxy)).err();
        assert!(
            refused
                .as_deref()
                .is_some_and(|error| error.contains("through the configured proxy")),
            "a dead hop must surface, not fall back to a direct dial: {refused:?}"
        );
    }

    #[test]
    fn a_redirect_hop_ignores_the_configured_proxy() {
        let url = HttpUrl::parse("http://localhost:9/rules").expect("parses");
        let proxy = crate::foxy::upstream_proxy("http://127.0.0.1:9").expect("proxy");
        let refused = direct_stream_with_proxy(&url, None, true, Some(&proxy)).err();
        assert!(
            refused
                .as_deref()
                .is_some_and(|error| error.contains("resolves only to local addresses")),
            "the redirect filter decides, not the hop's resolution: {refused:?}"
        );
    }

    #[test]
    fn a_remote_fetch_decodes_a_gzipped_body() {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"rules").expect("gzip");
        let gzip = encoder.finish().expect("gzip");
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gzip.len()
        )
        .into_bytes();
        reply.extend_from_slice(&gzip);
        let body = remote_response(reply).expect("the gzip body is decoded");
        assert_eq!(body, b"rules");
    }

    #[test]
    fn an_h2_asset_is_decoded_and_its_windows_are_replenished() {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"geosite").expect("gzip");
        let gzip = encoder.finish().expect("gzip");
        let length = gzip.len().to_string();
        let block = crate::h2::block_encode(&[
            (":status", "200"),
            ("content-encoding", "gzip"),
            ("content-length", length.as_str()),
        ]);
        let mut wire = h2_wire_frame(crate::h2::T_SETTINGS, 0, 0, &[]);
        wire.extend_from_slice(&h2_wire_frame(
            crate::h2::T_HEADERS,
            crate::h2::F_END_HEADERS,
            H2_STREAM,
            &block,
        ));
        let chunks: Vec<&[u8]> = gzip.chunks(7).collect();
        for (index, chunk) in chunks.iter().enumerate() {
            let flags = if index + 1 == chunks.len() {
                crate::h2::F_END
            } else {
                0
            };
            wire.extend_from_slice(&h2_wire_frame(crate::h2::T_DATA, flags, H2_STREAM, chunk));
        }
        let mut stream = H2Wire {
            input: std::io::Cursor::new(wire),
            output: Vec::new(),
        };
        let url = HttpUrl::parse("https://example.test/geosite.dat").expect("url");
        let mut decoded = Vec::new();
        request_h2(&url, &mut stream, &[], &mut |head, body| {
            check_body_status(head)?;
            write_stream_body(head, body, &mut decoded)
        })
        .expect("the h2 asset is decoded");
        assert_eq!(decoded, b"geosite");
        let mut at = crate::h2::MAGIC.len();
        let mut connection = 0u64;
        let mut streamed = 0u64;
        while at + 9 <= stream.output.len() {
            let len = usize::from(stream.output[at]) << 16
                | usize::from(stream.output[at + 1]) << 8
                | usize::from(stream.output[at + 2]);
            if at + 9 + len > stream.output.len() {
                break;
            }
            if stream.output[at + 3] == crate::h2::T_WINDOW {
                let id = u32::from_be_bytes(stream.output[at + 5..at + 9].try_into().unwrap())
                    & 0x7FFF_FFFF;
                let increment =
                    u32::from_be_bytes(stream.output[at + 9..at + 13].try_into().unwrap());
                if id == 0 {
                    connection += u64::from(increment);
                } else if id == H2_STREAM {
                    streamed += u64::from(increment);
                }
            }
            at += 9 + len;
        }
        assert_eq!(
            connection,
            gzip.len() as u64,
            "the connection window is replenished for every DATA byte"
        );
        assert_eq!(
            streamed,
            (gzip.len() - chunks.last().expect("a chunk").len()) as u64,
            "the stream window is replenished until the last DATA frame"
        );
    }

    #[test]
    fn an_h2_informational_response_waits_for_the_final_head() {
        let interim = crate::h2::block_encode(&[(":status", "103"), ("link", "</x>; rel=preload")]);
        let final_head = crate::h2::block_encode(&[(":status", "200"), ("content-length", "2")]);
        let mut wire = h2_wire_frame(crate::h2::T_SETTINGS, 0, 0, &[]);
        wire.extend_from_slice(&h2_wire_frame(
            crate::h2::T_HEADERS,
            crate::h2::F_END_HEADERS,
            H2_STREAM,
            &interim,
        ));
        wire.extend_from_slice(&h2_wire_frame(
            crate::h2::T_HEADERS,
            crate::h2::F_END_HEADERS,
            H2_STREAM,
            &final_head,
        ));
        wire.extend_from_slice(&h2_wire_frame(
            crate::h2::T_DATA,
            crate::h2::F_END,
            H2_STREAM,
            b"ok",
        ));
        let mut stream = H2Wire {
            input: std::io::Cursor::new(wire),
            output: Vec::new(),
        };
        let url = HttpUrl::parse("https://example.test/geosite.dat").expect("url");
        let mut decoded = Vec::new();
        request_h2(&url, &mut stream, &[], &mut |head, body| {
            check_body_status(head)?;
            write_stream_body(head, body, &mut decoded)
        })
        .expect("the final response follows the informational one");
        assert_eq!(decoded, b"ok");
    }

    #[test]
    fn an_h2_request_head_is_split_across_frames() {
        let response = crate::h2::block_encode(&[(":status", "200")]);
        let mut input = h2_wire_frame(crate::h2::T_SETTINGS, 0, 0, &[]);
        input.extend_from_slice(&h2_wire_frame(
            crate::h2::T_HEADERS,
            crate::h2::F_END_HEADERS | crate::h2::F_END,
            H2_STREAM,
            &response,
        ));
        let mut stream = H2Wire {
            input: std::io::Cursor::new(input),
            output: Vec::new(),
        };
        let long = "a".repeat(40_000);
        let url = HttpUrl::parse(&format!("https://example.test/{long}")).expect("url");
        request_h2(&url, &mut stream, &[], &mut |head, _| {
            assert_eq!(head.status, 200);
            Ok(())
        })
        .expect("the fragmented request is answered");
        let mut at = crate::h2::MAGIC.len();
        let mut head = None;
        let mut continuations = 0;
        let mut last = false;
        while at + 9 <= stream.output.len() {
            let len = usize::from(stream.output[at]) << 16
                | usize::from(stream.output[at + 1]) << 8
                | usize::from(stream.output[at + 2]);
            if at + 9 + len > stream.output.len() {
                break;
            }
            let kind = stream.output[at + 3];
            let flags = stream.output[at + 4];
            if kind == crate::h2::T_HEADERS {
                head = Some((len, flags));
            } else if kind == crate::h2::T_CONT {
                continuations += 1;
                last = flags & crate::h2::F_END_HEADERS != 0;
            }
            at += 9 + len;
        }
        let (first, flags) = head.expect("a request head");
        assert_eq!(first, H2_FRAME_MAX);
        assert_eq!(flags & crate::h2::F_END, crate::h2::F_END);
        assert_eq!(flags & crate::h2::F_END_HEADERS, 0);
        assert!(continuations >= 1);
        assert!(last, "the last continuation ends the header block");
    }

    #[test]
    fn an_h2_end_stream_split_across_a_continuation_is_kept() {
        let block = crate::h2::block_encode(&[(":status", "200")]);
        let (first, second) = block.split_at(1);
        let mut wire = h2_wire_frame(crate::h2::T_SETTINGS, 0, 0, &[]);
        wire.extend_from_slice(&h2_wire_frame(
            crate::h2::T_HEADERS,
            crate::h2::F_END,
            H2_STREAM,
            first,
        ));
        wire.extend_from_slice(&h2_wire_frame(
            crate::h2::T_CONT,
            crate::h2::F_END_HEADERS,
            H2_STREAM,
            second,
        ));
        let mut stream = H2Wire {
            input: std::io::Cursor::new(wire),
            output: Vec::new(),
        };
        let url = HttpUrl::parse("https://example.test/geosite.dat").expect("url");
        let error = request_h2(&url, &mut stream, &[], &mut |head, body| {
            check_body_status(head)?;
            write_stream_body(head, body, &mut Vec::new())
        })
        .expect_err("an empty body is refused");
        assert_eq!(error, "empty response body");
    }

    #[test]
    fn pending_restores_retry_transient_failures_and_forget_missing_backups() {
        clear_pending_restores();
        let dir =
            std::env::temp_dir().join(format!("ferrox-geodata-pending-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("creates the pending directory");
        let target = dir.join("geosite.dat");
        let backup = dir.join("geosite.dat.bak");

        std::fs::write(&target, b"new").expect("writes the published asset");
        let transaction = Transaction {
            swaps: vec![Swap {
                target: target.clone(),
                backup: Some(backup.clone()),
            }],
        };
        let error = transaction
            .rollback()
            .expect_err("the missing backup cannot restore");
        assert!(error.contains("cannot restore"), "{error}");
        assert_eq!(pending_restore_count(), 1);
        retry_pending_restores().expect("a missing backup is forgotten, not retried forever");
        assert_eq!(pending_restore_count(), 0);
        assert_eq!(std::fs::read(&target).expect("reads the asset"), b"new");

        let old = dir.join("geosite.dat.old");
        let newer = dir.join("geosite.dat.newer");
        std::fs::write(&target, b"newer").expect("writes the newer asset");
        std::fs::write(&old, b"old").expect("writes the oldest backup");
        let transaction = Transaction {
            swaps: vec![
                Swap {
                    target: target.clone(),
                    backup: Some(old),
                },
                Swap {
                    target: target.clone(),
                    backup: Some(newer),
                },
            ],
        };
        transaction
            .rollback()
            .expect_err("the newer backup is missing");
        assert_eq!(
            std::fs::read(&target).expect("reads the asset"),
            b"old",
            "the older, authoritative backup wins"
        );
        assert_eq!(
            pending_restore_count(),
            0,
            "a failed newer restore cannot later overwrite the older one"
        );

        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::write(&target, b"new").expect("writes the published asset");
            std::fs::write(&backup, b"old").expect("writes the backup");
            let original = std::fs::metadata(&dir).expect("metadata").permissions();
            let mut readonly = original.clone();
            readonly.set_mode(0o555);
            std::fs::set_permissions(&dir, readonly).expect("read-only directory");
            let transaction = Transaction {
                swaps: vec![Swap {
                    target: target.clone(),
                    backup: Some(backup.clone()),
                }],
            };
            transaction
                .rollback()
                .expect_err("a read-only directory refuses the restore");
            assert_eq!(pending_restore_count(), 1);
            std::fs::set_permissions(&dir, original).expect("writable directory");
            retry_pending_restores().expect("the retry restores the backup");
            assert_eq!(std::fs::read(&target).expect("reads the asset"), b"old");
            assert!(!backup.exists(), "the restored backup is consumed");
            assert_eq!(pending_restore_count(), 0);
        }

        clear_pending_restores();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_remote_fetch_refuses_an_empty_body() {
        let error = remote_response(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec())
            .expect_err("an empty rule set is refused");
        assert_eq!(error, "empty response body");
    }

    #[test]
    fn a_redirect_to_plain_http_is_refused() {
        let error = resolve_location("https://example.test/a", "http://example.test/b")
            .expect_err("a downgrade is refused");
        assert!(error.contains("non-https"), "{error}");
    }

    #[test]
    fn a_body_past_the_ceiling_is_refused_before_it_is_read() {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_DOWNLOAD + 1
        );
        let error = read_response(&mut head.as_bytes()).expect_err("too large");
        assert!(error.contains("256 MiB"), "{error}");
    }

    #[test]
    fn a_weekday_and_a_day_of_month_are_ored() {
        let schedule = parse_standard("0 0 1 * mon").expect("parses");
        let parts = |day, weekday| Parts {
            minute: 0,
            hour: 0,
            day,
            month: 6,
            weekday,
        };
        assert!(schedule.matches(parts(2, 1)), "a Monday matches");
        assert!(schedule.matches(parts(1, 2)), "the first matches");
        assert!(!schedule.matches(parts(2, 2)), "neither matches");
    }

    #[test]
    fn a_stepped_wildcard_is_not_a_star_field() {
        let schedule = parse_standard("0 0 */2 * mon").expect("parses");
        assert!(!schedule.dom_star);
        assert!(!schedule.dow_star);
        let parts = |day, weekday| Parts {
            minute: 0,
            hour: 0,
            day,
            month: 6,
            weekday,
        };
        assert!(schedule.matches(parts(1, 2)), "an odd day matches");
        assert!(schedule.matches(parts(2, 1)), "a Monday matches");
        assert!(!schedule.matches(parts(2, 2)), "neither matches");
    }

    #[test]
    fn a_schedule_that_never_matches_has_no_delay() {
        let schedule = parse_standard("0 0 30 2 *").expect("parses");
        assert_eq!(schedule.delay(SystemTime::now()), None);
    }

    #[test]
    fn an_every_descriptor_carries_its_delay() {
        let schedule = parse_standard("@every 90m").expect("parses");
        assert_eq!(schedule.every, Some(Duration::from_mins(90)));
    }

    #[test]
    fn a_late_refresh_skips_the_ticks_it_missed() {
        let schedule = parse_standard("@every 1s").expect("parses");
        let now = SystemTime::now();
        let next = schedule
            .advance(now - Duration::from_secs(5), now)
            .expect("a next tick");
        assert!(next > now, "the missed ticks do not replay");
        assert!(
            next <= now + Duration::from_secs(1),
            "the next tick is the first one after now"
        );
    }

    #[test]
    fn more_than_a_hundred_assets_are_refused() {
        let asset = r#"{"url": "https://example.test/geosite.dat", "file": "geosite.dat"}"#;
        let assets = vec![asset; 101].join(",");
        let root = config(&format!(r#"{{"cron": "0 3 * * *", "assets": [{assets}]}}"#));
        let error = parse(&root, &[asset_dir()]).expect_err("too many assets");
        assert!(error.contains("at most 100"), "{error}");
    }

    #[test]
    fn a_case_insensitive_value_is_matched_without_lowering() {
        let (value, counts) = ferrox_core::alloc_count::measure(|| parse_value("SeP", MONTHS));
        assert_eq!(value, Ok(9));
        assert_eq!(counts.allocs, 0, "the table compare is case-insensitive");
        let (found, counts) = ferrox_core::alloc_count::measure(|| {
            contains_ignore_ascii_case("gzip, Chunked", "chunked")
        });
        assert!(found);
        assert_eq!(counts.allocs, 0, "the needle and text stay borrowed");
    }

    #[test]
    fn a_case_insensitive_substring_keeps_the_contains_semantics() {
        for (text, expected) in [
            ("chunked", true),
            ("CHUNKED", true),
            ("gzip, Chunked", true),
            ("notchunked", true),
            ("chunkedx", true),
            ("gzip", false),
            ("", false),
        ] {
            assert_eq!(
                contains_ignore_ascii_case(text, "chunked"),
                expected,
                "{text}"
            );
        }
    }

    #[test]
    fn an_https_fetch_uses_the_configured_proxy_unless_no_proxy_names_the_host() {
        let env = |key: &str| match key {
            "HTTPS_PROXY" => Some("http://127.0.0.1:8080".to_owned()),
            "NO_PROXY" => Some("github.com, .internal".to_owned()),
            _ => None,
        };
        let proxy = proxy_for(true, "example.com", &env).expect("the https proxy is chosen");
        assert!(proxy.http());
        assert!(
            proxy_for(true, "api.github.com", &env).is_none(),
            "no_proxy exempts the host and its subdomains"
        );
        assert!(
            proxy_for(false, "example.com", &env).is_none(),
            "only an https proxy is named"
        );
    }

    #[test]
    fn a_bare_host_port_proxy_is_an_http_hop() {
        let env = |key: &str| (key == "ALL_PROXY").then_some("127.0.0.1:1080".to_owned());
        assert!(proxy_for(true, "example.com", &env).is_some());
    }
}
