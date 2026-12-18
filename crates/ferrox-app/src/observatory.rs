//! The health observatory the balancers read: xray's legacy probe loop, its burst sampler,
//! and the two URL shapes they speak through a configured outbound.

use crate::conn::{Connection, HttpUrl};
use crate::json::Json;
use crate::proxy::{Destination, Outbound, ProbeTarget, RouteShared};
use crate::router::{HealthPing, Observed};
use ferrox_core::tls::TlsProvider as _;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LEGACY_URL: &str = "https://www.google.com/generate_204";
const BURST_URL: &str = "https://connectivitycheck.gstatic.com/generate_204";
const DEFAULT_INTERVAL: Duration = Duration::from_secs(10);
const BURST_INTERVAL: Duration = Duration::from_secs(60);
const BURST_MIN_INTERVAL: Duration = Duration::from_secs(10);
const BURST_TIMEOUT: Duration = Duration::from_secs(5);
const BURST_SAMPLES: usize = 10;
const FAILED: i64 = i64::MAX;
const UNTESTED: i64 = i64::MAX - 1;
const CHROME_MAJOR: u8 = 144;
static RANDOM: AtomicU64 = AtomicU64::new(0);

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs().cast_signed())
}

/// The latest reading for every selected outbound, shared with every route plan.
#[derive(Debug)]
pub(crate) struct Observatory {
    snapshot: Mutex<(u64, Arc<[Observed]>)>,
    /// Bumped by every spawn: a superseded probe loop stops at its next turn instead of publishing over the new loop's snapshot.
    generation: std::sync::atomic::AtomicU64,
}

impl Observatory {
    pub(crate) fn snapshot(&self) -> Arc<[Observed]> {
        match self.snapshot.lock() {
            Ok(snapshot) => Arc::clone(&snapshot.1),
            Err(_) => Arc::from(Vec::new()),
        }
    }

    /// Publish only if this loop is still the current generation: a superseded loop's late reading must not overwrite the fresher loop's snapshot.
    fn publish(&self, generation: u64, statuses: &[Observed]) {
        if let Ok(mut snapshot) = self.snapshot.lock()
            && generation >= snapshot.0
        {
            *snapshot = (generation, Arc::from(statuses.to_vec()));
        }
    }

    #[cfg(test)]
    pub(crate) fn seeded(statuses: &[Observed]) -> Arc<Self> {
        Arc::new(Self {
            snapshot: Mutex::new((0, Arc::from(statuses.to_vec()))),
            generation: std::sync::atomic::AtomicU64::new(0),
        })
    }
}

/// The observatory handle a config names. The legacy app wins when both are configured, as the
/// reference's first-of-type feature lookup does, but both are parsed so neither can hide a
/// malformed block. Probes start later, once the route table can resolve a chain tag.
pub(crate) fn configure(root: &Json) -> Result<Option<Arc<Observatory>>, String> {
    Ok(parse(root)?.map(|_| {
        Arc::new(Observatory {
            snapshot: Mutex::new((0, Arc::from(Vec::new()))),
            generation: std::sync::atomic::AtomicU64::new(0),
        })
    }))
}

/// Start the configured probe loop against the completed route table.
pub(crate) fn spawn(
    root: &Json,
    observatory: &Arc<Observatory>,
    route: Option<&Arc<RouteShared>>,
) -> Result<(), String> {
    match parse(root)? {
        Some(Mode::Legacy(config)) => spawn_legacy(observatory, root, config, route),
        Some(Mode::Burst(config)) => spawn_burst(observatory, root, config, route),
        None => {}
    }
    Ok(())
}

/// `-test` proves both blocks parse without starting either probe loop.
pub(crate) fn validate(root: &Json) -> Result<(), String> {
    parse(root).map(|_| ())
}

fn parse(root: &Json) -> Result<Option<Mode>, String> {
    let legacy = root
        .get("observatory")
        .filter(|value| !matches!(value, Json::Null))
        .map(Legacy::parse)
        .transpose()?;
    let burst = root
        .get("burstObservatory")
        .filter(|value| !matches!(value, Json::Null))
        .map(Burst::parse)
        .transpose()?;
    Ok(match (legacy, burst) {
        (Some(legacy), burst) => {
            drop(burst);
            Some(Mode::Legacy(legacy))
        }
        (None, Some(burst)) => Some(Mode::Burst(burst)),
        (None, None) => None,
    })
}

enum Mode {
    Legacy(Legacy),
    Burst(Burst),
}

#[derive(Debug)]
struct Legacy {
    selectors: Vec<String>,
    url: String,
    interval: Duration,
    concurrency: bool,
}

impl Legacy {
    fn parse(value: &Json) -> Result<Self, String> {
        let pairs = object(value, "observatory")?;
        let mut selectors = Vec::new();
        let mut url = None;
        let mut interval = None;
        let mut concurrency = false;
        for (key, field) in pairs {
            match key.as_str() {
                "subjectSelector" => selectors = selectors_of(field, "observatory")?,
                "probeURL" => {
                    if let Some(text) = field.as_str()
                        && !text.is_empty()
                    {
                        url = Some(text.to_owned());
                    }
                }
                "probeInterval" => interval = crate::config::go_duration(field)?,
                "enableConcurrency" => concurrency = field.as_bool().unwrap_or(false),
                _ => {}
            }
        }
        Ok(Self {
            selectors,
            url: url.unwrap_or_else(|| LEGACY_URL.to_owned()),
            interval: interval
                .and_then(|nanos| u64::try_from(nanos).ok())
                .filter(|nanos| *nanos != 0)
                .map_or(DEFAULT_INTERVAL, Duration::from_nanos)
                .max(Duration::from_secs(10)),
            concurrency,
        })
    }
}

#[derive(Debug)]
struct Burst {
    selectors: Vec<String>,
    settings: BurstSettings,
}

impl Burst {
    fn parse(value: &Json) -> Result<Self, String> {
        let pairs = object(value, "burstObservatory")?;
        let mut selectors = Vec::new();
        let mut ping = None;
        for (key, field) in pairs {
            match key.as_str() {
                "subjectSelector" => selectors = selectors_of(field, "burstObservatory")?,
                "pingConfig" => ping = Some(field),
                _ => {}
            }
        }
        let ping = ping.ok_or("burstObservatory has no pingConfig")?;
        Ok(Self {
            selectors,
            settings: BurstSettings::parse(ping)?,
        })
    }
}

#[derive(Debug)]
struct BurstSettings {
    destination: String,
    connectivity: String,
    interval: Duration,
    samples: usize,
    timeout: Duration,
    method: String,
    reads_body: bool,
}

impl BurstSettings {
    fn parse(value: &Json) -> Result<Self, String> {
        let pairs = object(value, "burstObservatory pingConfig")?;
        let mut destination = None;
        let mut connectivity = String::new();
        let mut interval = None;
        let mut samples = 0i32;
        let mut timeout = None;
        let mut method = None;
        let mut method_blank = false;
        for (key, field) in pairs {
            match key.as_str() {
                "destination" => destination = field.as_str().map(str::to_owned),
                "connectivity" => {
                    if let Some(text) = field.as_str() {
                        text.trim().clone_into(&mut connectivity);
                    }
                }
                "interval" => interval = crate::config::go_duration(field)?,
                "sampling" => {
                    samples = field
                        .as_u32()
                        .and_then(|value| i32::try_from(value).ok())
                        .unwrap_or(0);
                }
                "timeout" => timeout = crate::config::go_duration(field)?,
                "httpMethod" => method = field.as_str().map(str::to_owned),
                "httpMethodBlank" => {
                    method_blank = field.as_bool().unwrap_or(false);
                }
                _ => {}
            }
        }
        let interval = interval.map_or(BURST_INTERVAL, |nanos| {
            if nanos == 0 {
                BURST_INTERVAL
            } else if nanos < BURST_MIN_INTERVAL.as_nanos() as i64 {
                BURST_MIN_INTERVAL
            } else {
                Duration::from_nanos(nanos as u64)
            }
        });
        let timeout = timeout
            .and_then(|nanos| u64::try_from(nanos).ok())
            .filter(|nanos| *nanos != 0)
            .map_or(BURST_TIMEOUT, Duration::from_nanos);
        let (method, reads_body) = if method_blank {
            ("GET".to_owned(), false)
        } else {
            method.map_or_else(
                || ("HEAD".to_owned(), true),
                |raw| {
                    let method = raw.trim();
                    if raw.is_empty() {
                        ("HEAD".to_owned(), true)
                    } else if method.is_empty() {
                        ("GET".to_owned(), false)
                    } else {
                        (method.to_owned(), true)
                    }
                },
            )
        };
        Ok(Self {
            destination: destination
                .map(|url| url.trim().to_owned())
                .filter(|url| !url.is_empty())
                .unwrap_or_else(|| BURST_URL.to_owned()),
            connectivity,
            interval,
            samples: if samples <= 0 {
                BURST_SAMPLES
            } else {
                usize::try_from(samples).unwrap_or(BURST_SAMPLES).min(4096)
            },
            timeout,
            method,
            reads_body,
        })
    }
}

fn object<'a>(value: &'a Json, what: &str) -> Result<&'a [(String, Json)], String> {
    match value {
        Json::Obj(pairs) => Ok(pairs),
        _ => Err(format!("{what} is not an object")),
    }
}

fn selectors_of(value: &Json, what: &str) -> Result<Vec<String>, String> {
    if matches!(value, Json::Null) {
        return Ok(Vec::new());
    }
    if let Some(text) = value.as_str() {
        return Ok(text
            .split(',')
            .map(str::trim)
            .filter(|selector| !selector.is_empty())
            .map(str::to_owned)
            .collect());
    }
    let Some(items) = value.as_arr() else {
        return Err(format!("{what} subjectSelector is not a list"));
    };
    let mut selectors = Vec::with_capacity(items.len());
    for item in items {
        selectors.push(
            item.as_str()
                .ok_or_else(|| format!("{what} subjectSelector has a non-string value"))?
                .to_owned(),
        );
    }
    Ok(selectors)
}

fn targets(
    root: &Json,
    selectors: &[String],
    route: Option<&Arc<RouteShared>>,
) -> Vec<(String, ProbeTarget)> {
    if selectors.is_empty() {
        return Vec::new();
    }
    let mut tags: Vec<(String, &Json)> = root
        .get("outbounds")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
        .iter()
        .filter_map(|outbound| {
            let tag = outbound.get("tag").and_then(Json::as_str).unwrap_or("");
            (!tag.is_empty() && selectors.iter().any(|selector| tag.starts_with(selector)))
                .then(|| (tag.to_owned(), outbound))
        })
        .collect();
    tags.sort_by(|left, right| left.0.cmp(&right.0));
    tags.into_iter()
        .filter_map(|(tag, config)| {
            if let Some(target) = route.and_then(|route| route.probe_target(&tag)) {
                return Some((tag, target));
            }
            match crate::proxy::build_outbound(config, &tag) {
                Ok(outbound) => {
                    let target = match route {
                        Some(route) => route.probe_target_with(&tag, outbound),
                        None => ProbeTarget::plain(outbound),
                    };
                    Some((tag, target))
                }
                Err(reason) => {
                    eprintln!("observatory: {reason}; the tag is not probed");
                    None
                }
            }
        })
        .collect::<Vec<_>>()
        .into_iter()
        .take(64)
        .collect()
}

fn spawn_legacy(
    observatory: &Arc<Observatory>,
    root: &Json,
    config: Legacy,
    route: Option<&Arc<RouteShared>>,
) {
    let targets = targets(root, &config.selectors, route);
    let observatory = Arc::clone(observatory);
    let generation = observatory
        .generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1;
    // A refused spawn must not abort the process (or retire the running loop): restore the generation so the old loop keeps publishing and the next probe call retries.
    let restore = Arc::clone(&observatory);
    if std::thread::Builder::new()
        .name("ferrox-observatory".to_owned())
        .spawn(move || {
            let mut statuses: Vec<Observed> = Vec::new();
            loop {
                if observatory
                    .generation
                    .load(std::sync::atomic::Ordering::Relaxed)
                    != generation
                {
                    return;
                }
                if targets.is_empty() {
                    std::thread::sleep(config.interval);
                    continue;
                }
                if config.concurrency {
                    let shared = Arc::new(Mutex::new(std::mem::take(&mut statuses)));
                    let mut workers = Vec::with_capacity(targets.len());
                    for (tag, outbound) in &targets {
                        let statuses = Arc::clone(&shared);
                        let observatory = Arc::clone(&observatory);
                        let url = config.url.clone();
                        let tag = tag.clone();
                        let outbound = outbound.clone();
                        if let Ok(worker) = std::thread::Builder::new()
                            .name("ferrox-probe".to_owned())
                            .spawn(move || {
                                let result =
                                    probe(&outbound, &url, "GET", Duration::from_secs(5), false);
                                update_legacy(&statuses, &observatory, generation, &tag, &result);
                            })
                        {
                            workers.push(worker);
                        }
                    }
                    for worker in workers {
                        let _ = worker.join();
                    }
                    statuses = Arc::try_unwrap(shared)
                        .ok()
                        .and_then(|shared| shared.into_inner().ok())
                        .unwrap_or_default();
                    std::thread::sleep(config.interval);
                    continue;
                }
                for (tag, outbound) in &targets {
                    if observatory
                        .generation
                        .load(std::sync::atomic::Ordering::Relaxed)
                        != generation
                    {
                        return;
                    }
                    let result = probe(outbound, &config.url, "GET", Duration::from_secs(5), false);
                    update_legacy_status(&mut statuses, &observatory, generation, tag, &result);
                    std::thread::sleep(config.interval);
                }
            }
        })
        .is_err()
    {
        let _ = restore.generation.compare_exchange(
            generation,
            generation.saturating_sub(1),
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        );
        eprintln!("observatory: probe thread spawn refused");
    }
}

fn update_legacy(
    statuses: &Mutex<Vec<Observed>>,
    observatory: &Observatory,
    generation: u64,
    tag: &str,
    result: &Result<Duration, String>,
) {
    if let Ok(mut statuses) = statuses.lock() {
        update_legacy_status(&mut statuses, observatory, generation, tag, result);
    }
}

fn update_legacy_status(
    statuses: &mut Vec<Observed>,
    observatory: &Observatory,
    generation: u64,
    tag: &str,
    result: &Result<Duration, String>,
) {
    let (alive, delay) = match result {
        Ok(delay) => (true, delay.as_millis() as i64),
        Err(_) => (false, 99_999_999),
    };
    let now = unix_now();
    let index = statuses.iter().position(|status| status.tag == tag);
    let index = if let Some(index) = index {
        index
    } else {
        statuses.push(Observed {
            tag: tag.to_owned(),
            ..Observed::default()
        });
        statuses.len() - 1
    };
    let status = &mut statuses[index];
    status.alive = alive;
    status.delay_ms = delay;
    status.health = None;
    status.last_try = now;
    if alive {
        status.last_seen = now;
        status.last_error.clear();
    } else {
        status.last_error = result.as_ref().err().cloned().unwrap_or_default();
    }
    observatory.publish(generation, statuses);
}

fn spawn_burst(
    observatory: &Arc<Observatory>,
    root: &Json,
    config: Burst,
    route: Option<&Arc<RouteShared>>,
) {
    let targets = targets(root, &config.selectors, route);
    let observatory = Arc::clone(observatory);
    let generation = observatory
        .generation
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1;
    let restore = Arc::clone(&observatory);
    let spawned = std::thread::Builder::new()
        .name("ferrox-observatory-burst".to_owned())
        .spawn(move || {
            let window = config
                .settings
                .interval
                .saturating_mul(config.settings.samples as u32);
            if targets.is_empty() {
                loop {
                    if observatory
                        .generation
                        .load(std::sync::atomic::Ordering::Relaxed)
                        != generation
                    {
                        return;
                    }
                    std::thread::sleep(window);
                }
            }
            let mut results: Vec<(String, Ring)> = Vec::new();
            burst_check(
                &observatory,
                generation,
                &targets,
                &config.settings,
                &mut results,
                1,
                Duration::ZERO,
            );
            loop {
                if observatory
                    .generation
                    .load(std::sync::atomic::Ordering::Relaxed)
                    != generation
                {
                    return;
                }
                std::thread::sleep(window);
                burst_check(
                    &observatory,
                    generation,
                    &targets,
                    &config.settings,
                    &mut results,
                    config.settings.samples,
                    window,
                );
            }
        });
    if spawned.is_err() {
        // The bumped generation already retired the old loop: restore it so a refused spawn leaves probing running (the next probe call retries).
        let _ = restore.generation.compare_exchange(
            generation,
            generation.saturating_sub(1),
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        );
        eprintln!("observatory: burst probe thread spawn refused");
    }
}

type BurstJob = (
    String,
    ProbeTarget,
    String,
    String,
    String,
    bool,
    Duration,
    u64,
);

fn burst_probe_once(job: &BurstJob) -> i64 {
    let (_, outbound, destination, connectivity, method, reads_body, timeout, delay) = job;
    std::thread::sleep(Duration::from_nanos(*delay));
    match probe(outbound, destination, method, *timeout, *reads_body) {
        Ok(delay) => delay.as_nanos() as i64,
        Err(_) if !connectivity.is_empty() => {
            if probe(
                &ProbeTarget::plain(Outbound::Freedom(Arc::default())),
                connectivity,
                method,
                *timeout,
                *reads_body,
            )
            .is_ok()
            {
                FAILED
            } else {
                0
            }
        }
        Err(_) => FAILED,
    }
}

fn burst_check(
    observatory: &Observatory,
    generation: u64,
    targets: &[(String, ProbeTarget)],
    settings: &BurstSettings,
    results: &mut Vec<(String, Ring)>,
    rounds: usize,
    window: Duration,
) {
    let count = targets.len().saturating_mul(rounds);
    if count == 0 {
        return;
    }
    // Bounded channels on both sides: in-flight jobs/results are capped regardless of the target x sample product, and the collector drains concurrently so a full result channel can never deadlock the workers.
    let (send, receive) = std::sync::mpsc::sync_channel::<(String, i64)>(64);
    let window_nanos = u64::try_from(window.as_nanos()).unwrap_or(0);
    let (jobs_tx, jobs_rx) = std::sync::mpsc::sync_channel::<BurstJob>(64);
    let jobs_rx = Arc::new(Mutex::new(jobs_rx));
    std::thread::scope(|scope| {
        let results = &mut *results;
        let collector = scope.spawn(move || {
            for (tag, value) in receive.iter().take(count) {
                if value <= 0 {
                    continue;
                }
                let ring =
                    if let Some((_, ring)) = results.iter_mut().find(|(name, _)| name == &tag) {
                        ring
                    } else {
                        results.push((
                            tag.clone(),
                            Ring::new(
                                settings.samples,
                                settings
                                    .interval
                                    .saturating_mul(settings.samples as u32)
                                    .saturating_mul(2),
                            ),
                        ));
                        &mut results.last_mut().expect("just pushed").1
                    };
                ring.put(value);
            }
        });
        let mut spawned_workers = 0usize;
        for _ in 0..32.min(count.max(1)) {
            let jobs_rx = Arc::clone(&jobs_rx);
            let send = send.clone();
            match std::thread::Builder::new()
                .name("ferrox-probe-burst".to_owned())
                .spawn(move || {
                    loop {
                        let job = {
                            let rx = jobs_rx
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            rx.recv()
                        };
                        let Ok(job) = job else {
                            return;
                        };
                        let value = burst_probe_once(&job);
                        let _ = send.send((job.0, value));
                    }
                }) {
                Ok(_) => spawned_workers += 1,
                Err(error) => {
                    eprintln!("observatory: burst worker spawn refused: {error}");
                }
            }
        }
        if spawned_workers > 0 {
            for (tag, outbound) in targets {
                for _ in 0..rounds {
                    let _ = jobs_tx.send((
                        tag.clone(),
                        outbound.clone(),
                        settings.destination.clone(),
                        settings.connectivity.clone(),
                        settings.method.clone(),
                        settings.reads_body,
                        settings.timeout,
                        random_below(window_nanos),
                    ));
                }
            }
        }
        drop(jobs_tx);
        drop(send);
        let _ = collector.join();
    });
    publish_burst(observatory, generation, results);
}

fn publish_burst(observatory: &Observatory, generation: u64, results: &[(String, Ring)]) {
    let statuses: Vec<Observed> = results
        .iter()
        .map(|(tag, ring)| {
            let stats = ring.stats();
            Observed {
                tag: tag.clone(),
                alive: stats.all != stats.fail,
                delay_ms: stats.average / 1_000_000,
                health: Some(stats),
                ..Observed::default()
            }
        })
        .collect();
    observatory.publish(generation, &statuses);
}

struct Ring {
    slots: Vec<Sample>,
    index: usize,
    validity: Duration,
}

struct Sample {
    at: Option<Instant>,
    value: i64,
}

impl Ring {
    fn new(capacity: usize, validity: Duration) -> Self {
        Self {
            slots: (0..capacity)
                .map(|_| Sample {
                    at: None,
                    value: UNTESTED,
                })
                .collect(),
            index: capacity.saturating_sub(1),
            validity,
        }
    }

    fn put(&mut self, value: i64) {
        if self.slots.is_empty() {
            return;
        }
        self.index += 1;
        if self.index == self.slots.len() {
            self.index = 0;
        }
        self.slots[self.index] = Sample {
            at: Some(Instant::now()),
            value,
        };
    }

    #[allow(clippy::cast_precision_loss)]
    fn stats(&self) -> HealthPing {
        let now = Instant::now();
        let live = |sample: &Sample| {
            sample.value != UNTESTED
                && sample
                    .at
                    .is_none_or(|at| now.duration_since(at) <= self.validity)
        };
        let mut fail = 0i64;
        let mut count = 0i64;
        let mut sum = 0i64;
        for sample in &self.slots {
            if !live(sample) {
                continue;
            }
            if sample.value == FAILED {
                fail += 1;
                continue;
            }
            count += 1;
            sum = sum.saturating_add(sample.value);
        }
        let all = count + fail;
        if count == 0 {
            return HealthPing {
                all,
                fail,
                ..HealthPing::default()
            };
        }
        let average = sum / count;
        let deviation = if count < 2 {
            average / 2
        } else {
            let variance = self
                .slots
                .iter()
                .filter(|sample| live(sample) && sample.value != FAILED)
                .map(|sample| {
                    let delta = (sample.value - average) as f64;
                    delta * delta
                })
                .sum::<f64>()
                / count as f64;
            variance.sqrt() as i64
        };
        HealthPing {
            all,
            fail,
            deviation,
            average,
        }
    }
}

fn probe_target_label(target: &str) -> String {
    let Some((scheme, rest)) = target.split_once("://") else {
        return target.split('?').next().unwrap_or(target).to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let mut out = String::with_capacity(scheme.len() + 3 + host.len());
    out.push_str(scheme);
    out.push_str("://");
    out.push_str(host);
    out
}

pub(crate) fn probe(
    outbound: &ProbeTarget,
    target: &str,
    method: &str,
    timeout: Duration,
    read_body: bool,
) -> Result<Duration, String> {
    let started = Instant::now();
    let deadline = started + timeout;
    let url = HttpUrl::parse(target)?;
    let destination = Destination::Name(url.host.clone(), url.port);
    let left = deadline.saturating_duration_since(Instant::now());
    let label = probe_target_label(target);
    if left.is_zero() {
        return Err(format!("cannot dial {label}: the probe deadline expired"));
    }
    let mut stream = outbound
        .probe_stream(&destination, left)
        .ok_or_else(|| format!("cannot dial {label}"))?;
    let mut io = DeadlineIo {
        io: &mut stream,
        deadline,
        arm: &|stream: &Connection, left| {
            let _ = stream.set_read_timeout(Some(left));
            let _ = stream.set_write_timeout(Some(left));
        },
    };
    if url.tls {
        let config = ferrox_core::tls::TlsConfig {
            server_name: url.host.clone(),
            alpn: Vec::new().into(),
            roots: crate::quic::system_roots(),
            cert_pins: std::sync::Arc::default(),
            verify_names: std::sync::Arc::default(),
            pins: ferrox_core::foxy::pin::Pins::default(),
            cipher_suites: std::sync::Arc::default(),
            curves: std::sync::Arc::default(),
            insecure: false,
            resumption: true,
            fingerprint: None,
            ech_config_list: None,
            websocket: false,
            master_key_log: None,
            client_cert: None,
            client_random: None,
            padding: None,
            ..Default::default()
        };
        let mut session = ferrox_core::tls::RustlsProvider::connect(&config, io)
            .map_err(|error| error.to_string())?;
        session.handshake().map_err(|error| error.to_string())?;
        round_trip(&mut session, &url, method, read_body)?;
    } else {
        round_trip(&mut io, &url, method, read_body)?;
    }
    finish(started, deadline)
}

/// A probe that finishes at or after its deadline is late even when the final read returned a
/// complete response; no later read would have checked the clock.
fn finish(started: Instant, deadline: Instant) -> Result<Duration, String> {
    finish_at(Instant::now(), started, deadline)
}

fn finish_at(now: Instant, started: Instant, deadline: Instant) -> Result<Duration, String> {
    if now >= deadline {
        return Err("the probe deadline expired".to_owned());
    }
    Ok(now.saturating_duration_since(started))
}

/// A probe's reads and writes share one absolute deadline: every call gets only the time left, so
/// a head that drips one byte just under the socket timeout cannot extend the probe past it.
struct DeadlineIo<'a, S> {
    io: &'a mut S,
    deadline: Instant,
    arm: &'a dyn Fn(&S, Duration),
}

impl<S: Read> Read for DeadlineIo<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the probe deadline expired",
            ));
        }
        (self.arm)(self.io, left);
        self.io.read(buf)
    }
}

impl<S: Write> Write for DeadlineIo<'_, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the probe deadline expired",
            ));
        }
        (self.arm)(self.io, left);
        self.io.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the probe deadline expired",
            ));
        }
        (self.arm)(self.io, left);
        self.io.flush()
    }
}

/// Whether a probe method token is a valid HTTP token (RFC 9110 tchar).
fn probe_method_ok(method: &str) -> bool {
    !method.is_empty()
        && method.bytes().all(|byte| {
            matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            ) || byte.is_ascii_alphanumeric()
        })
}

fn round_trip(
    io: &mut (impl Read + Write),
    url: &HttpUrl,
    method: &str,
    read_body: bool,
) -> Result<(), String> {
    // Config strings are interpolated into the request head verbatim: a method token or authority/path carrying separators would smuggle extra request lines/headers at the probe destination.
    if !probe_method_ok(method)
        || url
            .authority
            .bytes()
            .any(|byte| byte <= b' ' || byte == 0x7f)
        || url.path.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
    {
        return Err("invalid probe request line".to_owned());
    }
    let request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\nAccept-Language: en-US,en;q=0.9\r\nDNT: 1\r\nCache-Control: max-age=0\r\nUpgrade-Insecure-Requests: 1\r\nSec-CH-UA: \"Not:A-Brand\";v=\"99\", \"Chromium\";v=\"144\", \"Google Chrome\";v=\"144\"\r\nSec-CH-UA-Mobile: ?0\r\nSec-CH-UA-Platform: \"Windows\"\r\nSec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-User: ?1\r\nSec-Fetch-Dest: document\r\nPriority: u=0, i\r\nConnection: close\r\n\r\n",
        url.path, url.authority, CHROME_MAJOR
    );
    io.write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    io.flush().map_err(|error| error.to_string())?;
    let (head, start, end) = read_final_head(io)?;
    let status = status_code(&head[start..end])
        .ok_or_else(|| "the response has no status code".to_owned())?;
    // A 5xx answer is a broken lane, not a healthy one, whatever the method: fail the probe instead of steering traffic to an erroring edge.
    if (500..600).contains(&status) {
        return Err(format!("the probe answered {status}"));
    }
    if !read_body || method != "GET" {
        return Ok(());
    }
    let already = head.len() - end;
    let content = content_length_checked(&head[start..end])?;
    if transfer_encoding_chunked(&head[start..end]) && content.is_none() {
        return discard_chunked(io, &head[end..]);
    }
    if let Some(content) = content {
        let mut left = content.saturating_sub(already);
        let mut buf = [0u8; 4096];
        while left > 0 {
            let want = left.min(buf.len());
            let read = io
                .read(&mut buf[..want])
                .map_err(|error| error.to_string())?;
            if read == 0 {
                return Err("the peer closed inside the body".to_owned());
            }
            left -= read;
        }
        return Ok(());
    }
    if status == 204 || status == 304 {
        return Ok(());
    }
    drain(io)?;
    Ok(())
}

/// The final response head, skipping nonterminal informational heads. The returned start is where
/// that head begins in the buffer, so a final head already read behind a `103` is not discarded.
fn read_final_head(io: &mut dyn Read) -> Result<(Vec<u8>, usize, usize), String> {
    let mut head = Vec::with_capacity(1024);
    let mut start = 0;
    loop {
        let end = read_head(io, &mut head, start)?;
        let status = status_code(&head[start..end])
            .ok_or_else(|| "the response has no status code".to_owned())?;
        if !(100..200).contains(&status) || status == 101 {
            return Ok((head, start, end));
        }
        start = end;
    }
}

/// One head's end, one window at a time: the scan resumes three octets before the octets that
/// just arrived, so a head that drips in is walked once rather than once per window, and it
/// reaches the tree's one `\r\n\r\n` scan rather than a second byte-window loop.
fn read_head(io: &mut dyn Read, head: &mut Vec<u8>, start: usize) -> Result<usize, String> {
    const HEAD_MAX: usize = 65_536;
    let mut buf = [0u8; 4096];
    let mut scanned = start;
    loop {
        let from = scanned.saturating_sub(3);
        if let Some(at) = ferrox_core::foxy::head_end(&head[from..]) {
            let end = from + at + 4;
            if end > start {
                if end > HEAD_MAX {
                    return Err("the response head is over 64 KiB".to_owned());
                }
                return Ok(end);
            }
        }
        if head.len() > HEAD_MAX {
            return Err("the response head is over 64 KiB".to_owned());
        }
        scanned = head.len();
        let read = io.read(&mut buf).map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("the peer closed before a response head".to_owned());
        }
        head.extend_from_slice(&buf[..read]);
    }
}

fn status_code(head: &[u8]) -> Option<u16> {
    let mut fields = head
        .split(|byte| *byte == b'\n')
        .next()?
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty());
    fields.next()?;
    let code = fields.next()?;
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    code.iter().try_fold(0u16, |value, digit| {
        value.checked_mul(10)?.checked_add(u16::from(*digit - b'0'))
    })
}

/// The declared content length, refusing conflicting duplicates instead of first-wins.
fn content_length_checked(head: &[u8]) -> Result<Option<usize>, String> {
    let text =
        std::str::from_utf8(head).map_err(|_| "the response head is not utf-8".to_owned())?;
    let mut found: Option<usize> = None;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .trim()
                .parse::<usize>()
                .map_err(|_| "the response content-length is not a number".to_owned())?;
            match found {
                None => found = Some(parsed),
                Some(previous) if previous == parsed => {}
                Some(_) => return Err("conflicting content-length headers".to_owned()),
            }
        }
    }
    Ok(found)
}

/// Whether the final transfer coding is chunked.
fn transfer_encoding_chunked(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    text.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("transfer-encoding")
            && value
                .rsplit(',')
                .next()
                .is_some_and(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
    })
}

/// Discard exactly one chunked body (primed with bytes already read past the head) including trailers.
fn discard_chunked(io: &mut (impl Read + Write), primed: &[u8]) -> Result<(), String> {
    struct Chain<'a> {
        primed: &'a [u8],
        io: &'a mut dyn Read,
    }
    impl Read for Chain<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if !self.primed.is_empty() {
                let take = out.len().min(self.primed.len());
                out[..take].copy_from_slice(&self.primed[..take]);
                self.primed = &self.primed[take..];
                return Ok(take);
            }
            self.io.read(out)
        }
    }
    fn read_line(chain: &mut Chain<'_>, line: &mut Vec<u8>) -> Result<(), String> {
        line.clear();
        loop {
            let mut byte = [0u8; 1];
            match chain.read(&mut byte) {
                Ok(0) => return Err("the peer closed inside the chunked body".to_owned()),
                Ok(_) => {
                    if byte[0] == b'\n' {
                        return Ok(());
                    }
                    line.push(byte[0]);
                    if line.len() > 8192 {
                        return Err("the chunk header is over 8 KiB".to_owned());
                    }
                }
                Err(error) => return Err(error.to_string()),
            }
        }
    }
    let mut chain = Chain {
        primed,
        io: io as &mut dyn Read,
    };
    let mut line = Vec::new();
    let mut scratch = [0u8; 4096];
    loop {
        read_line(&mut chain, &mut line)?;
        let size_text = std::str::from_utf8(&line)
            .map_err(|_| "the chunk size is not utf-8".to_owned())?
            .trim()
            .trim_end_matches('\r');
        let size_text = size_text.split(';').next().unwrap_or(size_text).trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| "the chunk size is not hexadecimal".to_owned())?;
        if size == 0 {
            loop {
                read_line(&mut chain, &mut line)?;
                if line.iter().all(|byte| matches!(byte, b'\r' | b'\n')) {
                    return Ok(());
                }
            }
        }
        let mut left = size + 2;
        while left > 0 {
            let want = left.min(scratch.len());
            match chain.read(&mut scratch[..want]) {
                Ok(0) => return Err("the peer closed inside the chunked body".to_owned()),
                Ok(read) => left -= read,
                Err(error) => return Err(error.to_string()),
            }
        }
    }
}

fn drain(io: &mut impl Read) -> Result<(), String> {
    let mut buf = [0u8; 4096];
    loop {
        match io.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
}

fn random_below(limit: u64) -> u64 {
    if limit == 0 {
        return 0;
    }
    // CAS loop: concurrent first callers must not both seed from the same millisecond (correlated streams) or store over each other's advance (duplicated outputs).
    loop {
        let state = RANDOM.load(Ordering::Relaxed);
        let mut next = if state == 0 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |elapsed| elapsed.as_nanos() as u64)
                | 1
        } else {
            state
        };
        next ^= next << 13;
        next ^= next << 7;
        next ^= next << 17;
        if RANDOM
            .compare_exchange_weak(state, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return next % limit;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn an_unbuildable_tag_does_not_starve_the_probe_cap() {
        let mut text = String::from(r#"{"outbounds":[{"tag":"p00","protocol":"no-such-protocol"}"#);
        for index in 1..=64u16 {
            use std::fmt::Write as _;
            let _ = write!(text, r#",{{"tag":"p{index:02}","protocol":"freedom"}}"#);
        }
        text.push_str("]}");
        let root = crate::json::parse(&text).expect("parses");
        let built = targets(&root, &["p".to_owned()], None);
        assert_eq!(built.len(), 64);
        assert!(
            built.iter().any(|(tag, _)| tag == "p64"),
            "the last valid tag survives the cap"
        );
    }

    #[test]
    fn a_probe_target_label_hides_credentials_and_query() {
        let label =
            probe_target_label("https://user:s3cr3t@127.0.0.1:9/generate_204?token=s3cr3t2");
        assert_eq!(label, "https://127.0.0.1:9");
        assert!(!label.contains("s3cr3t"));
    }

    #[test]
    fn a_failed_legacy_probe_keeps_the_reference_delay() {
        let observatory = Observatory {
            snapshot: Mutex::new((0, Arc::from(Vec::new()))),
            generation: std::sync::atomic::AtomicU64::new(0),
        };
        let mut statuses = Vec::new();
        update_legacy_status(
            &mut statuses,
            &observatory,
            0,
            "lane",
            &Err("no answer".to_owned()),
        );
        assert_eq!(statuses[0].delay_ms, 99_999_999);
        assert!(!statuses[0].alive);
    }

    #[test]
    fn a_zero_legacy_interval_is_the_default_and_an_empty_url_is_google() {
        let config = Legacy::parse(&Json::Obj(vec![
            ("probeURL".to_owned(), Json::Str(String::new())),
            ("probeInterval".to_owned(), Json::Str("0".to_owned())),
        ]))
        .expect("parses");
        assert_eq!(config.url, LEGACY_URL);
        assert_eq!(config.interval, DEFAULT_INTERVAL);
        let spaced = Legacy::parse(&Json::Obj(vec![(
            "probeURL".to_owned(),
            Json::Str(" ".to_owned()),
        )]))
        .expect("parses");
        assert_eq!(spaced.url, " ");
    }

    #[test]
    fn a_late_result_is_not_a_healthy_reading() {
        let started = Instant::now();
        let deadline = started + Duration::from_millis(1);
        assert!(
            finish_at(started + Duration::from_secs(1), started, deadline).is_err(),
            "a result after the deadline is rejected"
        );
    }

    #[test]
    fn a_result_records_the_timestamp_that_passed_the_check() {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(2);
        assert_eq!(
            finish_at(started + Duration::from_secs(1), started, deadline),
            Ok(Duration::from_secs(1))
        );
    }

    #[test]
    fn a_probe_read_cannot_outlive_its_deadline() {
        struct Drip;
        impl Read for Drip {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(2));
                if buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = b'x';
                Ok(1)
            }
        }
        let mut drip = Drip;
        let mut io = DeadlineIo {
            io: &mut drip,
            deadline: Instant::now() + Duration::from_millis(5),
            arm: &|_: &Drip, _: Duration| {},
        };
        let mut byte = [0u8; 1];
        let mut timed_out = false;
        for _ in 0..10 {
            if let Err(error) = io.read(&mut byte) {
                timed_out = error.kind() == std::io::ErrorKind::TimedOut;
                break;
            }
        }
        assert!(timed_out, "a drip read stops at the probe deadline");
    }

    #[test]
    fn a_burst_without_a_ping_config_is_refused_like_the_json_build() {
        let error = Burst::parse(&Json::Obj(vec![(
            "subjectSelector".to_owned(),
            Json::Arr(vec![Json::Str("proxy".to_owned())]),
        )]))
        .expect_err("refuses");
        assert!(error.contains("pingConfig"));
    }

    #[test]
    fn a_whitespace_http_method_is_get_but_reads_no_body() {
        let settings = |value: &str| {
            BurstSettings::parse(&Json::Obj(vec![(
                "httpMethod".to_owned(),
                Json::Str(value.to_owned()),
            )]))
            .expect("parses")
        };
        assert_eq!(settings("").method, "HEAD");
        assert_eq!(settings(" ").method, "GET");
        assert!(!settings(" ").reads_body);
        assert_eq!(settings(" get ").method, "get");
        assert!(settings(" get ").reads_body);
        let bridged = BurstSettings::parse(&Json::Obj(vec![
            ("httpMethod".to_owned(), Json::Str("GET".to_owned())),
            ("httpMethodBlank".to_owned(), Json::Bool(true)),
        ]))
        .expect("parses");
        assert_eq!(bridged.method, "GET");
        assert!(!bridged.reads_body);
    }

    struct HeadOnly {
        head: &'static [u8],
        read: bool,
    }

    impl Read for HeadOnly {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.read {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "the body was read",
                ));
            }
            self.read = true;
            let len = self.head.len().min(buf.len());
            buf[..len].copy_from_slice(&self.head[..len]);
            Ok(len)
        }
    }

    impl Write for HeadOnly {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Canned<'a> {
        parts: &'a [&'a [u8]],
        at: usize,
        reads: usize,
    }

    impl Read for Canned<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let Some(chunk) = self.parts.get(self.at) else {
                return Ok(0);
            };
            self.at += 1;
            self.reads += 1;
            let take = chunk.len().min(out.len());
            out[..take].copy_from_slice(&chunk[..take]);
            Ok(take)
        }
    }

    impl Write for Canned<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A reader that hands over `window` octets a call, so a head arriving in pieces is the same reader every run.
    struct Trickle<'a> {
        bytes: &'a [u8],
        window: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let take = self.bytes.len().min(out.len()).min(self.window);
            out[..take].copy_from_slice(&self.bytes[..take]);
            self.bytes = &self.bytes[take..];
            Ok(take)
        }
    }

    /// The head is found at every arrival pattern: the scan resumes three octets before the seam, so a terminator split across two reads is found where the whole-buffer walk would have found it, and the octets kept are the ones that arrived.
    #[test]
    fn an_answer_head_is_found_at_every_split_of_its_arrival() {
        let answer: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Fill: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
        let end = answer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a terminator")
            + 4;
        for window in 1..=answer.len() {
            let mut head = Vec::new();
            let at = read_head(
                &mut Trickle {
                    bytes: answer,
                    window,
                },
                &mut head,
                0,
            )
            .unwrap_or_else(|error| panic!("window {window}: {error}"));
            assert_eq!(at, end, "window {window}");
            assert_eq!(head.as_slice(), &answer[..head.len()], "window {window}");
            assert_eq!(&head[end - 4..end], b"\r\n\r\n", "window {window}");
        }
    }

    #[test]
    fn a_head_under_the_cap_ignores_body_bytes_in_the_same_read() {
        let mut answer = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        answer.resize(65_526, b'a');
        answer.extend_from_slice(b"\r\n\r\n");
        let end = answer.len();
        answer.extend_from_slice(&[b'b'; 100]);
        let mut head = Vec::new();
        let at = read_head(
            &mut Trickle {
                bytes: &answer,
                window: 3_000,
            },
            &mut head,
            0,
        )
        .expect("the head ends under the cap");
        assert_eq!(at, end);
    }

    #[test]
    fn a_head_past_the_cap_is_refused_even_with_a_terminator() {
        let mut answer = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        answer.resize(65_540, b'a');
        answer.extend_from_slice(b"\r\n\r\n");
        let mut head = Vec::new();
        let error = read_head(
            &mut Trickle {
                bytes: &answer,
                window: answer.len(),
            },
            &mut head,
            0,
        )
        .expect_err("the head is over the cap");
        assert!(error.contains("64 KiB"), "{error}");
    }

    #[test]
    fn an_informational_head_is_skipped_until_the_final_response() {
        let chunks: &[&[u8]] = &[
            b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ];
        let mut io = Canned {
            parts: chunks,
            at: 0,
            reads: 0,
        };
        let url = HttpUrl::parse("http://example.com/").expect("parses");
        round_trip(&mut io, &url, "HEAD", false).expect("the final response answers");
        assert_eq!(io.reads, 2);
    }

    #[test]
    fn a_final_head_behind_an_informational_head_in_one_read_is_kept() {
        let answer: &[u8] =
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let mut io = Trickle {
            bytes: answer,
            window: answer.len(),
        };
        let (head, start, end) = read_final_head(&mut io).expect("a final head");
        assert!(start > 0);
        assert_eq!(status_code(&head[start..end]), Some(200));
        assert_eq!(end, head.len());
    }

    #[test]
    fn a_malformed_status_is_not_a_healthy_head() {
        let answer: &[u8] = b"HTTP/1.1 nope\r\n\r\n";
        let mut io = Trickle {
            bytes: answer,
            window: answer.len(),
        };
        assert!(read_final_head(&mut io).is_err());
    }

    #[test]
    fn a_reason_phrase_need_not_be_utf8() {
        let head: &[u8] = b"HTTP/1.1 200 Caf\xe9\r\n\r\n";
        assert_eq!(status_code(head), Some(200));
        assert_eq!(status_code(b"HTTP/1.1 20x OK\r\n\r\n"), None);
    }

    #[test]
    fn early_hints_without_a_final_head_are_an_error() {
        let answer: &[u8] = b"HTTP/1.1 103 Early Hints\r\n\r\n";
        let mut io = Trickle {
            bytes: answer,
            window: answer.len(),
        };
        assert!(read_final_head(&mut io).is_err());
    }

    /// An eight-kilobyte answer head that drips in as sixteen 512-octet windows, its terminator in the last four: the shape both scans below are read on.
    fn sixteen_windows() -> Vec<Vec<u8>> {
        let mut head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".to_vec();
        let line: &[u8] = b"X-Fill: 0123456789012345678901234567890123456789012\r\n";
        while head.len() + line.len() <= 8188 {
            head.extend_from_slice(line);
        }
        // Whole lines only, so the filler's own octets hold no terminator.
        head.resize(8188, b'.');
        head.extend_from_slice(b"\r\n\r\n");
        assert_eq!(head.len(), 8192, "a full eight-kilobyte head");
        head.chunks(512).map(<[u8]>::to_vec).collect()
    }

    /// The scan as it stood: the whole accumulated head re-walked at four-octet windows after every round.
    fn scan_from_the_front(rounds: &[Vec<u8>]) -> Option<usize> {
        let mut head = Vec::new();
        for round in rounds {
            head.extend_from_slice(round);
            if let Some(at) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                return Some(at + 4);
            }
        }
        None
    }

    /// The front-to-back rescan and the resumed walk, on the same eight-kilobyte head arriving in sixteen windows: both answer the same end, and only their difference is a claim about the walk. Sixty-four passes each, the ends folded into a pinned `u32` so neither can be folded away.
    #[test]
    fn the_front_scan_costs_every_window_it_has_already_walked() {
        let rounds = sixteen_windows();
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let end = scan_from_the_front(&rounds).expect("a head");
            fold = fold
                .wrapping_mul(31)
                .wrapping_add(u32::try_from(end).expect("an end"));
        }
        assert_eq!(fold, 0x1080_0000, "sixty-four front-to-back walks");
    }

    #[test]
    fn the_seam_scan_costs_the_octets_it_has_not_walked() {
        let joined = sixteen_windows().concat();
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let mut head = Vec::new();
            let end = read_head(
                &mut Trickle {
                    bytes: &joined,
                    window: 512,
                },
                &mut head,
                0,
            )
            .expect("a head");
            fold = fold
                .wrapping_mul(31)
                .wrapping_add(u32::try_from(end).expect("an end"));
        }
        assert_eq!(fold, 0x1080_0000, "the same sixty-four heads");
    }

    #[test]
    fn a_blank_ping_method_records_a_slow_body_as_alive() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).expect("reads") == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n")
                .expect("writes");
            std::thread::sleep(Duration::from_secs(5));
        });
        let settings = BurstSettings::parse(&Json::Obj(vec![
            (
                "destination".to_owned(),
                Json::Str(format!("http://127.0.0.1:{port}/generate_204")),
            ),
            ("timeout".to_owned(), Json::Str("2s".to_owned())),
            ("sampling".to_owned(), Json::Num(1.0)),
            ("httpMethod".to_owned(), Json::Str(" ".to_owned())),
        ]))
        .expect("parses");
        let targets = vec![(
            "proxy".to_owned(),
            ProbeTarget::plain(Outbound::Freedom(Arc::default())),
        )];
        let observatory = Observatory {
            snapshot: Mutex::new((0, Arc::from(Vec::new()))),
            generation: std::sync::atomic::AtomicU64::new(0),
        };
        let mut results = Vec::new();
        burst_check(
            &observatory,
            0,
            &targets,
            &settings,
            &mut results,
            1,
            Duration::ZERO,
        );
        assert_eq!(results.len(), 1);
        let stats = results[0].1.stats();
        assert_eq!((stats.all, stats.fail), (1, 0));
    }

    #[test]
    fn a_blank_ping_method_stops_after_the_headers() {
        let settings = BurstSettings::parse(&Json::Obj(vec![(
            "httpMethod".to_owned(),
            Json::Str(" ".to_owned()),
        )]))
        .expect("parses");
        let mut io = HeadOnly {
            head: b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n",
            read: false,
        };
        let url = HttpUrl::parse("http://example.com/").expect("parses");
        round_trip(&mut io, &url, &settings.method, settings.reads_body)
            .expect("the headers are enough");
        assert!(io.read);
    }

    #[test]
    fn burst_intervals_at_or_under_ten_seconds_clamp() {
        let interval = |value: &str| {
            BurstSettings::parse(&Json::Obj(vec![(
                "interval".to_owned(),
                Json::Str(value.to_owned()),
            )]))
            .expect("parses")
            .interval
        };
        assert_eq!(interval("0"), Duration::from_secs(60));
        assert_eq!(interval("-1s"), Duration::from_secs(10));
        assert_eq!(interval("5s"), Duration::from_secs(10));
        assert_eq!(interval("30s"), Duration::from_secs(30));
    }

    #[test]
    fn burst_settings_clamp_an_absurd_sampling_count() {
        let settings = BurstSettings::parse(&Json::Obj(vec![(
            "sampling".to_owned(),
            Json::Num(100_000.0),
        )]))
        .expect("parses");
        assert_eq!(settings.samples, 4096);
    }

    #[test]
    fn burst_settings_default_to_ten_samples_and_head() {
        let settings = BurstSettings::parse(&Json::Obj(Vec::new())).expect("parses");
        assert_eq!(settings.samples, 10);
        assert_eq!(settings.method, "HEAD");
        assert_eq!(settings.interval, Duration::from_secs(60));
    }

    #[test]
    fn a_burst_ring_counts_a_failure_and_keeps_the_average() {
        let mut ring = Ring::new(3, Duration::from_secs(60));
        ring.put(10_000_000);
        ring.put(20_000_000);
        let stats = ring.stats();
        assert_eq!((stats.all, stats.fail, stats.average), (2, 0, 15_000_000));
        ring.put(FAILED);
        let stats = ring.stats();
        assert_eq!((stats.all, stats.fail), (3, 1));
    }

    #[test]
    fn a_burst_ring_holds_the_sampling_window_and_puts_without_allocating() {
        let mut ring = Ring::new(10, Duration::from_secs(60));
        assert_eq!(ring.slots.len(), 10);
        let ((), counts) = ferrox_core::alloc_count::measure(|| {
            for sample in 1..=10 {
                ring.put(sample);
            }
        });
        assert_eq!(counts.allocs, 0);
        assert_eq!(ring.stats().all, 10);
    }

    /// A chunked body is framed and drained exactly (trailers included), and conflicting Content-Length headers refuse.
    #[test]
    fn a_chunked_probe_body_is_framed_and_conflicting_lengths_refuse() {
        let url = crate::conn::HttpUrl::parse("http://probe.test/").expect("parses");
        let mut io = Canned {
            parts: &[
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: done\r\n\r\n",
            ],
            at: 0,
            reads: 0,
        };
        round_trip(&mut io, &url, "GET", true).expect("chunked body drains framed");
        let mut io = Canned {
            parts: &[b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\nhello"],
            at: 0,
            reads: 0,
        };
        assert!(
            round_trip(&mut io, &url, "GET", true).is_err(),
            "conflicting lengths refuse"
        );
    }

    /// A 5xx answer is a broken lane, not a healthy one: the probe fails instead of steering traffic to an erroring edge.
    #[test]
    fn a_server_error_answer_fails_the_probe() {
        let url = crate::conn::HttpUrl::parse("http://probe.test/").expect("parses");
        let mut io = Canned {
            parts: &[b"HTTP/1.1 500 Broken\r\nContent-Length: 0\r\n\r\n"],
            at: 0,
            reads: 0,
        };
        let error = round_trip(&mut io, &url, "HEAD", false).expect_err("5xx fails");
        assert!(error.contains("500"), "{error}");
    }

    /// A method or authority carrying separators refuses before a single byte is written.
    #[test]
    fn a_probe_request_line_injection_is_refused_before_writing() {
        struct Recording {
            written: Vec<u8>,
        }
        impl std::io::Read for Recording {
            fn read(&mut self, _out: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl std::io::Write for Recording {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let url = crate::conn::HttpUrl::parse("http://probe.test/").expect("parses");
        let mut io = Recording {
            written: Vec::new(),
        };
        assert!(
            round_trip(&mut io, &url, "GET\r\nX-Injected: 1", true).is_err(),
            "a CRLF method refuses"
        );
        assert_eq!(io.written.len(), 0, "nothing was written");
        let evil = crate::conn::HttpUrl::parse("http://probe.test/a b").expect("parses");
        let mut io = Recording {
            written: Vec::new(),
        };
        assert!(
            round_trip(&mut io, &evil, "GET", true).is_err(),
            "a space in the path refuses"
        );
        assert_eq!(io.written.len(), 0);
    }

    #[test]
    fn a_complete_empty_body_does_not_wait_for_the_peer_to_close() {
        struct HeadThenStall {
            head: std::io::Cursor<Vec<u8>>,
            reads: Arc<AtomicUsize>,
        }
        impl Read for HeadThenStall {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let read = self.head.read(buf)?;
                if read == 0 {
                    self.reads.fetch_add(1, Ordering::Relaxed);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the peer did not close",
                    ));
                }
                Ok(read)
            }
        }
        impl Write for HeadThenStall {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let mut io = HeadThenStall {
            head: std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
            reads: Arc::clone(&reads),
        };
        let url = HttpUrl::parse("http://example.com/generate_204").expect("parses");
        round_trip(&mut io, &url, "GET", true).expect("the response is complete");
        assert_eq!(reads.load(Ordering::Relaxed), 0, "no read follows the body");
    }

    #[test]
    fn a_probe_through_freedom_reads_the_headers_and_gives_the_delay() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).expect("reads") == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .expect("writes");
        });
        let url = format!("http://127.0.0.1:{port}/generate_204");
        let delay = probe(
            &ProbeTarget::plain(Outbound::Freedom(Arc::default())),
            &url,
            "GET",
            Duration::from_secs(5),
            true,
        )
        .expect("probes");
        assert!(delay < Duration::from_secs(5));
    }

    #[test]
    fn one_successful_sample_has_half_its_average_as_deviation() {
        let mut ring = Ring::new(2, Duration::from_secs(60));
        ring.put(10_000_000);
        let stats = ring.stats();
        assert_eq!(stats.deviation, 5_000_000);
    }
}

#[cfg(test)]
mod math_order3_cost {
    fn old_label(target: &str) -> String {
        let Some((scheme, rest)) = target.split_once("://") else {
            return target.split('?').next().unwrap_or(target).to_owned();
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let host = authority.rsplit('@').next().unwrap_or(authority);
        format!("{scheme}://{host}")
    }

    #[inline(never)]
    fn label_fast(target: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total =
                total.wrapping_add(super::probe_target_label(std::hint::black_box(target)).len());
        }
        total
    }

    #[inline(never)]
    fn label_old(target: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(old_label(std::hint::black_box(target)).len());
        }
        total
    }

    #[test]
    fn the_probe_label_costs_the_format() {
        for target in [
            "https://user:s3cr3t@127.0.0.1:9/generate_204?token=s3cr3t2",
            "https://edge.example/generate_204",
            "http://[2001:db8::1]:8080/",
            "no-scheme.example:80/path?q",
        ] {
            assert_eq!(super::probe_target_label(target), old_label(target));
        }
        assert_eq!(
            label_fast("https://a-very-long-authority-name.example:8443/x", 4),
            label_old("https://a-very-long-authority-name.example:8443/x", 4)
        );
    }
}
