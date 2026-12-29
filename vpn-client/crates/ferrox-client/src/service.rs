//! The service thread: the only place that mutates the document, owns the
//! engine and the front, and emits [`Event`]s.
//!
//! A GUI sends [`Command`]s and receives [`Event`]s. Nothing in this module
//! knows which GUI is on the other end, which is the point: the Slint and native
//! frontends exercise the same paths.

use crate::bus::{
    ClientHandle, Command, CommandReceiver, Event, EventSink, channel, event_channel,
};
use crate::config::{self, EngineKind};
use crate::engine::Engine;
use crate::front::{Front, Listeners};
use crate::import::{self, ImportError};
use crate::latency;
use crate::model::{
    ConnectionState, DnsSettings, FoxyAccount, LaneKind, LaneSettings, LogEntry, LogLevel, Profile,
    ProxyMode, RoutingRule, Settings, Subscription, ToastLevel, now_ms,
};
use crate::storage;
use crate::system;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const LOG_CAPACITY: usize = 2000;
/// Trace targets in order: the name lets the front resolve and present a
/// certificate edge SNI, and the literals keep one filtered address from
/// reading as a dead lane. TLS on 443 throughout.
#[derive(Clone, Copy)]
enum TraceTarget {
    Domain(&'static str),
    Ip([u8; 4], &'static str),
}

impl TraceTarget {
    fn host(self) -> &'static str {
        match self {
            Self::Domain(host) | Self::Ip(_, host) => host,
        }
    }
}

const TRACE_TARGETS: [TraceTarget; 4] = [
    TraceTarget::Domain("www.cloudflare.com"),
    TraceTarget::Ip([104, 16, 132, 229], "www.cloudflare.com"),
    TraceTarget::Ip([104, 16, 133, 229], "www.cloudflare.com"),
    TraceTarget::Ip([1, 1, 1, 1], "1.1.1.1"),
];
const TICK: Duration = Duration::from_millis(500);
const AUTO_UPDATE_EVERY: Duration = Duration::from_secs(60);

type LatencyResult = (u64, Option<u32>);
type SubscriptionResult = (u64, Result<Vec<Profile>, String>);

/// One connect attempt's outcome, posted by its worker thread. The publish tail (front start, connected state) runs on the service thread in `finish_connect`, so the service loop stays responsive to Disconnect while startup runs.
struct ConnectDone {
    generation: u64,
    result: Result<Engine, String>,
    port: u16,
    profile: Option<Profile>,
    missing_assets: Vec<String>,
}

/// The GUI-facing client. Dropping it closes the command channel, which ends the
/// service thread; [`Self::shutdown`] does the same thing and waits for it.
#[derive(Debug)]
pub struct Client {
    handle: ClientHandle,
    events: Option<Receiver<Event>>,
    join: Option<JoinHandle<()>>,
}

impl Client {
    pub fn start() -> io::Result<Self> {
        let (handle, commands) = channel();
        let (sink, events) = event_channel();
        let join = thread::Builder::new()
            .name("ferrox-client-service".to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut service = Service::new(sink);
                service.run(&commands);
            })?;
        Ok(Self {
            handle,
            events: Some(events),
            join: Some(join),
        })
    }

    pub fn handle(&self) -> &ClientHandle {
        &self.handle
    }

    pub fn events(&self) -> Option<&Receiver<Event>> {
        self.events.as_ref()
    }

    /// Hands the event stream to a GUI's own pump. Call once, before running the
    /// event loop; the service keeps emitting into the returned receiver.
    pub fn take_events(&mut self) -> Option<Receiver<Event>> {
        self.events.take()
    }

    pub fn shutdown(mut self) {
        self.handle.post(Command::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.handle.post(Command::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct Service {
    store: crate::model::Store,
    events: EventSink,
    engine: Option<Engine>,
    front: Option<Front>,
    meter: Option<Arc<crate::front::Meter>>,
    state: ConnectionState,
    logs: VecDeque<LogEntry>,
    last_up: u64,
    last_down: u64,
    last_sample: Instant,
    last_auto_update: Instant,
    latency_results: Option<Receiver<LatencyResult>>,
    subscription_results: Option<Receiver<SubscriptionResult>>,
    subscription_sender: Option<Sender<SubscriptionResult>>,
    stats_detail: bool,
    pending_raw: Option<String>,
    reconnect_at: Option<Instant>,
    reconnect_delay: Duration,
    stall_total: u64,
    stall_since: Option<Instant>,
    shutdown: bool,
    connect_cancel: Arc<AtomicBool>,
    connect_worker: Option<JoinHandle<()>>,
    connect_generation: u64,
    connect_tx: Sender<ConnectDone>,
    connect_rx: Receiver<ConnectDone>,
    connect_supervisor: Option<std::sync::mpsc::SyncSender<()>>,
}

impl Service {
    fn new(events: EventSink) -> Self {
        let store = match storage::Store::load() {
            Ok(store) => store,
            Err(error) => {
                events.emit(Event::Error(format!(
                    "cannot read {}: {error}; starting with defaults",
                    storage::store_path().display()
                )));
                crate::model::Store::default()
            }
        };
        if store.settings.system_proxy {
            // A previous process may have died connected with the OS proxy pointed at its (now dead) front ports; this process starts disconnected, so any app-installed proxy is stale and would blackhole system traffic until the next connect.
            let _ = system::disable_proxy();
        }
        let (connect_tx, connect_rx) = mpsc::channel();
        Self {
            store,
            events,
            engine: None,
            front: None,
            meter: None,
            state: ConnectionState::Disconnected,
            logs: VecDeque::new(),
            last_up: 0,
            last_down: 0,
            last_sample: Instant::now(),
            last_auto_update: Instant::now(),
            latency_results: None,
            subscription_results: None,
            subscription_sender: None,
            stats_detail: false,
            pending_raw: None,
            reconnect_at: None,
            reconnect_delay: Duration::from_secs(1),
            stall_total: 0,
            stall_since: None,
            shutdown: false,
            connect_cancel: Arc::new(AtomicBool::new(false)),
            connect_worker: None,
            connect_generation: 0,
            connect_tx,
            connect_rx,
            connect_supervisor: None,
        }
    }

    fn run(&mut self, commands: &CommandReceiver) {
        self.publish_all();
        if self.store.settings.auto_connect && self.has_target() {
            self.connect();
        }
        while !self.shutdown {
            match commands.recv_timeout(TICK) {
                Ok(command) => self.handle(command),
                Err(mpsc::RecvTimeoutError::Timeout) => self.tick(),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        // Settle a still-starting connect before teardown: cancel, release the parked supervisor, and join it (bounded by the start loop's cancel poll) so no engine child outlives the service.
        self.connect_cancel.store(true, Ordering::Relaxed);
        self.release_connect_supervisor();
        self.disconnect();
        self.save();
        self.events.emit(Event::Shutdown);
    }

    fn publish_all(&self) {
        self.events.emit(Event::Ready);
        self.events
            .emit(Event::Profiles(self.store.profiles.clone()));
        self.events
            .emit(Event::Subscriptions(self.store.subscriptions.clone()));
        self.events
            .emit(Event::Settings(Box::new(self.store.settings.clone())));
        self.events.emit(Event::FoxyAccount {
            email: config::foxy_account_email().unwrap_or_default(),
        });
        self.events.emit(Event::State(self.state.clone()));
        let logs: Vec<LogEntry> = self.logs.iter().cloned().collect();
        self.events.emit(Event::Logs(logs));
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, command: Command) {
        match command {
            Command::AddProfile(profile) => self.add_profile(*profile),
            Command::UpdateProfile(profile) => self.update_profile(*profile),
            Command::RemoveProfile(id) => self.remove_profile(id),
            Command::SelectProfile(id) => self.select_profile(id),
            Command::ReorderProfiles { id, to } => self.reorder(id, to),
            Command::Connect => self.connect(),
            Command::Disconnect => self.disconnect(),
            Command::Toggle => {
                if self.state.is_connected()
                    || (self.connect_worker.is_some()
                        && matches!(self.state, ConnectionState::Connecting))
                {
                    self.disconnect();
                } else {
                    self.connect();
                }
            }
            Command::ImportText { text, subscription } => {
                self.import_text(&text, subscription);
            }
            Command::ImportFile { path } => self.import_file(&path),
            Command::AddSubscription(subscription) => self.add_subscription(*subscription),
            Command::SaveSubscription(subscription) => self.save_subscription(*subscription),
            Command::RemoveSubscription(id) => self.remove_subscription(id),
            Command::UpdateSubscription(id) => self.update_subscription(id),
            Command::UpdateAllSubscriptions => {
                let ids: Vec<u64> = self
                    .store
                    .subscriptions
                    .iter()
                    .filter(|subscription| subscription.enabled && !subscription.url.is_empty())
                    .map(|subscription| subscription.id)
                    .collect();
                for id in ids {
                    self.update_subscription(id);
                }
            }
            Command::TestLatency(ids) => self.test_latency(&ids),
            Command::UpdateSettings(settings) => self.update_settings(*settings),
            Command::SetRouting(rules) => self.set_routing(rules),
            Command::SetDns(dns) => self.set_dns(dns),
            Command::SetLanguage(language) => {
                self.store.settings.language = language;
                self.save();
                self.publish_settings();
            }
            Command::SetTheme(theme) => {
                self.store.settings.theme = theme;
                self.save();
                self.publish_settings();
            }
            Command::SetWindow {
                width,
                height,
                maximized,
            } => {
                self.store.settings.window.width = width;
                self.store.settings.window.height = height;
                self.store.settings.window.maximized = maximized;
                self.save();
            }
            Command::SetMode(mode) => self.set_mode(mode),
            Command::SetSystemProxy(on) => self.set_system_proxy(on),
            Command::SetTun(on) => self.set_tun(on),
            Command::SetLane(lane) => self.set_lane(*lane),
            Command::QuickConnectLane(lane) => self.quick_connect_lane(*lane),
            Command::FetchLaneRegions(kind) => self.fetch_lane_regions(kind),
            Command::SaveFoxyAccount(account) => self.save_foxy_account(*account),
            Command::ConnectFoxy(account) => self.connect_foxy(*account),
            Command::ConnectFoxyText(text) => self.connect_foxy_text(&text),
            Command::ValidateConfig { text, format } => self.validate_config(&text, &format),
            Command::ConnectRaw { text, format } => self.connect_raw(&text, &format),
            Command::Backup(path) => self.backup(path),
            Command::Restore(path) => self.restore(path),
            Command::ExportProfiles(path) => self.export_profiles(path),
            Command::ClearLogs => {
                self.logs.clear();
                self.events.emit(Event::LogsCleared);
            }
            Command::RefreshStats => self.sample(),
            Command::ResetStats => {
                if let Some(meter) = &self.meter {
                    meter.reset();
                    self.last_up = 0;
                    self.last_down = 0;
                    self.last_sample = Instant::now();
                    self.sample();
                }
            }
            Command::SetStatsDetail(detail) => {
                self.stats_detail = detail;
                if detail && self.meter.is_some() {
                    self.sample();
                }
            }
            Command::CheckUpdate => self.check_update(),
            Command::CheckExit => self.check_exit(),
            Command::GenerateUuid => self.generate_tool(&["uuid"], "UUID"),
            Command::GenerateWgKeys => self.generate_tool(&["wg"], "WireGuard keypair"),
            Command::Shutdown => self.shutdown = true,
        }
    }

    fn drain_connects(&mut self) {
        while let Ok(done) = self.connect_rx.try_recv() {
            self.finish_connect(done);
        }
    }

    fn tick(&mut self) {
        self.drain_connects();
        self.drain_latency();
        self.drain_subscriptions();
        if let Some(at) = self.reconnect_at
            && Instant::now() >= at
        {
            self.reconnect_at = None;
            if matches!(self.state, ConnectionState::Failed(_)) {
                self.connect();
            }
        }
        if self.state.is_connected() {
            self.sample();
            self.check_engine();
        }
        if self.last_auto_update.elapsed() >= AUTO_UPDATE_EVERY {
            self.last_auto_update = Instant::now();
            self.auto_update();
        }
    }

    fn drain_latency(&mut self) {
        let Some(receiver) = &self.latency_results else {
            return;
        };
        let mut changed = false;
        let mut done = false;
        loop {
            match receiver.try_recv() {
                Ok((id, ms)) => {
                    if let Some(profile) = self.store.profiles.iter_mut().find(|p| p.id == id) {
                        profile.latency_ms = ms;
                        changed = true;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        if changed {
            self.publish_profiles();
        }
        if done {
            self.latency_results = None;
            self.save();
        }
    }

    fn drain_subscriptions(&mut self) {
        let Some(receiver) = &self.subscription_results else {
            return;
        };
        let mut ready = Vec::new();
        let mut done = false;
        loop {
            match receiver.try_recv() {
                Ok(result) => ready.push(result),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        if done {
            self.subscription_results = None;
            self.subscription_sender = None;
        }
        for (id, result) in ready {
            self.apply_subscription_result(id, result);
        }
    }

    fn check_engine(&mut self) {
        let message = {
            let Some(engine) = &mut self.engine else {
                return;
            };
            if engine.is_running() {
                return;
            }
            engine
                .recent_log()
                .last()
                .cloned()
                .unwrap_or_else(|| "the engine exited".to_owned())
        };
        self.disconnect();
        self.log(LogLevel::Error, "engine", message.clone());
        self.state = ConnectionState::Failed(message.clone());
        self.events.emit(Event::State(self.state.clone()));
        self.events.emit(Event::Toast {
            level: ToastLevel::Error,
            message: format!("engine stopped: {message}"),
        });
        if self.store.settings.auto_reconnect && self.has_target() {
            let delay = self.reconnect_delay;
            self.reconnect_at = Some(Instant::now() + delay);
            self.reconnect_delay = (delay * 2).min(Duration::from_secs(30));
            self.log(
                LogLevel::Warn,
                "client",
                format!("retrying in {}s", delay.as_secs()),
            );
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn sample(&mut self) {
        let Some(meter) = self.meter.clone() else {
            return;
        };
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_sample).as_secs_f64().max(0.05);
        let (up, down, active, _) = meter.totals();
        let total = up + down;
        if total != self.stall_total {
            self.stall_total = total;
            self.stall_since = None;
        } else if active > 0 {
            let since = *self.stall_since.get_or_insert(now);
            if since.elapsed() >= Duration::from_secs(180) {
                self.stall_since = Some(now);
                let alive = self
                    .front
                    .as_ref()
                    .map(crate::front::Front::socks_port)
                    .is_some_and(|port| {
                        fetch_exit(port, front_credentials(&self.store.settings).as_ref()).is_ok()
                    });
                if !alive {
                    self.log(
                        LogLevel::Warn,
                        "client",
                        "connection stalled; restarting".to_string(),
                    );
                    self.toast(ToastLevel::Warning, "Connection stalled; restarting");
                    self.disconnect();
                    self.connect();
                    return;
                }
            }
        }
        let up_speed = ((up.saturating_sub(self.last_up)) as f64 / elapsed) as u64;
        let down_speed = ((down.saturating_sub(self.last_down)) as f64 / elapsed) as u64;
        self.last_up = up;
        self.last_down = down;
        self.last_sample = now;
        self.events.emit(Event::Stats(Box::new(meter.snapshot(
            up_speed,
            down_speed,
            self.stats_detail,
        ))));
    }

    fn connect_raw(&mut self, text: &str, format: &str) {
        if text.len() > 10 * 1024 * 1024 {
            self.fail("config: unsupported or oversized document");
            return;
        }
        if self.state.is_connected() || self.state.is_busy() {
            self.toast(
                ToastLevel::Error,
                "disconnect before launching a raw config",
            );
            return;
        }
        let value: serde_json::Value = match format {
            "json" => match serde_json::from_str(text) {
                Ok(value) => value,
                Err(error) => {
                    self.fail(&format!("JSON: {error}"));
                    return;
                }
            },
            "yaml" => match import::yaml_value_budgeted(text)
                .and_then(|value| serde_json::to_value(value).map_err(|error| error.to_string()))
            {
                Ok(value) => value,
                Err(error) => {
                    self.fail(&format!("YAML: {error}"));
                    return;
                }
            },
            _ => match serde_json::from_str::<serde_json::Value>(text).or_else(|_| {
                import::yaml_value_budgeted(text).and_then(|value| {
                    serde_json::to_value(value).map_err(|error| error.to_string())
                })
            }) {
                Ok(value) => value,
                Err(error) => {
                    self.fail(&format!("config: {error}"));
                    return;
                }
            },
        };
        match serde_json::to_string(&value) {
            Ok(document) => self.pending_raw = Some(document),
            Err(error) => self.fail(&format!("config: {error}")),
        }
        if self.pending_raw.is_some() {
            self.connect();
        }
    }

    #[allow(clippy::too_many_lines)]
    fn connect(&mut self) {
        if self.state.is_connected() || self.state.is_busy() {
            return;
        }
        let raw = self.pending_raw.take();
        if self.store.settings.allow_lan && front_credentials(&self.store.settings).is_none() {
            self.fail("LAN mode requires both a proxy username and password");
            return;
        }
        let lane = !self.store.settings.lane.kind.is_off();
        let profile = if lane || raw.is_some() {
            None
        } else {
            self.selected_profile()
        };
        if raw.is_none() && !lane && profile.is_none() {
            self.toast(ToastLevel::Error, "select a profile first");
            return;
        }
        self.state = ConnectionState::Connecting;
        self.events.emit(Event::State(self.state.clone()));
        let port = if self.store.settings.engine_socks_port == 0 {
            config::ephemeral_port()
        } else {
            self.store.settings.engine_socks_port
        };
        let built = if let Some(document) = raw.as_deref() {
            config::from_document(document, &self.store.settings, port)
        } else if lane {
            config::build_lane(&self.store.settings.lane, &self.store.settings, port)
        } else {
            config::build(
                profile.as_ref().expect("a profile is selected"),
                &self.store.settings,
                port,
            )
        };
        let built = match built {
            Ok(built) => built,
            Err(error) => {
                self.fail(&error);
                return;
            }
        };
        if built.insecure {
            self.toast(
                ToastLevel::Warning,
                "TLS verification is disabled; this connection is not authenticated",
            );
        }
        let engine_binary = crate::engine::resolve_binary(built.kind, &self.store.settings).ok();
        let missing_assets = config::missing_assets(&self.store.settings, engine_binary.as_deref());
        if !missing_assets.is_empty() {
            self.fail(&format!(
                "missing data asset{}: {}; place {} beside the engine binary, in the application data directory, or set FERROX_ASSET_DIR",
                if missing_assets.len() == 1 { "" } else { "s" },
                missing_assets.join(", "),
                missing_assets.join(" and "),
            ));
            return;
        }
        let listeners = self.listeners();
        let enabled_ports: Vec<u16> = [listeners.socks, listeners.http, listeners.mixed]
            .into_iter()
            .flatten()
            .filter(|port| *port != 0)
            .collect();
        if listeners.socks.is_none() && listeners.http.is_none() && listeners.mixed.is_none() {
            self.fail("no local listener is enabled; turn on SOCKS, HTTP, or Mixed in Settings");
            return;
        }
        if let Some(port) = enabled_ports
            .iter()
            .find(|port| enabled_ports.iter().filter(|other| *other == *port).count() > 1)
        {
            self.fail(&format!(
                "two local listeners both use port {port}; pick different ports in Settings",
            ));
            return;
        }
        let target = if raw.is_some() {
            "the raw config".to_owned()
        } else if lane {
            format!("lane `{}`", self.store.settings.lane.kind.label())
        } else {
            format!(
                "profile `{}`",
                profile.as_ref().expect("a profile is selected").name
            )
        };
        self.log(
            LogLevel::Info,
            "client",
            format!("starting {} for {target}", built.kind_name()),
        );
        // Startup runs on its own worker: engine start waits out the ready timeout (a sudo prompt ignored by the user, a slow TUN open), and holding the service thread through it queued Disconnect behind the wait for up to two minutes. The worker polls `connect_cancel`; completion posts back through `connect_rx` and the publish tail runs in `finish_connect`.
        self.connect_generation += 1;
        let generation = self.connect_generation;
        self.connect_cancel.store(false, Ordering::Relaxed);
        let cancel = Arc::clone(&self.connect_cancel);
        let done_tx = self.connect_tx.clone();
        let events = self.events.clone();
        let settings = self.store.settings.clone();
        // The worker stays parked as the engine's supervisor for the engine's whole life: Linux PDEATHSIG tracks the forking thread, so a worker that exited after startup would SIGTERM the just-started engine within milliseconds (the service then saw a dead child and disconnected at once). Release happens in `release_connect_supervisor` once the engine is stopped.
        let (supervisor_tx, supervisor_rx) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("ferrox-connect".to_owned())
            .spawn(move || {
                // A panic in startup must still report through ConnectDone: a worker dying silently would leave the service in Connecting forever (release builds abort on panic before this can matter).
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    crate::engine::start_cancellable(
                        built.kind,
                        &built.json,
                        &settings,
                        port,
                        &events,
                        &cancel,
                    )
                }))
                .unwrap_or_else(|_| Err("engine start panicked".to_owned()));
                let _ = done_tx.send(ConnectDone {
                    generation,
                    result,
                    port,
                    profile,
                    missing_assets,
                });
                let _ = supervisor_rx.recv();
            });
        match worker {
            Ok(handle) => {
                self.connect_worker = Some(handle);
                self.connect_supervisor = Some(supervisor_tx);
            }
            Err(error) => self.fail(&format!("cannot start the connect worker: {error}")),
        }
    }

    /// Release the parked connect supervisor and join it. The worker thread is the spawned engine's PDEATHSIG parent on Linux, so it must outlive the engine: callers release it only once the engine is stopped (or never started). The release send is buffered (capacity 1), so this never blocks on a worker still inside its ready-wait; the join then waits out that startup's cancel poll.
    fn release_connect_supervisor(&mut self) {
        if let Some(tx) = self.connect_supervisor.take() {
            let _ = tx.send(());
        }
        if let Some(worker) = self.connect_worker.take() {
            let _ = worker.join();
        }
    }

    #[allow(clippy::too_many_lines)]
    fn finish_connect(&mut self, done: ConnectDone) {
        let stale = done.generation != self.connect_generation;
        let cancelled = self.connect_cancel.load(Ordering::Relaxed);
        let ConnectDone {
            generation: _,
            result,
            port,
            profile,
            missing_assets,
        } = done;
        if stale || cancelled {
            // Stop whatever came up (Drop runs the bounded engine stop), release the parked supervisor, and settle disconnected without an error toast. A stale attempt changes no state: a newer connect may already be live.
            drop(result);
            self.release_connect_supervisor();
            if !stale {
                self.state = ConnectionState::Disconnected;
                self.events.emit(Event::State(self.state.clone()));
            }
            return;
        }
        let engine = match result {
            Ok(engine) => engine,
            Err(error) => {
                self.release_connect_supervisor();
                self.fail(&error);
                return;
            }
        };
        let listeners = crate::front::Listeners {
            socks: self
                .store
                .settings
                .local_socks_enabled
                .then_some(self.store.settings.local_socks_port),
            http: self
                .store
                .settings
                .local_http_enabled
                .then_some(self.store.settings.local_http_port),
            mixed: self
                .store
                .settings
                .local_mixed_enabled
                .then_some(self.store.settings.local_mixed_port),
        };
        let front = match Front::start(
            listeners,
            self.store.settings.allow_lan,
            port,
            front_credentials(&self.store.settings),
        ) {
            Ok(front) => front,
            Err(error) => {
                let ephemeral = Listeners {
                    socks: listeners.socks.map(|_| 0),
                    http: listeners.http.map(|_| 0),
                    mixed: listeners.mixed.map(|_| 0),
                };
                match Front::start(
                    ephemeral,
                    self.store.settings.allow_lan,
                    port,
                    front_credentials(&self.store.settings),
                ) {
                    Ok(front) => {
                        self.toast(
                            ToastLevel::Warning,
                            format!(
                                "local ports unavailable ({error}); using socks {} http {} mixed {} instead",
                                front.socks_port(),
                                front.http_port(),
                                front.mixed_port(),
                            ),
                        );
                        front
                    }
                    Err(_retry) => {
                        drop(engine);
                        self.fail(&format!("cannot start the local front: {error}"));
                        return;
                    }
                }
            }
        };
        let socks_port = front.socks_port();
        let http_port = front.http_port();
        let mixed_port = front.mixed_port();
        let proxy_http = front.proxy_http_port();
        self.meter = Some(front.meter());
        self.last_up = 0;
        self.last_down = 0;
        self.last_sample = Instant::now();
        self.front = Some(front);
        self.engine = Some(engine);
        let pid = self.engine.as_ref().map_or(0, Engine::pid);
        if let Some(profile) = &profile {
            if let Some(stored) = self.store.profiles.iter_mut().find(|p| p.id == profile.id) {
                stored.last_used = Some(now_ms());
            }
            self.store.settings.selected_profile = Some(profile.id);
        }
        self.reconnect_at = None;
        self.reconnect_delay = Duration::from_secs(1);
        self.save();
        self.state = ConnectionState::Connected;
        self.events.emit(Event::State(self.state.clone()));
        self.events.emit(Event::EngineReady {
            pid,
            socks_port,
            http_port,
            mixed_port,
        });
        let (binary_path, config_path) = self.engine.as_ref().map_or_else(
            || (String::new(), String::new()),
            |engine| {
                (
                    engine.binary_path().display().to_string(),
                    engine.config_path().display().to_string(),
                )
            },
        );
        let assets = if missing_assets.is_empty() {
            "ok".to_owned()
        } else {
            format!("missing {}", missing_assets.join(","))
        };
        let mixed_segment = if mixed_port != 0 {
            format!(" · mixed :{mixed_port}")
        } else {
            String::new()
        };
        self.events.emit(Event::Diagnostics(format!(
            "pid {pid} · engine :{port} · socks :{socks_port} · http :{http_port}{mixed_segment} · {} · proxy {} · assets {assets}",
            if self.store.settings.tun { "TUN on" } else { "TUN off" },
            if self.store.settings.system_proxy {
                "on"
            } else {
                "off"
            },
        )));
        self.log(
            LogLevel::Info,
            "diagnostics",
            format!(
                "pid={pid} engine=127.0.0.1:{port} socks=127.0.0.1:{socks_port} http=127.0.0.1:{http_port} mixed=:{mixed_port} tun={} system_proxy={} allow_lan={} binary={binary_path} config={config_path} assets={assets}",
                self.store.settings.tun,
                self.store.settings.system_proxy,
                self.store.settings.allow_lan,
            ),
        );
        self.sample();
        if self.store.settings.system_proxy {
            if proxy_http == 0 {
                self.toast(
                    ToastLevel::Warning,
                    "system proxy: no HTTP or mixed listener is enabled",
                );
            } else if let Err(error) = system::enable_proxy(proxy_http, socks_port) {
                self.toast(ToastLevel::Warning, format!("system proxy: {error}"));
            }
        }
    }

    fn disconnect(&mut self) {
        if self.connect_worker.is_some() && matches!(self.state, ConnectionState::Connecting) {
            // Startup is still running on its worker: cancel it and let `finish_connect` settle the state. Dropping through the busy guard here is what made Disconnect a no-op for the whole ready wait.
            self.connect_cancel.store(true, Ordering::Relaxed);
            if !matches!(self.state, ConnectionState::Disconnecting) {
                self.state = ConnectionState::Disconnecting;
                self.events.emit(Event::State(self.state.clone()));
            }
            return;
        }
        if self.state.is_busy() {
            return;
        }
        self.reconnect_at = None;
        self.reconnect_delay = Duration::from_secs(1);
        if self.state.is_connected() {
            self.state = ConnectionState::Disconnecting;
            self.events.emit(Event::State(self.state.clone()));
        }
        if self.store.settings.system_proxy
            && let Err(error) = system::disable_proxy()
        {
            self.log(LogLevel::Warn, "system", format!("proxy: {error}"));
        }
        self.front = None;
        self.meter = None;
        self.engine = None;
        // The supervisor parks as the (now stopped) engine's PDEATHSIG parent; release it only after the stop above has dropped the engine.
        self.release_connect_supervisor();
        self.log(
            LogLevel::Info,
            "diagnostics",
            "cleanup: front and engine stopped, system proxy off".to_owned(),
        );
        if matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Disconnecting
        ) {
            self.state = ConnectionState::Disconnected;
            self.events.emit(Event::State(self.state.clone()));
            self.events.emit(Event::Stats(Box::default()));
            self.events.emit(Event::Diagnostics(String::new()));
        }
    }

    fn fail(&mut self, message: &str) {
        self.log(LogLevel::Error, "client", message.to_owned());
        self.state = ConnectionState::Failed(message.to_owned());
        self.events.emit(Event::State(self.state.clone()));
        self.events
            .emit(Event::Diagnostics(format!("last error: {message}")));
        self.toast(ToastLevel::Error, message.to_owned());
    }

    fn listeners(&self) -> Listeners {
        let settings = &self.store.settings;
        Listeners {
            socks: settings
                .local_socks_enabled
                .then_some(settings.local_socks_port),
            http: settings
                .local_http_enabled
                .then_some(settings.local_http_port),
            mixed: settings
                .local_mixed_enabled
                .then_some(settings.local_mixed_port),
        }
    }

    fn has_target(&self) -> bool {
        !self.store.settings.lane.kind.is_off() || self.selected_profile().is_some()
    }

    fn selected_profile(&self) -> Option<Profile> {
        if let Some(id) = self.store.settings.selected_profile
            && let Some(profile) = self
                .store
                .profiles
                .iter()
                .find(|profile| profile.id == id && profile.enabled)
        {
            return Some(profile.clone());
        }
        self.store
            .profiles
            .iter()
            .find(|profile| profile.enabled)
            .cloned()
    }

    fn add_profile(&mut self, mut profile: Profile) {
        if profile.id == 0 {
            profile.id = crate::model::new_id();
        }
        if profile.name.is_empty() {
            profile.name = profile.endpoint();
        }
        self.store.profiles.push(profile.clone());
        if self.store.settings.selected_profile.is_none() {
            self.store.settings.selected_profile = Some(profile.id);
        }
        self.save();
        self.publish_profiles();
        self.publish_settings();
        self.toast(ToastLevel::Success, format!("added `{}`", profile.name));
    }

    fn update_profile(&mut self, profile: Profile) {
        if let Some(slot) = self
            .store
            .profiles
            .iter_mut()
            .find(|candidate| candidate.id == profile.id)
        {
            *slot = profile;
            self.save();
            self.publish_profiles();
        }
    }

    fn remove_profile(&mut self, id: u64) {
        self.store.profiles.retain(|profile| profile.id != id);
        if self.store.settings.selected_profile == Some(id) {
            self.store.settings.selected_profile =
                self.store.profiles.iter().find(|p| p.enabled).map(|p| p.id);
        }
        if self.state.is_connected() {
            self.disconnect();
        }
        self.save();
        self.publish_profiles();
        self.publish_settings();
    }

    fn select_profile(&mut self, id: u64) {
        if self.store.profiles.iter().any(|profile| profile.id == id) {
            self.store.settings.lane.kind = LaneKind::Off;
            self.store.settings.selected_profile = Some(id);
            self.save();
            self.publish_settings();
            if self.state.is_connected() {
                self.disconnect();
                self.connect();
            }
        }
    }

    fn reorder(&mut self, id: u64, to: usize) {
        let Some(from) = self
            .store
            .profiles
            .iter()
            .position(|profile| profile.id == id)
        else {
            return;
        };
        let profile = self.store.profiles.remove(from);
        let to = to.min(self.store.profiles.len());
        self.store.profiles.insert(to, profile);
        self.save();
        self.publish_profiles();
    }

    fn import_text(&mut self, text: &str, subscription: Option<u64>) {
        let text = text.trim();
        if text.len() > 10 * 1024 * 1024 {
            self.toast(ToastLevel::Error, "import failed: text is too large");
            return;
        }
        if text.is_empty() {
            self.toast(ToastLevel::Warning, "nothing to import");
            return;
        }
        match config::parse_foxy_account(text) {
            Ok(Some(import)) => {
                self.apply_foxy_import(import);
                return;
            }
            Ok(None) => {}
            Err(error) => {
                self.toast(ToastLevel::Error, error);
                return;
            }
        }
        let mut profiles = match import::parse_openvpn_if(text) {
            Some(Ok(profile)) => vec![profile],
            Some(Err(error)) => {
                self.toast(ToastLevel::Error, format!("import failed: {error}"));
                return;
            }
            None => match import::parse_link(text) {
                Ok(profile) => vec![profile],
                Err(link_error) => {
                    let format = import::detect_format(text);
                    match import::parse_subscription(text, format) {
                        Ok(profiles) => profiles,
                        Err(error) => {
                            self.toast(
                                ToastLevel::Error,
                                format!("import failed: {link_error}; {error}"),
                            );
                            return;
                        }
                    }
                }
            },
        };
        for profile in &mut profiles {
            profile.id = crate::model::new_id();
            profile.subscription = subscription;
        }
        if let Some(id) = subscription {
            self.store
                .profiles
                .retain(|profile| profile.subscription != Some(id));
        }
        let count = profiles.len();
        self.store.profiles.extend(profiles);
        if self.store.settings.selected_profile.is_none() {
            self.store.settings.selected_profile =
                self.store.profiles.iter().find(|p| p.enabled).map(|p| p.id);
        }
        self.save();
        self.publish_profiles();
        self.publish_settings();
        self.toast(ToastLevel::Success, format!("imported {count} profile(s)"));
    }

    fn import_file(&mut self, path: &str) {
        let read = std::fs::File::open(path).and_then(|mut file| {
            let mut text = String::new();
            std::io::Read::by_ref(&mut file)
                .take(10 * 1024 * 1024 + 1)
                .read_to_string(&mut text)?;
            if text.len() > 10 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file is too large",
                ));
            }
            Ok(text)
        });
        match read {
            Ok(text) => self.import_text(&text, None),
            Err(error) => self.toast(ToastLevel::Error, format!("{path}: {error}")),
        }
    }

    fn add_subscription(&mut self, mut subscription: Subscription) {
        if subscription.id == 0 {
            subscription.id = crate::model::new_id();
        }
        if subscription.name.is_empty() {
            subscription.url.clone_into(&mut subscription.name);
        }
        let id = subscription.id;
        self.store.subscriptions.push(subscription);
        self.save();
        self.publish_subscriptions();
        self.update_subscription(id);
    }

    fn save_subscription(&mut self, mut subscription: Subscription) {
        if subscription.id == 0 {
            self.add_subscription(subscription);
            return;
        }
        if subscription.name.is_empty() {
            subscription.url.clone_into(&mut subscription.name);
        }
        let Some(existing) = self
            .store
            .subscriptions
            .iter_mut()
            .find(|existing| existing.id == subscription.id)
        else {
            self.add_subscription(subscription);
            return;
        };
        let refresh = existing.url != subscription.url || existing.format != subscription.format;
        let id = subscription.id;
        let last_updated = existing.last_updated;
        let profile_count = existing.profile_count;
        *existing = subscription;
        existing.last_updated = last_updated;
        existing.profile_count = profile_count;
        self.save();
        self.publish_subscriptions();
        if refresh {
            self.update_subscription(id);
        }
    }

    fn remove_subscription(&mut self, id: u64) {
        self.store
            .subscriptions
            .retain(|subscription| subscription.id != id);
        self.store
            .profiles
            .retain(|profile| profile.subscription != Some(id));
        if self
            .store
            .settings
            .selected_profile
            .is_some_and(|selected| !self.store.profiles.iter().any(|p| p.id == selected))
        {
            self.store.settings.selected_profile =
                self.store.profiles.iter().find(|p| p.enabled).map(|p| p.id);
        }
        if self.state.is_connected() {
            self.disconnect();
        }
        self.save();
        self.publish_subscriptions();
        self.publish_profiles();
        self.publish_settings();
    }

    fn update_subscription(&mut self, id: u64) {
        let Some(subscription) = self
            .store
            .subscriptions
            .iter()
            .find(|subscription| subscription.id == id)
            .cloned()
        else {
            return;
        };
        if subscription.url.is_empty() {
            self.toast(ToastLevel::Warning, "subscription has no URL");
            return;
        }
        self.toast(
            ToastLevel::Info,
            format!("updating `{}`", subscription.name),
        );
        // One shared results channel for every in-flight fetch: replacing the receiver per call would disconnect earlier fetches and silently discard their results (every auto-update cycle kept only the last subscription's result).
        let tx = if let Some(tx) = &self.subscription_sender {
            tx.clone()
        } else {
            let (tx, rx): (Sender<SubscriptionResult>, _) = mpsc::channel();
            self.subscription_results = Some(rx);
            self.subscription_sender = Some(tx.clone());
            tx
        };
        let spawned = thread::Builder::new()
            .name("ferrox-subscription".to_owned())
            .spawn(move || {
                let result = fetch_subscription(&subscription);
                let _ = tx.send((subscription.id, result));
            });
        if let Err(error) = spawned {
            // No result will ever arrive on the shared channel: clear it so the drain completes instead of waiting forever, and tell the operator.
            self.subscription_sender = None;
            self.subscription_results = None;
            self.toast(ToastLevel::Error, format!("subscription update: {error}"));
        }
    }

    fn apply_subscription_result(&mut self, id: u64, result: Result<Vec<Profile>, String>) {
        match result {
            Ok(mut profiles) => {
                for profile in &mut profiles {
                    profile.id = crate::model::new_id();
                    profile.subscription = Some(id);
                }
                self.store
                    .profiles
                    .retain(|profile| profile.subscription != Some(id));
                let count = profiles.len();
                self.store.profiles.extend(profiles);
                if let Some(subscription) = self
                    .store
                    .subscriptions
                    .iter_mut()
                    .find(|subscription| subscription.id == id)
                {
                    subscription.last_updated = Some(now_ms());
                    subscription.profile_count = count;
                }
                if self
                    .store
                    .settings
                    .selected_profile
                    .is_some_and(|selected| !self.store.profiles.iter().any(|p| p.id == selected))
                {
                    self.store.settings.selected_profile =
                        self.store.profiles.iter().find(|p| p.enabled).map(|p| p.id);
                }
                if self.state.is_connected() {
                    self.disconnect();
                }
                self.save();
                self.publish_subscriptions();
                self.publish_profiles();
                self.publish_settings();
                self.toast(
                    ToastLevel::Success,
                    format!("subscription updated: {count} profile(s)"),
                );
            }
            Err(error) => {
                self.log(LogLevel::Error, "subscription", error.clone());
                self.toast(ToastLevel::Error, format!("subscription: {error}"));
            }
        }
    }

    fn auto_update(&mut self) {
        let now = now_ms();
        let due: Vec<u64> = self
            .store
            .subscriptions
            .iter()
            .filter(|subscription| {
                subscription.enabled
                    && !subscription.url.is_empty()
                    && subscription.auto_update_minutes > 0
                    && subscription.last_updated.is_none_or(|last| {
                        now.saturating_sub(last)
                            >= u64::from(subscription.auto_update_minutes) * 60_000
                    })
            })
            .map(|subscription| subscription.id)
            .collect();
        for id in due {
            self.update_subscription(id);
        }
    }

    fn test_latency(&mut self, ids: &[u64]) {
        let targets: Vec<Profile> = if ids.is_empty() {
            self.store
                .profiles
                .iter()
                .filter(|profile| profile.enabled)
                .cloned()
                .collect()
        } else {
            self.store
                .profiles
                .iter()
                .filter(|profile| ids.contains(&profile.id))
                .cloned()
                .collect()
        };
        if targets.is_empty() {
            return;
        }
        let selected = self.store.settings.selected_profile;
        let settings = self.store.settings.clone();
        let front = self
            .front
            .as_ref()
            .filter(|_| self.state.is_connected())
            .map(Front::socks_port)
            .filter(|port| *port != 0);
        let (tx, rx) = mpsc::channel();
        self.latency_results = Some(rx);
        let spawned = thread::Builder::new()
            .name("ferrox-latency".to_owned())
            .spawn(move || {
                for profile in targets {
                    let through = if Some(profile.id) == selected {
                        front
                    } else {
                        None
                    };
                    let ms = latency::measure(&profile, &settings, through);
                    let _ = tx.send((profile.id, ms));
                }
            });
        if let Err(error) = spawned {
            self.latency_results = None;
            self.toast(ToastLevel::Error, format!("latency check: {error}"));
        }
    }

    fn update_settings(&mut self, settings: Settings) {
        if settings.allow_lan
            && (settings.proxy_username.is_empty() || settings.proxy_password.is_empty())
        {
            self.toast(
                ToastLevel::Warning,
                "LAN mode requires both a proxy username and password",
            );
            return;
        }
        let previous = self.store.settings.clone();
        let autostart_changed = previous.autostart != settings.autostart;
        let proxy_changed = previous.system_proxy != settings.system_proxy;
        let restart = self.state.is_connected()
            && (previous.local_socks_port != settings.local_socks_port
                || previous.local_http_port != settings.local_http_port
                || previous.local_mixed_port != settings.local_mixed_port
                || previous.local_socks_enabled != settings.local_socks_enabled
                || previous.local_http_enabled != settings.local_http_enabled
                || previous.local_mixed_enabled != settings.local_mixed_enabled
                || previous.engine_socks_port != settings.engine_socks_port
                || previous.allow_lan != settings.allow_lan
                || previous.proxy_username != settings.proxy_username
                || previous.proxy_password != settings.proxy_password
                || previous.engine_path != settings.engine_path
                || previous.singbox_path != settings.singbox_path
                || previous.tun != settings.tun
                || previous.mode != settings.mode
                || previous.lane != settings.lane);
        self.store.settings = settings;
        if autostart_changed
            && let Err(error) = system::set_autostart(self.store.settings.autostart)
        {
            self.toast(ToastLevel::Warning, format!("autostart: {error}"));
        }
        if proxy_changed {
            self.apply_system_proxy();
        }
        self.save();
        self.publish_settings();
        if restart {
            self.disconnect();
            self.connect();
        }
    }

    fn set_routing(&mut self, rules: Vec<RoutingRule>) {
        self.store.settings.routing = rules;
        self.save();
        self.publish_settings();
        if self.state.is_connected() {
            self.disconnect();
            self.connect();
        }
    }

    fn set_dns(&mut self, dns: DnsSettings) {
        self.store.settings.dns = dns;
        self.save();
        self.publish_settings();
        if self.state.is_connected() {
            self.disconnect();
            self.connect();
        }
    }

    fn set_mode(&mut self, mode: ProxyMode) {
        self.store.settings.mode = mode;
        match mode {
            ProxyMode::System => {
                self.store.settings.system_proxy = true;
                self.store.settings.tun = false;
            }
            ProxyMode::Tun => {
                self.store.settings.tun = true;
                self.store.settings.system_proxy = false;
            }
            ProxyMode::Manual => {
                self.store.settings.system_proxy = false;
                self.store.settings.tun = false;
            }
        }
        self.save();
        self.publish_settings();
        if self.state.is_connected() {
            self.disconnect();
            self.connect();
        }
    }

    fn set_system_proxy(&mut self, on: bool) {
        self.store.settings.system_proxy = on;
        self.apply_system_proxy();
        self.save();
        self.publish_settings();
    }

    fn apply_system_proxy(&mut self) {
        if !self.state.is_connected() {
            if !self.store.settings.system_proxy {
                let _ = system::disable_proxy();
            }
            return;
        }
        let Some(front) = &self.front else {
            return;
        };
        let (http, socks) = (front.proxy_http_port(), front.socks_port());
        if self.store.settings.system_proxy {
            if http == 0 {
                self.toast(
                    ToastLevel::Warning,
                    "system proxy: no HTTP or mixed listener is enabled",
                );
            } else if let Err(error) = system::enable_proxy(http, socks) {
                self.toast(ToastLevel::Warning, format!("system proxy: {error}"));
            }
        } else if let Err(error) = system::disable_proxy() {
            self.log(LogLevel::Warn, "system", format!("proxy: {error}"));
        }
    }

    fn save_foxy_account(&mut self, account: FoxyAccount) {
        match config::save_foxy_account(&account, None) {
            Ok(()) => {
                let mut lane = self.store.settings.lane.clone();
                if lane.kind.is_off() {
                    lane.kind = LaneKind::Foxy;
                    self.set_lane(lane);
                }
                self.events.emit(Event::FoxyAccount {
                    email: account.email,
                });
                self.toast(ToastLevel::Success, "Foxy account saved");
            }
            Err(error) => self.toast(ToastLevel::Error, error),
        }
    }

    fn connect_foxy(&mut self, account: FoxyAccount) {
        if self.state.is_busy() {
            self.toast(ToastLevel::Info, "a connection is already in progress");
            return;
        }
        if let Err(error) = config::save_foxy_account(&account, None) {
            self.toast(ToastLevel::Error, error);
            return;
        }
        let email = account.email;
        self.events.emit(Event::FoxyAccount { email });
        let mut lane = self.store.settings.lane.clone();
        lane.kind = LaneKind::Foxy;
        self.store.settings.lane = lane;
        self.save();
        self.publish_settings();
        if self.state.is_connected() {
            self.disconnect();
        }
        self.connect();
    }

    fn connect_foxy_text(&mut self, text: &str) {
        if self.state.is_busy() {
            self.toast(ToastLevel::Info, "a connection is already in progress");
            return;
        }
        match config::parse_foxy_account(text) {
            Ok(Some(import)) => {
                let lane = import.lane.clone().unwrap_or_else(|| {
                    let mut lane = self.store.settings.lane.clone();
                    lane.kind = LaneKind::Foxy;
                    lane
                });
                if let Err(error) =
                    config::save_foxy_account(&import.account, import.token.as_deref())
                {
                    self.toast(ToastLevel::Error, error);
                    return;
                }
                let email = import.account.email;
                self.events.emit(Event::FoxyAccount { email });
                self.store.settings.lane = lane;
                self.save();
                self.publish_settings();
                if self.state.is_connected() {
                    self.disconnect();
                }
                self.connect();
                if matches!(self.state, ConnectionState::Failed(_)) {
                    return;
                }
                self.toast(ToastLevel::Success, "Foxy account imported");
            }
            Ok(None) => self.toast(
                ToastLevel::Error,
                "paste a foxy:// link, a Foxy config, or FOXY_EMAIL/FOXY_PASS credentials",
            ),
            Err(error) => self.toast(ToastLevel::Error, error),
        }
    }

    fn apply_foxy_import(&mut self, import: config::FoxyImport) {
        let lane = import.lane.clone().unwrap_or_else(|| {
            let mut lane = self.store.settings.lane.clone();
            lane.kind = LaneKind::Foxy;
            lane
        });
        if let Err(error) = config::save_foxy_account(&import.account, import.token.as_deref()) {
            self.toast(ToastLevel::Error, error);
            return;
        }
        let email = import.account.email;
        self.events.emit(Event::FoxyAccount { email });
        self.set_lane(lane);
        self.toast(ToastLevel::Success, "Foxy account imported");
    }

    fn set_lane(&mut self, lane: LaneSettings) {
        let changed = self.store.settings.lane != lane;
        self.store.settings.lane = lane;
        self.save();
        self.publish_settings();
        if changed && self.state.is_connected() {
            self.disconnect();
            self.connect();
        }
    }

    fn quick_connect_lane(&mut self, lane: LaneSettings) {
        if lane.kind.is_off() {
            self.toast(ToastLevel::Warning, "choose a lane first");
            return;
        }
        if self.state.is_busy() {
            self.toast(ToastLevel::Info, "a connection is already in progress");
            return;
        }
        let same = self.store.settings.lane == lane;
        if same && self.state.is_connected() {
            self.toast(
                ToastLevel::Info,
                format!("already connected through {}", lane.kind.label()),
            );
            return;
        }
        self.store.settings.lane = lane;
        self.save();
        self.publish_settings();
        if self.state.is_connected() {
            self.disconnect();
        }
        self.connect();
    }

    fn fetch_lane_regions(&self, kind: LaneKind) {
        let settings = self.store.settings.clone();
        let events = self.events.clone();
        let err_events = events.clone();
        let spawned = thread::Builder::new()
            .name("ferrox-lane-regions".to_owned())
            .spawn(move || match config::lane_regions(kind, &settings) {
                Ok(regions) => events.emit(Event::LaneRegions { kind, regions }),
                Err(error) => events.emit(Event::Error(error)),
            });
        if let Err(error) = spawned {
            err_events.emit(Event::Error(format!("lane regions: {error}")));
        }
    }

    fn set_tun(&mut self, on: bool) {
        self.store.settings.tun = on;
        self.store.settings.mode = if on {
            ProxyMode::Tun
        } else {
            ProxyMode::System
        };
        self.save();
        self.publish_settings();
        if self.state.is_connected() {
            self.disconnect();
            self.connect();
        }
    }

    fn validate_config(&mut self, text: &str, format: &str) {
        if text.len() > 10 * 1024 * 1024 || (format == "yaml" && import::yaml_unsafe_shape(text)) {
            self.events.emit(Event::ConfigValid {
                ok: false,
                message: format!("{format}: unsupported or oversized document"),
            });
            return;
        }
        let value: serde_json::Value = if format == "yaml" {
            match import::yaml_value_budgeted(text)
                .and_then(|value| serde_json::to_value(value).map_err(|error| error.to_string()))
            {
                Ok(value) => value,
                Err(error) => {
                    self.events.emit(Event::ConfigValid {
                        ok: false,
                        message: format!("YAML: {error}"),
                    });
                    return;
                }
            }
        } else {
            match serde_json::from_str(text) {
                Ok(value) => value,
                Err(error) => {
                    self.events.emit(Event::ConfigValid {
                        ok: false,
                        message: format!("JSON: {error}"),
                    });
                    return;
                }
            }
        };
        let kind = if value
            .get("outbounds")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|outbounds| outbounds.iter().any(|o| o.get("type").is_some()))
        {
            EngineKind::SingBox
        } else {
            EngineKind::Ferrox
        };
        let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| text.to_owned());
        match crate::engine::validate(kind, &pretty, &self.store.settings) {
            Ok(message) => self.events.emit(Event::ConfigValid {
                ok: true,
                message: if message.trim().is_empty() {
                    "valid".to_owned()
                } else {
                    message
                },
            }),
            Err(message) => self.events.emit(Event::ConfigValid { ok: false, message }),
        }
    }

    fn generate_tool(&mut self, args: &[&str], title: &str) {
        match crate::engine::run_tool(args, &self.store.settings) {
            Ok(text) => {
                let text = text.trim().to_owned();
                self.log(LogLevel::Info, "tools", format!("{title}: {text}"));
                self.events.emit(Event::ToolOutput {
                    title: title.to_owned(),
                    text,
                });
            }
            Err(error) => self.toast(ToastLevel::Error, error),
        }
    }

    fn check_exit(&mut self) {
        let Some(port) = self.front.as_ref().map(crate::front::Front::socks_port) else {
            self.toast(ToastLevel::Warning, "connect first, then check the exit");
            return;
        };
        let credentials = front_credentials(&self.store.settings);
        let events = self.events.clone();
        let spawned = thread::Builder::new()
            .name("ferrox-exit-check".to_owned())
            .spawn(move || match fetch_exit(port, credentials.as_ref()) {
                Ok((ip, country, warp, latency_ms)) => events.emit(Event::ExitInfo {
                    ip,
                    country,
                    warp,
                    latency_ms,
                }),
                Err(error) => events.emit(Event::Toast {
                    level: ToastLevel::Warning,
                    message: format!("exit check failed: {error}"),
                }),
            });
        if let Err(error) = spawned {
            self.toast(ToastLevel::Error, format!("exit check: {error}"));
        }
    }

    fn check_update(&self) {
        let url = self.store.settings.update_url.trim().to_owned();
        if !url.starts_with("https://") || crate::latency::parse_http(&url).is_none() {
            self.toast(
                ToastLevel::Error,
                "the update URL must be a valid https:// URL",
            );
            return;
        }
        if url.is_empty() {
            self.toast(
                ToastLevel::Warning,
                "set an update URL in Settings before checking",
            );
            return;
        }
        let events = self.events.clone();
        let current = env!("CARGO_PKG_VERSION").to_owned();
        let spawned = thread::Builder::new()
            .name("ferrox-update".to_owned())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_global(Some(Duration::from_secs(15)))
                    .user_agent(format!("ferrox-client/{}", env!("CARGO_PKG_VERSION")))
                    .https_only(true)
                    .tls_config(crate::ureq_tls_config())
                    .build()
                    .into();
                let result = agent
                    .get(&url)
                    .call()
                    .map_err(|error| error.to_string())
                    .and_then(|mut response| {
                        use std::io::Read as _;
                        let mut body = String::new();
                        response
                            .body_mut()
                            .as_reader()
                            .take(8192 + 1)
                            .read_to_string(&mut body)
                            .map_err(|error| error.to_string())?;
                        if body.len() > 8192 {
                            return Err("update response too large".to_owned());
                        }
                        Ok(body)
                    });
                match result {
                    Ok(body) => events.emit(Event::Update {
                        current,
                        latest: body.trim().to_owned(),
                        url,
                    }),
                    Err(error) => events.emit(Event::Error(format!("update check: {error}"))),
                }
            });
        if let Err(error) = spawned {
            self.toast(ToastLevel::Error, format!("update check: {error}"));
        }
    }

    fn backup(&mut self, path: String) {
        let path = if path.is_empty() {
            self.store.backup_path()
        } else {
            PathBuf::from(path)
        };
        match self.store.export(&path) {
            Ok(()) => self.toast(ToastLevel::Success, format!("backup: {}", path.display())),
            Err(error) => self.toast(ToastLevel::Error, format!("backup: {error}")),
        }
    }

    fn restore(&mut self, path: String) {
        let path = PathBuf::from(path);
        match storage::Store::import(&path) {
            Ok(mut store) => {
                store.settings.engine_path = None;
                store.settings.singbox_path = None;
                if crate::latency::parse_http(&store.settings.latency_url).is_none() {
                    store.settings.latency_url = crate::model::Settings::default().latency_url;
                }
                if store.settings.proxy_username.is_empty()
                    || store.settings.proxy_password.is_empty()
                {
                    store.settings.allow_lan = false;
                }
                store.profiles.truncate(4096);
                store.subscriptions.truncate(4096);
                store.settings.routing.truncate(256);
                store.settings.tun_exclude.truncate(256);
                store.settings.dns.servers.truncate(16);
                store.settings.dns.doh_servers.truncate(16);
                store.settings.dns.dot_servers.truncate(16);
                if !store.settings.update_url.starts_with("https://")
                    || crate::latency::parse_http(&store.settings.update_url).is_none()
                {
                    store.settings.update_url = crate::model::Settings::default().update_url;
                }
                self.disconnect();
                self.store = store;
                self.save();
                self.publish_all();
                self.toast(ToastLevel::Success, "settings restored");
            }
            Err(error) => self.toast(ToastLevel::Error, format!("restore: {error}")),
        }
    }

    fn export_profiles(&mut self, path: String) {
        let path = PathBuf::from(path);
        let mut out = String::new();
        for profile in &self.store.profiles {
            if let Some(link) = &profile.link {
                out.push_str(link);
                out.push('\n');
            } else if let Some(raw) = &profile.raw {
                out.push_str(raw);
                out.push('\n');
            }
        }
        match crate::storage::write_atomic(&path, out.as_bytes()) {
            Ok(()) => self.toast(ToastLevel::Success, format!("exported {}", path.display())),
            Err(error) => self.toast(ToastLevel::Error, format!("export: {error}")),
        }
    }

    fn publish_profiles(&self) {
        self.events
            .emit(Event::Profiles(self.store.profiles.clone()));
    }

    fn publish_subscriptions(&self) {
        self.events
            .emit(Event::Subscriptions(self.store.subscriptions.clone()));
    }

    fn publish_settings(&self) {
        self.events
            .emit(Event::Settings(Box::new(self.store.settings.clone())));
    }

    fn save(&mut self) {
        if let Err(error) = self.store.save() {
            self.log(LogLevel::Error, "storage", format!("{error}"));
        }
    }

    fn log(&mut self, level: LogLevel, source: &str, message: String) {
        let entry = LogEntry {
            at_ms: now_ms(),
            level,
            source: source.to_owned(),
            message,
        };
        if self.logs.len() >= LOG_CAPACITY {
            self.logs.pop_front();
        }
        self.logs.push_back(entry.clone());
        self.events.emit(Event::Log(entry));
    }

    fn toast(&self, level: ToastLevel, message: impl Into<String>) {
        self.events.emit(Event::Toast {
            level,
            message: message.into(),
        });
    }
}

impl crate::config::EngineConfig {
    fn kind_name(&self) -> &'static str {
        match self.kind {
            EngineKind::Ferrox => "ferrox-app",
            EngineKind::SingBox => "sing-box",
        }
    }
}

fn fetch_exit(
    port: u16,
    credentials: Option<&(String, String)>,
) -> Result<(String, String, bool, u32), String> {
    let started = Instant::now();
    let mut last_error = None;
    for target in TRACE_TARGETS {
        match fetch_exit_at(port, credentials, target, started) {
            Ok(found) => return Ok(found),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| "the trace endpoint did not answer".to_owned()))
}

fn fetch_exit_at(
    port: u16,
    credentials: Option<&(String, String)>,
    target: TraceTarget,
    started: Instant,
) -> Result<(String, String, bool, u32), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|error| format!("cannot reach the local front: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| error.to_string())?;
    let greeting: &[u8] = if credentials.is_some() {
        &[5, 1, 2]
    } else {
        &[5, 1, 0]
    };
    stream
        .write_all(greeting)
        .map_err(|error| error.to_string())?;
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .map_err(|error| error.to_string())?;
    if reply[1] == 2 {
        let Some((user, pass)) = credentials else {
            return Err("the front requires credentials".to_owned());
        };
        let mut frame = vec![
            1u8,
            u8::try_from(user.len()).map_err(|_| "username too long")?,
        ];
        frame.extend_from_slice(user.as_bytes());
        frame.push(u8::try_from(pass.len()).map_err(|_| "password too long")?);
        frame.extend_from_slice(pass.as_bytes());
        stream
            .write_all(&frame)
            .map_err(|error| error.to_string())?;
        let mut verdict = [0u8; 2];
        stream
            .read_exact(&mut verdict)
            .map_err(|error| error.to_string())?;
        if verdict != [1, 0] {
            return Err("the front refused the credentials".to_owned());
        }
    } else if reply[1] != 0 {
        return Err("the front refused authentication".to_owned());
    }
    let trace_host = target.host();
    let mut request = vec![5u8, 1, 0];
    match target {
        TraceTarget::Domain(name) => {
            request.push(3);
            request.push(u8::try_from(name.len()).map_err(|_| "the trace host is too long")?);
            request.extend_from_slice(name.as_bytes());
        }
        TraceTarget::Ip(ip, _) => {
            request.push(1);
            request.extend_from_slice(&ip);
        }
    }
    request.extend_from_slice(&443u16.to_be_bytes());
    stream
        .write_all(&request)
        .map_err(|error| error.to_string())?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|error| error.to_string())?;
    if head[1] != 0 {
        return Err("the front could not reach the trace endpoint".to_owned());
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|error| error.to_string())?;
            usize::from(len[0]) + 1
        }
        _ => 0,
    };
    let mut sink = vec![0u8; skip + 2];
    stream
        .read_exact(&mut sink)
        .map_err(|error| error.to_string())?;
    let body = trace_over_tls(&mut stream, trace_host)?;
    let (mut ip, mut country, mut warp) = (String::new(), String::new(), false);
    for line in body.lines() {
        if let Some(value) = line.strip_prefix("ip=") {
            value.trim().clone_into(&mut ip);
        } else if let Some(value) = line.strip_prefix("loc=") {
            country = value.trim().to_uppercase();
        } else if let Some(value) = line.strip_prefix("warp=") {
            warp = value.trim() == "on";
        }
    }
    if ip.is_empty() || !(ip.contains('.') || ip.contains(':')) {
        return Err("the trace response carried no exit address".to_owned());
    }
    let latency_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    Ok((ip, country, warp, latency_ms))
}

fn trace_over_tls(stream: &mut TcpStream, host: &str) -> Result<String, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(ferrox_core::tls::ring_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host)
        .map_err(|error| error.to_string())?
        .to_owned();
    let mut connection = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| error.to_string())?;
    let mut tls = rustls::Stream::new(&mut connection, stream);
    tls.write_all(
        format!("GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .map_err(|error| error.to_string())?;
    let mut body = String::new();
    tls.take(16 * 1024)
        .read_to_string(&mut body)
        .map_err(|error| error.to_string())?;
    Ok(body)
}

fn front_credentials(settings: &Settings) -> Option<(String, String)> {
    if settings.proxy_username.is_empty() || settings.proxy_password.is_empty() {
        None
    } else {
        Some((
            settings.proxy_username.clone(),
            settings.proxy_password.clone(),
        ))
    }
}

/// The URL as far as an error or log may carry it: scheme and authority only, never the
/// userinfo, path or query a subscription URL keeps its credential in.
fn url_label(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "the subscription URL".to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if scheme.is_empty() || host.is_empty() {
        return "the subscription URL".to_owned();
    }
    format!("{scheme}://{host}")
}

/// The scheme and host of a subscription URL, parsed without a `url` dependency so the
/// guard sees exactly the authority `ureq` will dial.
fn subscription_host(url: &str) -> Result<String, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{}: not a URL", url_label(url)))?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(format!(
            "{}: subscription URLs must be https (scheme '{scheme}')",
            url_label(url)
        ));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split_once(']').map_or(stripped, |(host, _)| host)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    if host.is_empty() {
        return Err(format!("{}: no host", url_label(url)));
    }
    Ok(host.to_owned())
}

/// Whether an address is this machine, a private/link-local network, or a cloud
/// metadata endpoint. Shared by the literal and the resolved-name checks.
fn ip_refuses_local(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4_refuses_local(v4),
        std::net::IpAddr::V6(v6) => {
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xff00) == 0xff00
                || v6.to_ipv4_mapped().is_some_and(v4_refuses_local)
        }
    }
}

fn v4_refuses_local(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.octets()[0] == 0
        // The 100.64/10 range carries cloud metadata and carrier NAT.
        || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
}

/// Whether any resolved answer is local; the resolver checks the addresses ureq will dial.
fn addrs_refuse_local(addrs: &[std::net::SocketAddr]) -> bool {
    addrs.iter().any(|addr| ip_refuses_local(addr.ip()))
}

/// Resolves once, refuses a local answer, and hands ureq the checked addresses so it
/// dials those and cannot re-resolve a rebinding name to the loopback or the LAN.
#[derive(Debug)]
struct CheckedResolver;

impl ureq::unversioned::resolver::Resolver for CheckedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let default = ureq::unversioned::resolver::DefaultResolver::default();
        let addrs = ureq::unversioned::resolver::Resolver::resolve(&default, uri, config, timeout)?;
        if addrs_refuse_local(&addrs) {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the subscription host resolves to a local address",
            )));
        }
        Ok(addrs)
    }
}

/// Whether a host names this machine or a private/link-local network: a subscription
/// fetch must never reach the loopback, the LAN, or a cloud metadata endpoint by URL.
fn subscription_refuses_local(host: &str) -> bool {
    use std::net::ToSocketAddrs as _;
    let host = host.trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip_refuses_local(ip);
    }
    // Resolving closes `localtest.me`/`nip.io`, which the literal check missed.
    if let Ok(addrs) = (host, 0u16).to_socket_addrs()
        && addrs.into_iter().any(|addr| ip_refuses_local(addr.ip()))
    {
        return true;
    }
    // Integer/hex/shorthand IPv4 (2130706433, 0x7f000001, 127.1) evade std's parser but resolve local.
    !host.is_empty()
        && (host.chars().all(|c| c.is_ascii_digit() || c == '.')
            || host.to_ascii_lowercase().starts_with("0x"))
}

fn scheme_of(url: &str) -> &str {
    url.split_once("://").map_or("", |(scheme, _)| scheme)
}

/// Resolve a redirect `Location` against the URL that carried it, without a `url`
/// dependency: an absolute URL, a protocol-relative authority, an absolute path, a
/// query-only reference, or a path relative to the base directory.
fn redirect_url(base: &str, location: &str) -> Option<String> {
    if location.contains("://") {
        return Some(location.to_owned());
    }
    if location.is_empty() || location.starts_with('#') {
        return None;
    }
    let scheme = scheme_of(base);
    let (_, rest) = base.split_once("://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = &base[..scheme.len() + 3 + authority_end];
    if let Some(rest) = location.strip_prefix("//") {
        return Some(format!("{scheme}://{rest}"));
    }
    let path = &rest[authority_end..];
    if location.starts_with('/') {
        return Some(format!("{origin}{location}"));
    }
    if location.starts_with('?') {
        let path_end = path.find(['?', '#']).unwrap_or(path.len());
        return Some(format!("{origin}{}{location}", &path[..path_end]));
    }
    let base_path = path.split(['?', '#']).next().unwrap_or("");
    let dir = if base_path.is_empty() {
        "/"
    } else {
        &base_path[..base_path.rfind('/').map_or(0, |index| index + 1)]
    };
    Some(format!("{origin}{dir}{location}"))
}

fn fetch_subscription(subscription: &Subscription) -> Result<Vec<Profile>, String> {
    let label = url_label(&subscription.url);
    let scrub = |error: String, url: &str| {
        if url.is_empty() {
            error
        } else {
            error.replace(url, &url_label(url))
        }
    };
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .user_agent(format!("ferrox-client/{}", env!("CARGO_PKG_VERSION")))
        .max_redirects(0)
        .tls_config(crate::ureq_tls_config())
        .build();
    let agent: ureq::Agent = ureq::Agent::with_parts(
        config,
        ureq::unversioned::transport::DefaultConnector::default(),
        CheckedResolver,
    );
    let mut current = subscription.url.clone();
    let mut secure = scheme_of(&current).eq_ignore_ascii_case("https");
    // ureq would follow a public URL onto the loopback or LAN, so each hop is rechecked.
    for _ in 0..=10 {
        let host = subscription_host(&current)?;
        if subscription_refuses_local(&host) {
            return Err(format!(
                "{label}: refusing a subscription URL on a local address"
            ));
        }
        let mut response = agent
            .get(&current)
            .call()
            .map_err(|error| scrub(format!("{label}: {error}"), &current))?;
        if (300..400).contains(&response.status().as_u16()) {
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| format!("{label}: redirect without a location"))?;
            let next = redirect_url(&current, location.trim())
                .ok_or_else(|| format!("{label}: cannot resolve a redirect"))?;
            let next_secure = scheme_of(&next).eq_ignore_ascii_case("https");
            if secure && !next_secure {
                return Err(format!("{label}: refusing a redirect that drops https"));
            }
            current = next;
            secure = next_secure;
            continue;
        }
        let mut body = String::new();
        {
            use std::io::Read as _;
            response
                .body_mut()
                .as_reader()
                .take(10 * 1024 * 1024 + 1)
                .read_to_string(&mut body)
                .map_err(|error| scrub(format!("{label}: {error}"), &current))?;
        }
        if body.len() > 10 * 1024 * 1024 {
            return Err(format!("{label}: subscription is too large"));
        }
        let format = if subscription.format == crate::model::SubscriptionFormat::V2ray {
            import::detect_format(&body)
        } else {
            subscription.format
        };
        return import::parse_subscription(&body, format).map_err(|error: ImportError| error.0);
    }
    Err(format!("{label}: too many redirects"))
}

#[cfg(test)]
mod tests {
    use super::{fetch_subscription, url_label};
    use crate::model::{Subscription, SubscriptionFormat};

    fn sub(url: &str) -> Subscription {
        Subscription {
            url: url.to_owned(),
            format: SubscriptionFormat::V2ray,
            ..Subscription::default()
        }
    }

    #[test]
    fn a_subscription_url_on_a_local_host_is_refused() {
        for url in [
            "http://127.0.0.1:1/sub",
            "https://localhost/sub",
            "http://169.254.169.254/latest/meta-data",
            "https://[::1]/sub",
            "http://10.0.0.1/sub",
            "http://2130706433/sub",
            "http://0x7f000001/sub",
            "http://127.1/sub",
            "ftp://example.com/sub",
        ] {
            let Err(error) = fetch_subscription(&sub(url)) else {
                panic!("{url} was fetched");
            };
            assert!(
                error.contains("local address") || error.contains("must be https"),
                "{url}: {error}"
            );
        }
    }

    #[test]
    fn a_name_that_resolves_to_loopback_is_refused() {
        use super::subscription_refuses_local;
        use std::net::ToSocketAddrs as _;
        let resolves_loopback = |host: &str| {
            (host, 0u16)
                .to_socket_addrs()
                .is_ok_and(|mut addrs| addrs.any(|addr| addr.ip().is_loopback()))
        };
        // Skip where DNS is unavailable rather than flaking on an air-gapped runner.
        for host in ["127.0.0.1.nip.io", "localtest.me"] {
            if resolves_loopback(host) {
                assert!(subscription_refuses_local(host), "{host} was not refused");
            }
        }
    }

    #[test]
    fn a_redirect_resolves_against_its_base() {
        use super::redirect_url;
        assert_eq!(
            redirect_url("https://a.example/x/y", "https://b.example/z").as_deref(),
            Some("https://b.example/z")
        );
        assert_eq!(
            redirect_url("https://a.example/x/y", "//b.example/z").as_deref(),
            Some("https://b.example/z")
        );
        assert_eq!(
            redirect_url("https://a.example/x/y", "/z").as_deref(),
            Some("https://a.example/z")
        );
        assert_eq!(
            redirect_url("https://a.example/x/y", "z").as_deref(),
            Some("https://a.example/x/z")
        );
        assert_eq!(
            redirect_url("https://a.example/x/y?q=1", "?r=2").as_deref(),
            Some("https://a.example/x/y?r=2")
        );
        assert_eq!(
            redirect_url("https://a.example", "z").as_deref(),
            Some("https://a.example/z")
        );
        assert_eq!(redirect_url("https://a.example/x", "#f"), None);
    }

    #[test]
    fn cgnat_and_metadata_are_refused() {
        use super::subscription_refuses_local;
        use std::net::Ipv4Addr;
        let address = |a, b, c, d| Ipv4Addr::new(a, b, c, d).to_string();
        for host in [(100, 64, 0, 1), (100, 100, 100, 200), (100, 127, 255, 254)] {
            let host = address(host.0, host.1, host.2, host.3);
            assert!(subscription_refuses_local(&host), "{host} was not refused");
        }
        for host in [(100, 63, 255, 255), (100, 128, 0, 0)] {
            let host = address(host.0, host.1, host.2, host.3);
            assert!(!subscription_refuses_local(&host), "{host} was refused");
        }
    }

    #[test]
    fn a_resolved_local_address_is_refused() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let addr = |a, b, c, d| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 443);
        assert!(super::addrs_refuse_local(&[addr(127, 0, 0, 1)]));
        assert!(super::addrs_refuse_local(&[addr(169, 254, 169, 254)]));
        assert!(!super::addrs_refuse_local(&[addr(1, 1, 1, 1)]));
    }

    #[test]
    fn a_subscription_label_keeps_no_credential() {
        assert_eq!(
            url_label("https://user:hunter2@host.example:8443/sub?token=SECRET#frag"),
            "https://host.example:8443"
        );
        assert_eq!(
            url_label("https://a:b@c@host.example/sub"),
            "https://host.example"
        );
        assert_eq!(url_label("http://host.example/sub"), "http://host.example");
        assert_eq!(url_label("not a url"), "the subscription URL");
        assert_eq!(url_label("https:///sub"), "the subscription URL");
    }
}
