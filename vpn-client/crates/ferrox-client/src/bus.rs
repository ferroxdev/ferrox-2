//! The documented command/event channel between a GUI and the service.
//!
//! One direction is [`Command`]: a GUI never touches the engine, the filesystem
//! or a socket directly. The other is [`Event`]: the service emits only data,
//! never a toolkit type. Both frontends consume the same pair, which is what
//! keeps the Slint and native GUIs in sync: a feature that is not on this
//! channel is not in either GUI.
//!
//! The channel is an in-process `mpsc` pair. It carries no serialization and no
//! runtime: the service thread blocks on `recv`, and a GUI blocks on the event
//! receiver or forwards events into its own event loop.

use crate::model::{
    ConnectionState, DnsSettings, FoxyAccount, LaneKind, LaneRegion, LaneSettings, Language,
    LogEntry, LogLevel, Profile, ProxyMode, RoutingRule, Settings, Stats, Subscription, Theme,
    ToastLevel,
};
use std::sync::mpsc::{self, Receiver, Sender};

/// A request from a GUI to the service.
#[derive(Clone, Debug)]
pub enum Command {
    AddProfile(Box<Profile>),
    UpdateProfile(Box<Profile>),
    RemoveProfile(u64),
    SelectProfile(u64),
    ReorderProfiles {
        id: u64,
        to: usize,
    },
    Connect,
    Disconnect,
    Toggle,
    ImportText {
        text: String,
        subscription: Option<u64>,
    },
    ImportFile {
        path: String,
    },
    AddSubscription(Box<Subscription>),
    SaveSubscription(Box<Subscription>),
    RemoveSubscription(u64),
    UpdateSubscription(u64),
    UpdateAllSubscriptions,
    TestLatency(Vec<u64>),
    UpdateSettings(Box<Settings>),
    SetRouting(Vec<RoutingRule>),
    SetDns(DnsSettings),
    SetLanguage(Language),
    SetTheme(Theme),
    SetMode(ProxyMode),
    SetSystemProxy(bool),
    SetTun(bool),
    SetLane(Box<LaneSettings>),
    QuickConnectLane(Box<LaneSettings>),
    FetchLaneRegions(LaneKind),
    SaveFoxyAccount(Box<FoxyAccount>),
    ConnectFoxy(Box<FoxyAccount>),
    ConnectFoxyText(String),
    ValidateConfig {
        text: String,
        format: String,
    },
    Backup(String),
    Restore(String),
    ExportProfiles(String),
    ClearLogs,
    RefreshStats,
    ResetStats,
    SetStatsDetail(bool),
    CheckUpdate,
    CheckExit,
    GenerateUuid,
    GenerateWgKeys,
    Shutdown,
}

/// A fact the service publishes. A GUI applies these in order; it never polls.
#[derive(Clone, Debug)]
pub enum Event {
    Ready,
    Profiles(Vec<Profile>),
    Subscriptions(Vec<Subscription>),
    Settings(Box<Settings>),
    State(ConnectionState),
    Stats(Box<Stats>),
    Log(LogEntry),
    Logs(Vec<LogEntry>),
    LogsCleared,
    Toast {
        level: ToastLevel,
        message: String,
    },
    Error(String),
    EngineReady {
        pid: u32,
        socks_port: u16,
        http_port: u16,
        mixed_port: u16,
    },
    Diagnostics(String),
    ConfigValid {
        ok: bool,
        message: String,
    },
    Update {
        current: String,
        latest: String,
        url: String,
    },
    LaneRegions {
        kind: LaneKind,
        regions: Vec<LaneRegion>,
    },
    FoxyAccount {
        email: String,
    },
    ToolOutput {
        title: String,
        text: String,
    },
    ExitInfo {
        ip: String,
        country: String,
        warp: bool,
        latency_ms: u32,
    },
    Shutdown,
}

/// The sending half a GUI keeps. It is `Clone`, so a callback can move one copy
/// into an event handler without borrowing the service.
#[derive(Clone, Debug)]
pub struct ClientHandle {
    tx: Sender<Command>,
}

impl ClientHandle {
    pub fn new(tx: Sender<Command>) -> Self {
        Self { tx }
    }

    /// Sends a command. A closed service is reported so a GUI can quit instead
    /// of silently dropping user intent.
    pub fn send(&self, command: Command) -> Result<(), String> {
        self.tx
            .send(command)
            .map_err(|_| "the client service has stopped".to_owned())
    }

    /// Sends a command and ignores a closed channel. Use [`Self::send`] where
    /// the caller can show the failure.
    pub fn post(&self, command: Command) {
        let _ = self.tx.send(command);
    }
}

/// The receiving half, held by the service.
#[derive(Debug)]
pub struct CommandReceiver {
    rx: Receiver<Command>,
}

impl CommandReceiver {
    pub fn recv(&self) -> Result<Command, mpsc::RecvError> {
        self.rx.recv()
    }

    pub fn try_recv(&self) -> Result<Command, mpsc::TryRecvError> {
        self.rx.try_recv()
    }

    pub fn recv_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Command, mpsc::RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }
}

/// A connected pair: the service owns the receiver, the GUI owns the handle.
pub fn channel() -> (ClientHandle, CommandReceiver) {
    let (tx, rx) = mpsc::channel();
    (ClientHandle::new(tx), CommandReceiver { rx })
}

/// The service side of the event stream. Emitting is best-effort: a GUI that
/// has closed its window does not stop the engine from shutting down cleanly.
#[derive(Clone, Debug)]
pub struct EventSink {
    tx: Sender<Event>,
}

impl EventSink {
    pub fn new(tx: Sender<Event>) -> Self {
        Self { tx }
    }

    pub fn emit(&self, event: Event) {
        let _ = self.tx.send(event);
    }

    pub fn log(&self, level: LogLevel, source: &str, message: impl Into<String>) {
        self.emit(Event::Log(LogEntry {
            at_ms: crate::model::now_ms(),
            level,
            source: source.to_owned(),
            message: message.into(),
        }));
    }
}

/// A `(EventSink, Receiver<Event>)` pair.
pub fn event_channel() -> (EventSink, Receiver<Event>) {
    let (tx, rx) = mpsc::channel();
    (EventSink::new(tx), rx)
}
