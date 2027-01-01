//! The Linux frontend: a GTK4 client over the same service bus the macOS and
//! Slint frontends use. Native widgets only, so idle memory stays at the
//! toolkit's own small footprint and the window follows the desktop theme.

use ferrox_client::bus::{Command, Event};
use ferrox_client::model::{
    ConnectionState, FoxyAccount, LaneKind, LaneRegion, Language, LogEntry, LogLevel, Profile,
    Protocol, ProxyMode, RouteAction, RouteKind, RoutingRule, Settings, Stats, Subscription,
    SubscriptionFormat, Theme, ToastLevel,
};
use ferrox_client::service::Client;
use ferrox_client::share::{LinkFields, compose, decompose, default_port};
use ferrox_client::{format_bytes, format_latency, format_speed};
use gtk4::prelude::*;
use gtk4::{
    Application, ApplicationWindow, Box as GtkBox, Button, ComboBoxText, CssProvider, DrawingArea,
    Entry, HeaderBar, Label, ListBox, ListBoxRow, Orientation, Picture, ScrolledWindow,
    SearchEntry, SelectionMode, SpinButton, Stack, StackSidebar, Switch, TextView, Window,
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

const LOG_CAPACITY: usize = 1000;
const HISTORY_CAP: usize = 72;

const APP_CSS: &str = r"
window { background: @theme_bg_color; }
headerbar { min-height: 50px; box-shadow: none; border-bottom: 1px solid alpha(@theme_fg_color, 0.08); }
.sidebar { background: alpha(@theme_fg_color, 0.045); border-right: 1px solid alpha(@theme_fg_color, 0.08); }
.sidebar row { border-radius: 9px; min-height: 36px; margin: 2px 8px; padding: 0 8px; }
.sidebar row:selected { background: alpha(@theme_selected_bg_color, 0.18); color: @theme_selected_bg_color; font-weight: 700; }
.brand-box { padding: 16px 18px 10px; }
.brand { font-size: 19px; font-weight: 800; }
.brand-sub { font-size: 11px; opacity: 0.6; }
.hero { background: alpha(@theme_selected_bg_color, 0.09); border: 1px solid alpha(@theme_selected_bg_color, 0.20); border-radius: 18px; padding: 18px; }
.hero-title { font-size: 26px; font-weight: 800; }
.status-pill { border-radius: 999px; padding: 2px 10px; background: alpha(@theme_fg_color, 0.06); font-weight: 700; font-size: 12px; }
.metric-card { background: alpha(@theme_fg_color, 0.045); border: 1px solid alpha(@theme_fg_color, 0.08); border-radius: 12px; padding: 10px 14px; }
.pill { border-radius: 999px; }
.recent { border-radius: 12px; }
";

#[allow(dead_code)]
struct Widgets {
    window: gtk4::glib::object::WeakRef<ApplicationWindow>,
    header_status: Label,
    header_engine: Label,
    header_connect: Button,
    connect_btn: Button,
    home_name: Label,
    home_sub: Label,
    home_failed: Label,
    home_diag: Label,
    home_exit: Label,
    home_rates: Label,
    home_uptime: Label,
    recent_list: ListBox,
    profiles_list: ListBox,
    profiles_count: Label,
    profile_search: SearchEntry,
    profile_sort: ComboBoxText,
    import_text: TextView,
    import_path: Entry,
    config_status: Label,
    subs_list: ListBox,
    sub_url: Entry,
    traffic_totals: Label,
    traffic_rates: Label,
    up_area: DrawingArea,
    down_area: DrawingArea,
    conns_list: ListBox,
    routing_list: ListBox,
    routing_summary: Label,
    route_kind: ComboBoxText,
    route_value: Entry,
    route_action: ComboBoxText,
    dns_servers: Entry,
    dns_doh: Entry,
    dns_dot: Entry,
    dns_fake: Switch,
    dns_cache: Switch,
    dns_split: Switch,
    dns_tun_hijack: Switch,
    dns_tun_hijack_address: Entry,
    dns_strategy: ComboBoxText,
    dns_parallel: Switch,
    dns_disable_fallback: Switch,
    dns_serve_stale: Switch,
    dns_sys_hosts: Switch,
    dns_hosts: Entry,
    logs_view: TextView,
    log_search: SearchEntry,
    log_level: ComboBoxText,
    lanes_kind: ComboBoxText,
    lanes_region: Entry,
    lanes_regions: ComboBoxText,
    lanes_city: Entry,
    lanes_carrier: ComboBoxText,
    lanes_warp: ComboBoxText,
    lanes_udp: ComboBoxText,
    lanes_psiphon: Entry,
    lanes_chain: Switch,
    lanes_current: Label,
    foxy_email: Entry,
    foxy_password: Entry,
    mode_combo: ComboBoxText,
    socks_spin: SpinButton,
    http_spin: SpinButton,
    mixed_spin: SpinButton,
    engine_spin: SpinButton,
    socks_sw: Switch,
    http_sw: Switch,
    mixed_sw: Switch,
    allowlan_sw: Switch,
    proxy_user: Entry,
    proxy_pass: Entry,
    sysproxy_sw: Switch,
    tun_sw: Switch,
    tun_exclude: Entry,
    tun_mtu: SpinButton,
    tun_stack: ComboBoxText,
    engine_path: Entry,
    singbox_path: Entry,
    autostart_sw: Switch,
    startmin_sw: Switch,
    autoconnect_sw: Switch,
    autoreconnect_sw: Switch,
    language_combo: ComboBoxText,
    theme_combo: ComboBoxText,
    loglevel_combo: ComboBoxText,
    latency_url: Entry,
    update_url: Entry,
    autoupdate_spin: SpinButton,
    export_path: Entry,
    restore_path: Entry,
}

#[allow(clippy::struct_excessive_bools)]
struct GuiState {
    client: Option<Client>,
    handle: ferrox_client::ClientHandle,
    events: Option<Receiver<Event>>,
    settings: Settings,
    profiles: Vec<Profile>,
    subscriptions: Vec<Subscription>,
    state: ConnectionState,
    stats: Stats,
    logs: VecDeque<LogEntry>,
    diagnostics: String,
    engine_line: String,
    failed_message: String,
    exit_info: String,
    config_status: String,
    lane_regions: Vec<LaneRegion>,
    foxy_email: String,
    profile_search: String,
    profile_sort: usize,
    log_search: String,
    log_level: usize,
    up_history: VecDeque<u64>,
    down_history: VecDeque<u64>,
    syncing: bool,
    logs_dirty: bool,
    profiles_dirty: bool,
    subs_dirty: bool,
    routing_dirty: bool,
    traffic_dirty: bool,
    traffic_visible: bool,
    home_dirty: bool,
    connections_sig: Option<(usize, u64, u64, u64, u64)>,
    last_rebuild: Instant,
    edit_window: Option<Window>,
    sub_window: Option<Window>,
    qr_window: Option<Window>,
    settings_dirty: bool,
}

impl GuiState {
    fn send(&self, command: Command) {
        let _ = self.handle.send(command);
    }

    fn selected_profile(&self) -> Option<Profile> {
        let id = self.settings.selected_profile?;
        self.profiles.iter().find(|p| p.id == id).cloned()
    }

    fn send_routing(&self, rules: Vec<RoutingRule>) {
        self.send(Command::SetRouting(rules));
    }

    fn add_route(&self, kind: RouteKind, value: &str, action: RouteAction) {
        let mut rules = self.settings.routing.clone();
        rules.push(RoutingRule::new(kind, value, action));
        self.send_routing(rules);
    }

    fn connect_clicked(&mut self) {
        if self.state.is_connected() || self.state.is_busy() {
            self.send(Command::Disconnect);
        } else if self.settings.lane.kind.is_off() {
            if let Some(profile) = self.selected_profile() {
                self.send(Command::SelectProfile(profile.id));
                self.send(Command::Connect);
            } else {
                "select a profile first".clone_into(&mut self.diagnostics);
                self.logs
                    .push_back(log_line(LogLevel::Warn, "client", "select a profile first"));
                self.home_dirty = true;
            }
        } else {
            self.send(Command::Connect);
        }
    }

    fn quick_lane(&mut self, kind: LaneKind) {
        if kind == LaneKind::Foxy && self.foxy_email.trim().is_empty() {
            "enter your Foxy account on the Lanes page first".clone_into(&mut self.diagnostics);
            self.home_dirty = true;
            return;
        }
        if kind.needs_region() {
            self.send(Command::FetchLaneRegions(kind));
        }
        let mut lane = self.settings.lane.clone();
        lane.kind = kind;
        self.send(Command::QuickConnectLane(Box::new(lane)));
    }

    fn visible_profiles(&self) -> Vec<Profile> {
        let query = self.profile_search.to_lowercase();
        let mut visible: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|profile| {
                query.is_empty()
                    || profile.name.to_lowercase().contains(&query)
                    || profile.endpoint().to_lowercase().contains(&query)
                    || profile.protocol.label().to_lowercase().contains(&query)
            })
            .cloned()
            .collect();
        match self.profile_sort {
            1 => visible.sort_by_key(|profile| profile.latency_ms.unwrap_or(u32::MAX)),
            2 => visible.sort_by_key(|profile| profile.protocol.label()),
            3 => visible.sort_by_key(|profile| std::cmp::Reverse(profile.last_used.unwrap_or(0))),
            _ => visible.sort_by_key(|profile| profile.name.to_lowercase()),
        }
        visible
    }

    #[allow(clippy::too_many_lines)]
    fn apply(&mut self, event: Event) {
        match event {
            Event::Ready => self.send(Command::RefreshStats),
            Event::Profiles(list) => {
                self.profiles = list;
                self.profiles_dirty = true;
                self.home_dirty = true;
            }
            Event::Subscriptions(list) => {
                self.subscriptions = list;
                self.subs_dirty = true;
            }
            Event::Settings(settings) => {
                self.settings = *settings;
                self.settings_dirty = true;
                self.routing_dirty = true;
                self.home_dirty = true;
            }
            Event::State(state) => {
                match &state {
                    ConnectionState::Failed(message) => {
                        self.failed_message = message.clone();
                    }
                    ConnectionState::Disconnected | ConnectionState::Connected => {
                        self.failed_message.clear();
                    }
                    ConnectionState::Connecting | ConnectionState::Disconnecting => {}
                }
                self.state = state;
                self.home_dirty = true;
            }
            Event::Stats(snapshot) => {
                push_history(&mut self.up_history, snapshot.up_speed);
                push_history(&mut self.down_history, snapshot.down_speed);
                self.stats = *snapshot;
                self.traffic_dirty = true;
            }
            Event::Log(entry) => {
                self.push_log(entry);
            }
            Event::Logs(entries) => {
                self.logs.clear();
                for entry in entries {
                    self.push_log(entry);
                }
            }
            Event::LogsCleared => {
                self.logs.clear();
                self.logs_dirty = true;
            }
            Event::Toast { level, message } => {
                if matches!(level, ToastLevel::Warning | ToastLevel::Error) {
                    self.diagnostics.clone_from(&message);
                    self.home_dirty = true;
                }
                self.push_log(log_line(level_label(level), "toast", &message));
            }
            Event::Diagnostics(text) => {
                self.diagnostics = text;
                self.home_dirty = true;
            }
            Event::EngineReady {
                pid,
                socks_port,
                http_port,
                mixed_port,
            } => {
                let listener = |port: u16| {
                    if port == 0 {
                        "off".to_owned()
                    } else {
                        port.to_string()
                    }
                };
                self.engine_line = format!(
                    "pid {pid} · socks {} · http {} · mixed {}",
                    listener(socks_port),
                    listener(http_port),
                    listener(mixed_port)
                );
                self.home_dirty = true;
            }
            Event::ConfigValid { ok, message } => {
                self.config_status = if ok {
                    "config valid".to_owned()
                } else {
                    format!("config invalid: {message}")
                };
                self.profiles_dirty = true;
            }
            Event::Update {
                current,
                latest,
                url,
            } => {
                let text = if latest == current || latest.is_empty() {
                    format!("Ferrox is up to date (version {current}).")
                } else {
                    format!("Update available: current {current}, latest {latest}.\n{url}")
                };
                self.diagnostics.clone_from(&text);
                self.push_log(log_line(LogLevel::Info, "update", &text));
                self.home_dirty = true;
            }
            Event::LaneRegions { regions, .. } => {
                self.lane_regions = regions;
            }
            Event::FoxyAccount { email } => {
                self.foxy_email = email;
            }
            Event::ToolOutput { title, text } => {
                self.push_log(log_line(
                    LogLevel::Info,
                    "tools",
                    &format!("{title}: {text}"),
                ));
                // The generate buttons exist to hand the value to another field, so the clipboard is where it goes.
                copy_text(&text);
                self.diagnostics = format!("{title}: {text}");
                self.home_dirty = true;
            }
            Event::ExitInfo {
                ip,
                country,
                warp,
                latency_ms,
            } => {
                self.exit_info = if warp {
                    format!("{ip} · {country} · WARP · {latency_ms} ms")
                } else {
                    format!("{ip} · {country} · {latency_ms} ms")
                };
                self.home_dirty = true;
            }
            Event::Error(message) => {
                self.diagnostics = format!("last error: {message}");
                self.push_log(log_line(LogLevel::Error, "error", &message));
                self.home_dirty = true;
            }
            Event::Shutdown => {}
        }
    }

    fn push_log(&mut self, entry: LogEntry) {
        if self.logs.len() >= LOG_CAPACITY {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
        self.logs_dirty = true;
    }
}

type Shared = Rc<RefCell<GuiState>>;

pub fn run() {
    let mut client = match Client::start() {
        Ok(client) => client,
        Err(error) => {
            eprintln!("Cannot start the service: {error}");
            return;
        }
    };
    let handle = client.handle().clone();
    let events = client.take_events();
    let state: Shared = Rc::new(RefCell::new(GuiState {
        client: Some(client),
        handle,
        events,
        settings: Settings::default(),
        profiles: Vec::new(),
        subscriptions: Vec::new(),
        state: ConnectionState::Disconnected,
        stats: Stats::default(),
        logs: VecDeque::new(),
        diagnostics: String::new(),
        engine_line: String::new(),
        failed_message: String::new(),
        exit_info: String::new(),
        config_status: String::new(),
        lane_regions: Vec::new(),
        foxy_email: String::new(),
        profile_search: String::new(),
        profile_sort: 0,
        log_search: String::new(),
        log_level: 0,
        up_history: VecDeque::with_capacity(HISTORY_CAP),
        down_history: VecDeque::with_capacity(HISTORY_CAP),
        syncing: false,
        logs_dirty: false,
        profiles_dirty: false,
        subs_dirty: false,
        routing_dirty: true,
        traffic_dirty: false,
        traffic_visible: false,
        home_dirty: false,
        connections_sig: None,
        last_rebuild: Instant::now(),
        edit_window: None,
        sub_window: None,
        qr_window: None,
        settings_dirty: false,
    }));
    let app = Application::builder()
        .application_id("dev.ferrox.Client")
        .build();
    let drain_state = Rc::clone(&state);
    app.connect_activate(move |app| {
        build_ui(app, &drain_state);
    });
    let _ = app.run();
}

#[allow(clippy::too_many_lines)]
fn build_ui(app: &Application, state: &Shared) {
    install_css();
    let geometry = state.borrow().settings.window;
    let width = if geometry.width >= 480.0 {
        (geometry.width as i32).min(1600)
    } else {
        1180
    };
    // Clamp restored height: a window saved on a large display must not resurrect taller than a small laptop screen (content below the fold reads as missing).
    let height = if geometry.height >= 360.0 {
        (geometry.height as i32).min(720)
    } else {
        640
    };
    let window = ApplicationWindow::builder()
        .application(app)
        .title("Ferrox")
        .default_width(width)
        .default_height(height)
        .build();
    if geometry.maximized {
        window.maximize();
    }
    {
        let state = Rc::clone(state);
        window.connect_close_request(move |window| {
            state.borrow().send(Command::SetWindow {
                width: f64::from(window.default_width()) as f32,
                height: f64::from(window.default_height()) as f32,
                maximized: window.is_maximized(),
            });
            gtk4::glib::Propagation::Proceed
        });
    }
    let header = HeaderBar::new();
    let header_connect = Button::with_label("Connect");
    header_connect.add_css_class("suggested-action");
    {
        let state = Rc::clone(state);
        header_connect.connect_clicked(move |_| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.connect_clicked();
            }
        });
    }
    header.pack_end(&header_connect);
    window.set_titlebar(Some(&header));

    let stack = Stack::new();
    stack.set_transition_type(gtk4::StackTransitionType::Crossfade);
    stack.set_transition_duration(180);
    {
        let state = Rc::clone(state);
        stack.connect_visible_child_name_notify(move |stack| {
            let detail = stack.visible_child_name().as_deref() == Some("traffic");
            if let Ok(mut state) = state.try_borrow_mut() {
                state.traffic_visible = detail;
                state.send(Command::SetStatsDetail(detail));
            }
        });
    }
    let sidebar = StackSidebar::new();
    sidebar.set_stack(&stack);
    sidebar.add_css_class("sidebar");

    let brand_box = GtkBox::new(Orientation::Vertical, 0);
    brand_box.add_css_class("brand-box");
    let brand_name = Label::new(Some("Ferrox"));
    brand_name.set_halign(gtk4::Align::Start);
    brand_name.add_css_class("brand");
    let brand_sub = Label::new(Some("VPN client"));
    brand_sub.set_halign(gtk4::Align::Start);
    brand_sub.add_css_class("brand-sub");
    brand_box.append(&brand_name);
    brand_box.append(&brand_sub);
    sidebar.set_vexpand(true);
    let sidebar_column = GtkBox::new(Orientation::Vertical, 0);
    sidebar_column.append(&brand_box);
    sidebar_column.append(&sidebar);

    let widgets = build_pages(state, &window, &stack, &header_connect);
    let main_box = GtkBox::new(Orientation::Horizontal, 0);
    main_box.append(&sidebar_column);
    main_box.append(&stack);
    window.set_child(Some(&main_box));

    {
        let state = Rc::clone(state);
        let widgets = Rc::clone(&widgets);
        window.connect_close_request(move |_| {
            let Ok(mut state) = state.try_borrow_mut() else {
                return gtk4::glib::Propagation::Proceed;
            };
            if let Some(client) = state.client.take() {
                client.shutdown();
            }
            drop(state);
            let _ = &widgets;
            gtk4::glib::Propagation::Proceed
        });
    }
    {
        let state = Rc::clone(state);
        let widgets = Rc::clone(&widgets);
        gtk4::glib::timeout_add_local(Duration::from_millis(200), move || {
            drain_and_refresh(&state, &widgets);
            gtk4::glib::ControlFlow::Continue
        });
    }
    window.present();
}

fn install_css() {
    let provider = CssProvider::new();
    provider.load_from_data(APP_CSS);
    if let Some(display) = gtk4::gdk::Display::default() {
        gtk4::style_context_add_provider_for_display(&display, &provider, 600);
    }
}

fn drain_and_refresh(state: &Shared, widgets: &Rc<Widgets>) {
    let mut shutdown = false;
    let mut dirty = false;
    {
        let Ok(mut state) = state.try_borrow_mut() else {
            return;
        };
        let Some(events) = state.events.take() else {
            return;
        };
        while let Ok(event) = events.try_recv() {
            dirty = true;
            if matches!(event, Event::Shutdown) {
                shutdown = true;
            }
            state.apply(event);
        }
        state.events = Some(events);
        if shutdown && let Some(client) = state.client.take() {
            client.shutdown();
        }
        dirty = dirty
            || state.settings_dirty
            || state.home_dirty
            || state.profiles_dirty
            || state.subs_dirty
            || state.routing_dirty
            || state.traffic_dirty
            || state.logs_dirty;
    }
    if !dirty {
        return;
    }
    refresh_widgets(state, widgets);
    if shutdown && let Some(window) = widgets.window.upgrade() {
        window.close();
    }
}

#[allow(clippy::too_many_lines)]
fn build_pages(
    state: &Shared,
    window: &ApplicationWindow,
    stack: &Stack,
    header_connect: &Button,
) -> Rc<Widgets> {
    let (home, home_w) = home_page(state, window);
    stack.add_titled(&home, Some("home"), "Home");
    let (profiles, prof_w) = profiles_page(state, window);
    stack.add_titled(&profiles, Some("profiles"), "Profiles");
    let (subs, sub_w) = subscriptions_page(state, window);
    stack.add_titled(&subs, Some("subscriptions"), "Subscriptions");
    let (traffic, traffic_w) = traffic_page(state, window, &home_w);
    stack.add_titled(&traffic, Some("traffic"), "Traffic");
    let (routing, routing_w) = routing_page(state, window);
    stack.add_titled(&routing, Some("routing"), "Routing");
    let (dns, dns_w) = dns_page(state, window);
    stack.add_titled(&scrollable_page(&dns), Some("dns"), "DNS");
    let (settings_page, settings_w) = settings_page(state, window);
    stack.add_titled(
        &scrollable_page(&settings_page),
        Some("settings"),
        "Settings",
    );
    let (logs, logs_w) = logs_page(state, window);
    stack.add_titled(&logs, Some("logs"), "Logs");
    let (lanes, lanes_w) = lanes_page(state, window);
    stack.add_titled(&scrollable_page(&lanes), Some("lanes"), "Lanes");
    Rc::new(Widgets {
        window: window.downgrade(),
        header_status: home_w.header_status,
        header_engine: home_w.header_engine,
        header_connect: header_connect.clone(),
        connect_btn: home_w.connect_btn,
        home_name: home_w.home_name,
        home_sub: home_w.home_sub,
        home_failed: home_w.home_failed,
        home_diag: home_w.home_diag,
        home_exit: home_w.home_exit,
        home_rates: home_w.home_rates,
        home_uptime: home_w.home_uptime,
        recent_list: home_w.recent_list,
        profiles_list: prof_w.list,
        profiles_count: prof_w.count,
        profile_search: prof_w.search,
        profile_sort: prof_w.sort,
        import_text: prof_w.import_text,
        import_path: prof_w.import_path,
        config_status: prof_w.config_status,
        subs_list: sub_w.list,
        sub_url: sub_w.url,
        traffic_totals: traffic_w.totals,
        traffic_rates: traffic_w.rates,
        up_area: traffic_w.up_area,
        down_area: traffic_w.down_area,
        conns_list: traffic_w.conns,
        routing_list: routing_w.list,
        routing_summary: routing_w.summary,
        route_kind: routing_w.kind,
        route_value: routing_w.value,
        route_action: routing_w.action,
        dns_servers: dns_w.servers,
        dns_doh: dns_w.doh,
        dns_dot: dns_w.dot,
        dns_fake: dns_w.fake,
        dns_cache: dns_w.cache,
        dns_split: dns_w.split,
        dns_tun_hijack: dns_w.tun_hijack,
        dns_tun_hijack_address: dns_w.tun_hijack_address,
        dns_strategy: dns_w.strategy,
        dns_parallel: dns_w.parallel,
        dns_disable_fallback: dns_w.disable_fallback,
        dns_serve_stale: dns_w.serve_stale,
        dns_sys_hosts: dns_w.sys_hosts,
        dns_hosts: dns_w.hosts,
        logs_view: logs_w.view,
        log_search: logs_w.search,
        log_level: logs_w.level,
        lanes_kind: lanes_w.kind,
        lanes_region: lanes_w.region,
        lanes_regions: lanes_w.regions,
        lanes_city: lanes_w.city,
        lanes_carrier: lanes_w.carrier,
        lanes_warp: lanes_w.warp,
        lanes_udp: lanes_w.udp,
        lanes_psiphon: lanes_w.psiphon,
        lanes_chain: lanes_w.chain,
        lanes_current: lanes_w.current,
        foxy_email: lanes_w.foxy_email,
        foxy_password: lanes_w.foxy_password,
        mode_combo: settings_w.mode_combo,
        socks_spin: settings_w.socks_spin,
        http_spin: settings_w.http_spin,
        mixed_spin: settings_w.mixed_spin,
        engine_spin: settings_w.engine_spin,
        socks_sw: settings_w.socks_sw,
        http_sw: settings_w.http_sw,
        mixed_sw: settings_w.mixed_sw,
        allowlan_sw: settings_w.allowlan_sw,
        proxy_user: settings_w.proxy_user,
        proxy_pass: settings_w.proxy_pass,
        sysproxy_sw: settings_w.sysproxy_sw,
        tun_sw: settings_w.tun_sw,
        tun_exclude: settings_w.tun_exclude,
        tun_mtu: settings_w.tun_mtu,
        tun_stack: settings_w.tun_stack,
        engine_path: settings_w.engine_path,
        singbox_path: settings_w.singbox_path,
        autostart_sw: settings_w.autostart_sw,
        startmin_sw: settings_w.startmin_sw,
        autoconnect_sw: settings_w.autoconnect_sw,
        autoreconnect_sw: settings_w.autoreconnect_sw,
        language_combo: settings_w.language_combo,
        theme_combo: settings_w.theme_combo,
        loglevel_combo: settings_w.loglevel_combo,
        latency_url: settings_w.latency_url,
        update_url: settings_w.update_url,
        autoupdate_spin: settings_w.autoupdate_spin,
        export_path: settings_w.export_path,
        restore_path: settings_w.restore_path,
    })
}

struct HomeWidgets {
    header_status: Label,
    header_engine: Label,
    connect_btn: Button,
    home_name: Label,
    home_sub: Label,
    home_failed: Label,
    home_diag: Label,
    home_exit: Label,
    home_rates: Label,
    home_uptime: Label,
    recent_list: ListBox,
}

fn page_box() -> GtkBox {
    let page = GtkBox::new(Orientation::Vertical, 12);
    page.set_margin_top(18);
    page.set_margin_bottom(18);
    page.set_margin_start(18);
    page.set_margin_end(18);
    page
}

fn scrollable_page(child: &impl IsA<gtk4::Widget>) -> ScrolledWindow {
    ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(child)
        .build()
}

fn section_title(text: &str) -> Label {
    let label = Label::new(Some(text));
    label.add_css_class("title-2");
    label.set_halign(gtk4::Align::Start);
    label
}

fn spin(min: u16, max: u16, value: u16) -> SpinButton {
    let adjustment = gtk4::Adjustment::new(
        f64::from(value),
        f64::from(min),
        f64::from(max),
        1.0,
        10.0,
        0.0,
    );
    SpinButton::new(Some(&adjustment), 0.0, 0)
}

fn combo(options: &[&str], active: usize) -> ComboBoxText {
    let combo = ComboBoxText::new();
    for option in options {
        combo.append_text(option);
    }
    combo.set_active(Some(
        u32::try_from(active.min(options.len().saturating_sub(1))).unwrap_or(0),
    ));
    combo
}

const PROTOCOLS: [Protocol; 22] = [
    Protocol::Vless,
    Protocol::Vmess,
    Protocol::Trojan,
    Protocol::Shadowsocks,
    Protocol::Shadowsocks2022,
    Protocol::Hysteria,
    Protocol::Hysteria2,
    Protocol::Tuic,
    Protocol::AnyTls,
    Protocol::ShadowTls,
    Protocol::Snell,
    Protocol::Naive,
    Protocol::Wireguard,
    Protocol::Ssh,
    Protocol::Socks,
    Protocol::Http,
    Protocol::OpenVpn,
    Protocol::OpenConnect,
    Protocol::Sstp,
    Protocol::Slipstream,
    Protocol::Juicity,
    Protocol::Ikev2,
];

fn protocol_index(protocol: Protocol) -> u32 {
    PROTOCOLS
        .iter()
        .position(|candidate| *candidate == protocol)
        .map_or(0, |index| u32::try_from(index).unwrap_or(0))
}

fn protocol_at(index: u32) -> Protocol {
    usize::try_from(index)
        .ok()
        .and_then(|index| PROTOCOLS.get(index).copied())
        .unwrap_or(Protocol::Vless)
}

#[allow(clippy::too_many_lines)]
fn home_page(state: &Shared, _window: &ApplicationWindow) -> (GtkBox, HomeWidgets) {
    let page = page_box();
    let hero = GtkBox::new(Orientation::Vertical, 9);
    hero.add_css_class("hero");
    let header_status = Label::new(Some("Disconnected"));
    header_status.set_halign(gtk4::Align::Start);
    header_status.add_css_class("status-pill");
    let header_engine = Label::new(None::<&str>);
    header_engine.set_halign(gtk4::Align::Start);
    let connect_btn = Button::with_label("Connect");
    connect_btn.add_css_class("suggested-action");
    {
        let state = Rc::clone(state);
        connect_btn.connect_clicked(move |_| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.connect_clicked();
            }
        });
    }

    let status_row = GtkBox::new(Orientation::Horizontal, 8);
    status_row.append(&header_status);
    status_row.append(&connect_btn);
    status_row.append(&header_engine);
    hero.append(&status_row);

    let home_name = Label::new(Some("No profile selected"));
    home_name.add_css_class("hero-title");
    home_name.set_halign(gtk4::Align::Start);
    hero.append(&home_name);
    let home_sub = Label::new(Some("Import a profile or pick a free lane to begin."));
    home_sub.set_halign(gtk4::Align::Start);
    home_sub.add_css_class("brand-sub");
    hero.append(&home_sub);
    let home_failed = Label::new(None::<&str>);
    home_failed.set_halign(gtk4::Align::Start);
    home_failed.add_css_class("error");
    hero.append(&home_failed);
    let home_diag = Label::new(None::<&str>);
    home_diag.set_halign(gtk4::Align::Start);
    home_diag.set_wrap(true);
    hero.append(&home_diag);
    let home_exit = Label::new(None::<&str>);
    home_exit.set_halign(gtk4::Align::Start);
    hero.append(&home_exit);

    let actions = GtkBox::new(Orientation::Horizontal, 8);
    let check_exit = Button::with_label("Check exit IP");
    actions.append(&check_exit);
    let copy_diag = Button::with_label("Copy diagnostics");
    actions.append(&copy_diag);
    hero.append(&actions);
    {
        let state = Rc::clone(state);
        check_exit.connect_clicked(move |_| state.borrow().send(Command::CheckExit));
    }
    {
        let state = Rc::clone(state);
        copy_diag.connect_clicked(move |_| {
            let text = {
                let state = state.borrow();
                format!(
                    "ferrox diagnostics\nmode: {}\nsocks: {} ({})\nhttp: {} ({})\nmixed: {} ({})\nengine port: {}\nlane: {}\nengine: {}\nlast error: {}",
                    mode_label(state.settings.mode),
                    state.settings.local_socks_port,
                    on_off(state.settings.local_socks_enabled),
                    state.settings.local_http_port,
                    on_off(state.settings.local_http_enabled),
                    state.settings.local_mixed_port,
                    on_off(state.settings.local_mixed_enabled),
                    state.settings.engine_socks_port,
                    state.settings.lane.kind.label(),
                    state.engine_line,
                    state.failed_message,
                )
            };
            copy_text(&text);
        });
    }

    let home_rates = Label::new(Some("↑ 0 B/s   ↓ 0 B/s"));
    home_rates.add_css_class("metric-card");
    let home_uptime = Label::new(Some("Ready to connect"));
    home_uptime.add_css_class("metric-card");
    let metrics = GtkBox::new(Orientation::Horizontal, 10);
    metrics.append(&home_rates);
    metrics.append(&home_uptime);
    hero.append(&metrics);
    page.append(&hero);

    page.append(&section_title("Free lanes"));
    let lanes_row = GtkBox::new(Orientation::Horizontal, 8);
    for kind in [
        LaneKind::Warp,
        LaneKind::Opera,
        LaneKind::Psiphon,
        LaneKind::PsiphonCdn,
        LaneKind::Veepn,
        LaneKind::Foxy,
    ] {
        let button = Button::with_label(kind.label());
        button.add_css_class("pill");
        let state = Rc::clone(state);
        button.connect_clicked(move |_| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.quick_lane(kind);
            }
        });
        lanes_row.append(&button);
    }
    page.append(&lanes_row);

    page.append(&section_title("Recent activity"));
    let recent_list = ListBox::new();
    recent_list.set_selection_mode(SelectionMode::None);
    recent_list.add_css_class("recent");
    let scroll = ScrolledWindow::builder()
        .vexpand(true)
        .child(&recent_list)
        .build();
    page.append(&scroll);
    (
        page,
        HomeWidgets {
            header_status,
            header_engine,
            connect_btn,
            home_name,
            home_sub,
            home_failed,
            home_diag,
            home_exit,
            home_rates,
            home_uptime,
            recent_list,
        },
    )
}

struct ProfilesWidgets {
    list: ListBox,
    count: Label,
    search: SearchEntry,
    sort: ComboBoxText,
    import_text: TextView,
    import_path: Entry,
    config_status: Label,
}

#[allow(clippy::too_many_lines)]
fn profiles_page(state: &Shared, window: &ApplicationWindow) -> (GtkBox, ProfilesWidgets) {
    let page = page_box();
    let search = SearchEntry::new();
    search.set_placeholder_text(Some("Search profiles"));
    let sort = combo(&["Name", "Latency", "Protocol", "Recent"], 0);
    let add = Button::with_label("Add");
    let test_all = Button::with_label("Test all");
    let head = GtkBox::new(Orientation::Horizontal, 8);
    head.append(&search);
    head.append(&sort);
    head.append(&add);
    head.append(&test_all);
    page.append(&head);
    {
        let state = Rc::clone(state);
        let window = window.clone();
        add.connect_clicked(move |_| open_add_profile(&state, &window));
    }
    {
        let state = Rc::clone(state);
        search.connect_search_changed(move |entry| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.profile_search = entry.text().to_string();
                state.profiles_dirty = true;
            }
        });
    }
    {
        let state = Rc::clone(state);
        sort.connect_changed(move |combo| {
            if let Some(index) = combo.active() {
                let Ok(mut state) = state.try_borrow_mut() else {
                    return;
                };
                state.profile_sort = index as usize;
                state.profiles_dirty = true;
            }
        });
    }
    {
        let state = Rc::clone(state);
        test_all.connect_clicked(move |_| state.borrow().send(Command::TestLatency(Vec::new())));
    }
    let count = Label::new(Some("0 profile(s)"));
    count.set_halign(gtk4::Align::Start);
    page.append(&count);
    let list = ListBox::new();
    list.set_selection_mode(SelectionMode::None);
    let scroll = ScrolledWindow::builder().vexpand(true).child(&list).build();
    page.append(&scroll);
    page.append(&section_title("Import"));
    let import_text = TextView::new();
    import_text.set_top_margin(6);
    import_text.set_bottom_margin(6);
    let import_scroll = ScrolledWindow::builder()
        .min_content_height(70)
        .child(&import_text)
        .build();
    page.append(&import_scroll);
    let import_row = GtkBox::new(Orientation::Horizontal, 8);
    let import_text_btn = Button::with_label("Import text");
    let paste_btn = Button::with_label("Paste");
    let import_path = Entry::new();
    import_path.set_placeholder_text(Some("/path/to/file"));
    import_path.set_hexpand(true);
    let import_file_btn = Button::with_label("Import file");
    let validate_btn = Button::with_label("Validate");
    let launch_btn = Button::with_label("Launch config");
    import_row.append(&import_text_btn);
    import_row.append(&paste_btn);
    import_row.append(&import_path);
    import_row.append(&import_file_btn);
    import_row.append(&validate_btn);
    import_row.append(&launch_btn);
    page.append(&import_row);
    let config_status = Label::new(None::<&str>);
    config_status.set_halign(gtk4::Align::Start);
    page.append(&config_status);
    {
        let state = Rc::clone(state);
        let import_text = import_text.clone();
        import_text_btn.connect_clicked(move |_| {
            let text = buffer_text(&import_text);
            if !text.trim().is_empty() {
                state.borrow().send(Command::ImportText {
                    text,
                    subscription: None,
                });
                import_text.buffer().set_text("");
            }
        });
    }
    {
        let import_text = import_text.clone();
        paste_btn.connect_clicked(move |_| {
            let import_text = import_text.clone();
            paste_text_async(move |text| {
                if let Some(text) = text {
                    import_text.buffer().set_text(&text);
                }
            });
        });
    }
    {
        let state = Rc::clone(state);
        let import_path = import_path.clone();
        import_file_btn.connect_clicked(move |_| {
            let path = import_path.text().to_string();
            if !path.trim().is_empty() {
                state.borrow().send(Command::ImportFile { path });
            }
        });
    }
    {
        let state = Rc::clone(state);
        let import_text = import_text.clone();
        validate_btn.connect_clicked(move |_| {
            let text = buffer_text(&import_text);
            if !text.trim().is_empty() {
                state.borrow().send(Command::ValidateConfig {
                    text,
                    format: "auto".to_owned(),
                });
            }
        });
    }
    {
        let state = Rc::clone(state);
        let import_text = import_text.clone();
        launch_btn.connect_clicked(move |_| {
            let text = buffer_text(&import_text);
            if !text.trim().is_empty() {
                state.borrow().send(Command::ConnectRaw {
                    text,
                    format: "auto".to_owned(),
                });
            }
        });
    }
    (
        page,
        ProfilesWidgets {
            list,
            count,
            search,
            sort,
            import_text,
            import_path,
            config_status,
        },
    )
}

struct SubsWidgets {
    list: ListBox,
    url: Entry,
}

fn subscriptions_page(state: &Shared, _window: &ApplicationWindow) -> (GtkBox, SubsWidgets) {
    let page = page_box();
    let url = Entry::new();
    url.set_placeholder_text(Some("https://example.com/subscription"));
    url.set_hexpand(true);
    let add = Button::with_label("Subscribe");
    let update_all = Button::with_label("Update all");
    let head = GtkBox::new(Orientation::Horizontal, 8);
    head.append(&url);
    head.append(&add);
    head.append(&update_all);
    page.append(&head);
    {
        let state = Rc::clone(state);
        let url_for_add = url.clone();
        add.connect_clicked(move |_| {
            let text = url_for_add.text().to_string();
            if !text.trim().is_empty() {
                let sub_url = text.trim().to_owned();
                state
                    .borrow()
                    .send(Command::AddSubscription(Box::new(Subscription {
                        id: 0,
                        name: sub_url.clone(),
                        url: sub_url,
                        format: SubscriptionFormat::V2ray,
                        auto_update_minutes: 60,
                        enabled: true,
                        ..Subscription::default()
                    })));
                url_for_add.set_text("");
            }
        });
    }
    {
        let state = Rc::clone(state);
        update_all.connect_clicked(move |_| state.borrow().send(Command::UpdateAllSubscriptions));
    }
    let list = ListBox::new();
    list.set_selection_mode(SelectionMode::None);
    let scroll = ScrolledWindow::builder().vexpand(true).child(&list).build();
    page.append(&scroll);
    (page, SubsWidgets { list, url })
}

struct TrafficWidgets {
    totals: Label,
    rates: Label,
    up_area: DrawingArea,
    down_area: DrawingArea,
    conns: ListBox,
}

fn traffic_page(
    state: &Shared,
    _window: &ApplicationWindow,
    home: &HomeWidgets,
) -> (GtkBox, TrafficWidgets) {
    let _ = home;
    let page = page_box();
    let totals = Label::new(Some("0 B uploaded · 0 B downloaded · 0 connections"));
    totals.set_halign(gtk4::Align::Start);
    page.append(&totals);
    let rates = Label::new(Some("↑ 0 B/s   ↓ 0 B/s"));
    page.append(&rates);
    let up_area = DrawingArea::new();
    up_area.set_content_height(56);
    up_area.set_hexpand(true);
    {
        let state = Rc::clone(state);
        up_area.set_draw_func(move |_, cr, width, height| {
            draw_sparkline(
                cr,
                width,
                height,
                &state.borrow().up_history,
                (59, 130, 246),
            );
        });
    }
    let down_area = DrawingArea::new();
    down_area.set_content_height(56);
    down_area.set_hexpand(true);
    {
        let state = Rc::clone(state);
        down_area.set_draw_func(move |_, cr, width, height| {
            draw_sparkline(
                cr,
                width,
                height,
                &state.borrow().down_history,
                (22, 163, 74),
            );
        });
    }
    page.append(&section_title("Upload"));
    page.append(&up_area);
    page.append(&section_title("Download"));
    page.append(&down_area);
    let reset = Button::with_label("Reset stats");
    {
        let state = Rc::clone(state);
        reset.connect_clicked(move |_| state.borrow().send(Command::ResetStats));
    }
    page.append(&reset);
    page.append(&section_title("Connections"));
    let conns = ListBox::new();
    conns.set_selection_mode(SelectionMode::None);
    let scroll = ScrolledWindow::builder()
        .vexpand(true)
        .child(&conns)
        .build();
    page.append(&scroll);
    (
        page,
        TrafficWidgets {
            totals,
            rates,
            up_area,
            down_area,
            conns,
        },
    )
}

#[allow(clippy::cast_precision_loss)]
fn draw_sparkline(
    cr: &gtk4::cairo::Context,
    width: i32,
    height: i32,
    history: &VecDeque<u64>,
    rgb: (u8, u8, u8),
) {
    if history.len() < 2 || width <= 0 || height <= 0 {
        return;
    }
    let peak = history.iter().copied().max().unwrap_or(0).max(1) as f64;
    cr.set_source_rgb(
        f64::from(rgb.0) / 255.0,
        f64::from(rgb.1) / 255.0,
        f64::from(rgb.2) / 255.0,
    );
    cr.set_line_width(2.0);
    let step = f64::from(width) / (history.len() - 1) as f64;
    for (index, value) in history.iter().enumerate() {
        let x = index as f64 * step;
        let y = f64::from(height) - (*value as f64 / peak) * f64::from(height);
        if index == 0 {
            cr.move_to(x, y);
        } else {
            cr.line_to(x, y);
        }
    }
    let _ = cr.stroke().ok();
}

struct RoutingWidgets {
    list: ListBox,
    summary: Label,
    kind: ComboBoxText,
    value: Entry,
    action: ComboBoxText,
}

fn routing_page(state: &Shared, _window: &ApplicationWindow) -> (GtkBox, RoutingWidgets) {
    let page = page_box();
    let form = GtkBox::new(Orientation::Horizontal, 8);
    let kind = combo(&ROUTE_KINDS, 0);
    let value = Entry::new();
    value.set_placeholder_text(Some("example.com"));
    value.set_hexpand(true);
    let action = combo(&["Proxy", "Direct", "Block"], 0);
    let add = Button::with_label("Add rule");
    add.add_css_class("suggested-action");
    form.append(&kind);
    form.append(&value);
    form.append(&action);
    form.append(&add);
    page.append(&form);
    {
        let state = Rc::clone(state);
        let kind = kind.clone();
        let value = value.clone();
        let action = action.clone();
        add.connect_clicked(move |_| {
            let text = value.text().to_string();
            if text.trim().is_empty() {
                return;
            }
            let rule = RoutingRule::new(
                route_kind_from_index(kind.active().unwrap_or(0)),
                text.trim(),
                route_action_from_index(action.active().unwrap_or(0)),
            );
            let mut rules = state.borrow().settings.routing.clone();
            rules.push(rule);
            state.borrow().send_routing(rules);
            value.set_text("");
        });
    }
    let presets = GtkBox::new(Orientation::Horizontal, 8);
    presets.append(&Label::new(Some("Presets:")));
    for (label, kind, rule_value, action) in [
        (
            "Block ads",
            RouteKind::Geosite,
            "category-ads-all",
            RouteAction::Block,
        ),
        ("Private", RouteKind::GeoIp, "private", RouteAction::Direct),
        ("CN direct", RouteKind::Geosite, "cn", RouteAction::Direct),
    ] {
        let button = Button::with_label(label);
        let state = Rc::clone(state);
        button.connect_clicked(move |_| state.borrow().add_route(kind, rule_value, action));
        presets.append(&button);
    }
    page.append(&presets);
    let summary = Label::new(Some(""));
    summary.set_halign(gtk4::Align::Start);
    page.append(&summary);
    let list = ListBox::new();
    list.set_selection_mode(SelectionMode::None);
    let scroll = ScrolledWindow::builder().vexpand(true).child(&list).build();
    page.append(&scroll);
    (
        page,
        RoutingWidgets {
            list,
            summary,
            kind,
            value,
            action,
        },
    )
}

struct DnsWidgets {
    servers: Entry,
    doh: Entry,
    dot: Entry,
    fake: Switch,
    cache: Switch,
    split: Switch,
    tun_hijack: Switch,
    tun_hijack_address: Entry,
    strategy: ComboBoxText,
    parallel: Switch,
    disable_fallback: Switch,
    serve_stale: Switch,
    sys_hosts: Switch,
    hosts: Entry,
}

#[allow(clippy::too_many_lines)]
fn dns_page(state: &Shared, _window: &ApplicationWindow) -> (GtkBox, DnsWidgets) {
    let page = page_box();
    page.append(&section_title("Resolver"));
    let desc = Label::new(Some(
        "Plain, DNS-over-HTTPS, and DNS-over-TLS servers for tunnelled lookups.",
    ));
    desc.set_halign(gtk4::Align::Start);
    page.append(&desc);
    let servers = Entry::new();
    let doh = Entry::new();
    let dot = Entry::new();
    for (label_text, entry) in [
        ("DNS SERVERS", &servers),
        ("DOH SERVERS", &doh),
        ("DOT SERVERS", &dot),
    ] {
        let label = Label::new(Some(label_text));
        label.set_halign(gtk4::Align::Start);
        page.append(&label);
        page.append(entry);
    }
    let presets = GtkBox::new(Orientation::Horizontal, 8);
    presets.append(&Label::new(Some("Presets:")));
    for (label, preset_servers, preset_doh) in [
        (
            "Cloudflare",
            "1.1.1.1, 1.0.0.1",
            "https://cloudflare-dns.com/dns-query",
        ),
        ("Google", "8.8.8.8, 8.8.4.4", "https://dns.google/dns-query"),
        (
            "Quad9",
            "9.9.9.9, 149.112.112.112",
            "https://dns.quad9.net/dns-query",
        ),
        ("Clear", "", ""),
    ] {
        let button = Button::with_label(label);
        let servers = servers.clone();
        let doh = doh.clone();
        let dot = dot.clone();
        button.connect_clicked(move |_| {
            servers.set_text(preset_servers);
            doh.set_text(preset_doh);
            dot.set_text("");
        });
        presets.append(&button);
    }
    page.append(&presets);
    let fake = Switch::new();
    let cache = Switch::new();
    let split = Switch::new();
    let tun_hijack = Switch::new();
    let toggles = GtkBox::new(Orientation::Horizontal, 16);
    for (label_text, switch) in [
        ("Fake DNS", &fake),
        ("Cache", &cache),
        ("Split DNS", &split),
        ("TUN DNS hijack", &tun_hijack),
    ] {
        let cell = GtkBox::new(Orientation::Horizontal, 6);
        cell.append(&Label::new(Some(label_text)));
        cell.append(switch);
        toggles.append(&cell);
    }
    page.append(&toggles);
    let hijack_label = Label::new(Some("TUN HIJACK ADDRESS"));
    hijack_label.set_halign(gtk4::Align::Start);
    page.append(&hijack_label);
    let tun_hijack_address = Entry::new();
    tun_hijack_address.set_placeholder_text(Some("1.1.1.1"));
    page.append(&tun_hijack_address);
    tun_hijack_address.set_sensitive(tun_hijack.is_active());
    {
        let address = tun_hijack_address.clone();
        tun_hijack.connect_active_notify(move |switch| {
            address.set_sensitive(switch.is_active());
        });
    }
    page.append(&section_title("Resolver behaviour"));
    let strategy = combo(
        &["IPv4 + IPv6", "IPv4 only", "IPv6 only", "System resolver"],
        0,
    );
    page.append(&strategy);
    let parallel = Switch::new();
    let disable_fallback = Switch::new();
    let serve_stale = Switch::new();
    let sys_hosts = Switch::new();
    let behaviour = GtkBox::new(Orientation::Horizontal, 16);
    for (label_text, switch) in [
        ("Parallel queries", &parallel),
        ("Disable fallback", &disable_fallback),
        ("Serve stale cache", &serve_stale),
        ("Use system hosts", &sys_hosts),
    ] {
        let cell = GtkBox::new(Orientation::Horizontal, 6);
        cell.append(&Label::new(Some(label_text)));
        cell.append(switch);
        behaviour.append(&cell);
    }
    page.append(&behaviour);
    let hosts_label = Label::new(Some("HOST OVERRIDES (COMMA SEPARATED: ADDRESS NAME...)"));
    hosts_label.set_halign(gtk4::Align::Start);
    page.append(&hosts_label);
    let hosts = Entry::new();
    hosts.set_placeholder_text(Some("10.0.0.5 nas.local, 10.0.0.6 router.local"));
    page.append(&hosts);
    let save = Button::with_label("Save DNS");
    save.add_css_class("suggested-action");
    save.set_halign(gtk4::Align::Start);
    page.append(&save);
    {
        let state = Rc::clone(state);
        let servers = servers.clone();
        let doh = doh.clone();
        let dot = dot.clone();
        let fake = fake.clone();
        let cache = cache.clone();
        let split = split.clone();
        let tun_hijack = tun_hijack.clone();
        let tun_hijack_address = tun_hijack_address.clone();
        let strategy = strategy.clone();
        let parallel = parallel.clone();
        let disable_fallback = disable_fallback.clone();
        let serve_stale = serve_stale.clone();
        let sys_hosts = sys_hosts.clone();
        let hosts = hosts.clone();
        save.connect_clicked(move |_| {
            let Ok(mut state) = state.try_borrow_mut() else {
                return;
            };
            state.settings.dns.servers = split_list(&servers.text());
            state.settings.dns.doh_servers = split_list(&doh.text());
            state.settings.dns.dot_servers = split_list(&dot.text());
            state.settings.dns.fake_dns = fake.is_active();
            state.settings.dns.cache = cache.is_active();
            state.settings.dns.split = split.is_active();
            state.settings.dns.tun_dns_hijack = tun_hijack.is_active();
            state.settings.dns.tun_dns_hijack_address = tun_hijack_address.text().to_string();
            dns_strategy_from_index(strategy.active().unwrap_or(0))
                .clone_into(&mut state.settings.dns.strategy);
            state.settings.dns.parallel_query = parallel.is_active();
            state.settings.dns.disable_fallback = disable_fallback.is_active();
            state.settings.dns.serve_stale = serve_stale.is_active();
            state.settings.dns.use_system_hosts = sys_hosts.is_active();
            state.settings.dns.hosts = split_list(&hosts.text());
            state.send(Command::SetDns(state.settings.dns.clone()));
        });
    }
    (
        page,
        DnsWidgets {
            servers,
            doh,
            dot,
            fake,
            cache,
            split,
            tun_hijack,
            tun_hijack_address,
            strategy,
            parallel,
            disable_fallback,
            serve_stale,
            sys_hosts,
            hosts,
        },
    )
}

struct LogsWidgets {
    view: TextView,
    search: SearchEntry,
    level: ComboBoxText,
}

fn logs_page(state: &Shared, _window: &ApplicationWindow) -> (GtkBox, LogsWidgets) {
    let page = page_box();
    let search = SearchEntry::new();
    search.set_placeholder_text(Some("Search logs"));
    let level = combo(&["All", "Trace", "Debug", "Info", "Warn", "Error"], 0);
    let copy = Button::with_label("Copy");
    let clear = Button::with_label("Clear");
    let head = GtkBox::new(Orientation::Horizontal, 8);
    head.append(&search);
    head.append(&level);
    head.append(&copy);
    head.append(&clear);
    page.append(&head);
    {
        let state = Rc::clone(state);
        search.connect_search_changed(move |entry| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.log_search = entry.text().to_string();
                state.logs_dirty = true;
            }
        });
    }
    {
        let state = Rc::clone(state);
        level.connect_changed(move |combo| {
            if let Some(index) = combo.active() {
                let Ok(mut state) = state.try_borrow_mut() else {
                    return;
                };
                state.log_level = index as usize;
                state.logs_dirty = true;
            }
        });
    }
    {
        let state = Rc::clone(state);
        copy.connect_clicked(move |_| {
            let text = filtered_logs_text(&state.borrow());
            copy_text(&text);
        });
    }
    {
        let state = Rc::clone(state);
        clear.connect_clicked(move |_| state.borrow().send(Command::ClearLogs));
    }
    let view = TextView::new();
    view.set_editable(false);
    view.set_monospace(true);
    view.set_top_margin(6);
    view.set_bottom_margin(6);
    let scroll = ScrolledWindow::builder().vexpand(true).child(&view).build();
    page.append(&scroll);
    (
        page,
        LogsWidgets {
            view,
            search,
            level,
        },
    )
}

struct LanesWidgets {
    kind: ComboBoxText,
    region: Entry,
    regions: ComboBoxText,
    city: Entry,
    carrier: ComboBoxText,
    warp: ComboBoxText,
    udp: ComboBoxText,
    psiphon: Entry,
    chain: Switch,
    current: Label,
    foxy_email: Entry,
    foxy_password: Entry,
}

#[allow(clippy::too_many_lines)]
fn lanes_page(state: &Shared, _window: &ApplicationWindow) -> (GtkBox, LanesWidgets) {
    let page = page_box();
    page.append(&section_title("Connection lanes"));
    let desc = Label::new(Some(
        "Pick a free or account lane, tune its region, and chain WARP underneath it.",
    ));
    desc.set_halign(gtk4::Align::Start);
    desc.set_wrap(true);
    page.append(&desc);
    let kind_labels: Vec<&str> = LaneKind::ALL.iter().map(|kind| kind.label()).collect();
    let kind = combo(&kind_labels, 0);
    let kind_row = GtkBox::new(Orientation::Horizontal, 8);
    kind_row.append(&Label::new(Some("Lane")));
    kind_row.append(&kind);
    page.append(&kind_row);
    {
        let state = Rc::clone(state);
        kind.connect_changed(move |combo| {
            let kind = lane_kind_from_index(combo.active());
            let Ok(mut state) = state.try_borrow_mut() else {
                return;
            };
            if state.syncing {
                return;
            }
            state.settings.lane.kind = kind;
            if kind.needs_region() {
                state.send(Command::FetchLaneRegions(kind));
            }
        });
    }
    let region_row = GtkBox::new(Orientation::Horizontal, 8);
    let region = Entry::new();
    region.set_placeholder_text(Some("Region code"));
    let fetch = Button::with_label("Fetch regions");
    let regions = ComboBoxText::new();
    regions.append_text("Automatic");
    regions.set_active(Some(0));
    region_row.append(&Label::new(Some("Region")));
    region_row.append(&region);
    region_row.append(&fetch);
    region_row.append(&regions);
    page.append(&region_row);
    {
        let state = Rc::clone(state);
        fetch.connect_clicked(move |_| {
            let kind = state.borrow().settings.lane.kind;
            state.borrow().send(Command::FetchLaneRegions(kind));
        });
    }
    {
        let state = Rc::clone(state);
        let region = region.clone();
        regions.connect_changed(move |combo| {
            let Some(index) = combo.active() else { return };
            let Ok(mut state) = state.try_borrow_mut() else {
                return;
            };
            if index == 0 {
                state.settings.lane.region.clear();
                region.set_text("");
            } else if let Some(code) = state
                .lane_regions
                .get((index - 1) as usize)
                .map(|region_info| region_info.code.clone())
            {
                code.clone_into(&mut state.settings.lane.region);
                region.set_text(&code);
            }
        });
    }
    {
        let state = Rc::clone(state);
        region.connect_changed(move |entry| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.settings.lane.region = entry.text().to_string();
            }
        });
    }
    let city = Entry::new();
    city.set_placeholder_text(Some("City"));
    let city_row = GtkBox::new(Orientation::Horizontal, 8);
    city_row.append(&Label::new(Some("City")));
    city_row.append(&city);
    page.append(&city_row);
    {
        let state = Rc::clone(state);
        city.connect_changed(move |entry| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.settings.lane.city = entry.text().to_string();
            }
        });
    }
    let carrier = combo(&["auto", "h2", "h1", "h3"], 0);
    let warp = combo(
        &["auto", "wireguard", "masque", "gool", "gool-classic", "mim"],
        0,
    );
    let udp = combo(
        &[
            "Lane default",
            "direct",
            "block",
            "warp",
            "psiphon",
            "psiphon-cdn",
        ],
        0,
    );
    let options_row = GtkBox::new(Orientation::Horizontal, 12);
    for (label, widget) in [
        ("Carrier", &carrier),
        ("WARP mode", &warp),
        ("UDP via", &udp),
    ] {
        let cell = GtkBox::new(Orientation::Vertical, 4);
        cell.append(&Label::new(Some(label)));
        cell.append(widget);
        options_row.append(&cell);
    }
    page.append(&options_row);
    let psiphon = Entry::new();
    psiphon.set_placeholder_text(Some("auto / direct / cdn_fronting"));
    let psiphon_row = GtkBox::new(Orientation::Horizontal, 8);
    psiphon_row.append(&Label::new(Some("Psiphon protocol")));
    psiphon_row.append(&psiphon);
    page.append(&psiphon_row);
    {
        let state = Rc::clone(state);
        psiphon.connect_changed(move |entry| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.settings.lane.psiphon_protocol = entry.text().to_string();
            }
        });
    }
    {
        let state = Rc::clone(state);
        carrier.connect_changed(move |combo| {
            let index = combo.active().unwrap_or(0) as usize;
            if let Ok(mut state) = state.try_borrow_mut() {
                ["auto", "h2", "h1", "h3"][index.min(3)]
                    .clone_into(&mut state.settings.lane.carrier);
            }
        });
    }
    {
        let state = Rc::clone(state);
        warp.connect_changed(move |combo| {
            let index = combo.active().unwrap_or(0) as usize;
            if let Ok(mut state) = state.try_borrow_mut() {
                ["auto", "wireguard", "masque", "gool", "gool-classic", "mim"][index.min(5)]
                    .clone_into(&mut state.settings.lane.warp_mode);
            }
        });
    }
    {
        let state = Rc::clone(state);
        udp.connect_changed(move |combo| {
            let index = combo.active().unwrap_or(0) as usize;
            if let Ok(mut state) = state.try_borrow_mut() {
                ["", "direct", "block", "warp", "psiphon", "psiphon-cdn"][index.min(5)]
                    .clone_into(&mut state.settings.lane.udp_via);
            }
        });
    }
    let chain = Switch::new();
    let chain_row = GtkBox::new(Orientation::Horizontal, 8);
    chain_row.append(&Label::new(Some("Chain through WARP")));
    chain_row.append(&chain);
    page.append(&chain_row);
    {
        let state = Rc::clone(state);
        chain.connect_active_notify(move |sw| {
            if let Ok(mut state) = state.try_borrow_mut() {
                state.settings.lane.chain_warp = sw.is_active();
            }
        });
    }
    let current = Label::new(Some("Current: Profiles"));
    current.set_halign(gtk4::Align::Start);
    page.append(&current);
    let lane_buttons = GtkBox::new(Orientation::Horizontal, 8);
    let apply = Button::with_label("Apply lane");
    let quick = Button::with_label("Quick connect");
    quick.add_css_class("suggested-action");
    lane_buttons.append(&apply);
    lane_buttons.append(&quick);
    page.append(&lane_buttons);
    {
        let state = Rc::clone(state);
        apply.connect_clicked(move |_| {
            state.borrow().send(Command::SetLane(Box::new(
                state.borrow().settings.lane.clone(),
            )));
        });
    }
    {
        let state = Rc::clone(state);
        quick.connect_clicked(move |_| {
            state.borrow().send(Command::QuickConnectLane(Box::new(
                state.borrow().settings.lane.clone(),
            )));
        });
    }
    page.append(&section_title("Foxy account"));
    let foxy_email = Entry::new();
    foxy_email.set_placeholder_text(Some("you@example.com"));
    let foxy_password = Entry::new();
    foxy_password.set_placeholder_text(Some("password / link"));
    foxy_password.set_visibility(false);
    let foxy_row = GtkBox::new(Orientation::Horizontal, 8);
    foxy_row.append(&Label::new(Some("Email")));
    foxy_row.append(&foxy_email);
    foxy_row.append(&Label::new(Some("Password")));
    foxy_row.append(&foxy_password);
    page.append(&foxy_row);
    let foxy_buttons = GtkBox::new(Orientation::Horizontal, 8);
    let save_account = Button::with_label("Save account");
    let connect_account = Button::with_label("Connect");
    let use_link = Button::with_label("Use copied link");
    foxy_buttons.append(&save_account);
    foxy_buttons.append(&connect_account);
    foxy_buttons.append(&use_link);
    page.append(&foxy_buttons);
    {
        let state = Rc::clone(state);
        let email = foxy_email.clone();
        let password = foxy_password.clone();
        save_account.connect_clicked(move |_| {
            let account = FoxyAccount {
                email: email.text().to_string(),
                password: password.text().to_string(),
            };
            password.set_text("");
            state
                .borrow()
                .send(Command::SaveFoxyAccount(Box::new(account)));
        });
    }
    {
        let state = Rc::clone(state);
        let email = foxy_email.clone();
        let password = foxy_password.clone();
        connect_account.connect_clicked(move |_| {
            let account = FoxyAccount {
                email: email.text().to_string(),
                password: password.text().to_string(),
            };
            password.set_text("");
            state.borrow().send(Command::ConnectFoxy(Box::new(account)));
        });
    }
    {
        let state = Rc::clone(state);
        use_link.connect_clicked(move |_| {
            let state = Rc::clone(&state);
            paste_text_async(move |text| {
                if let Some(text) = text
                    && !text.trim().is_empty()
                {
                    state.borrow().send(Command::ConnectFoxyText(text));
                }
            });
        });
    }
    let note = Label::new(Some(
        "Profiles carries the selected subscription profile over its own protocol. WARP is the free Cloudflare tunnel; Opera runs its public browser proxy pool; Psiphon dials the free SSH/OSSH network directly, and Psiphon CDN front-loads the same network through a CDN front. A free lane listens on loopback only and never arms the system proxy; arm it from Home when you want the whole device.",
    ));
    note.set_wrap(true);
    note.set_halign(gtk4::Align::Start);
    page.append(&note);
    (
        page,
        LanesWidgets {
            kind,
            region,
            regions,
            city,
            carrier,
            warp,
            udp,
            psiphon,
            chain,
            current,
            foxy_email,
            foxy_password,
        },
    )
}

struct SettingsWidgets {
    mode_combo: ComboBoxText,
    socks_spin: SpinButton,
    http_spin: SpinButton,
    mixed_spin: SpinButton,
    engine_spin: SpinButton,
    socks_sw: Switch,
    http_sw: Switch,
    mixed_sw: Switch,
    allowlan_sw: Switch,
    proxy_user: Entry,
    proxy_pass: Entry,
    sysproxy_sw: Switch,
    tun_sw: Switch,
    tun_exclude: Entry,
    tun_mtu: SpinButton,
    tun_stack: ComboBoxText,
    engine_path: Entry,
    singbox_path: Entry,
    autostart_sw: Switch,
    startmin_sw: Switch,
    autoconnect_sw: Switch,
    autoreconnect_sw: Switch,
    language_combo: ComboBoxText,
    theme_combo: ComboBoxText,
    loglevel_combo: ComboBoxText,
    latency_url: Entry,
    update_url: Entry,
    autoupdate_spin: SpinButton,
    export_path: Entry,
    restore_path: Entry,
}

#[allow(clippy::too_many_lines)]
fn settings_page(state: &Shared, _window: &ApplicationWindow) -> (GtkBox, SettingsWidgets) {
    let page = page_box();
    page.append(&section_title("Connection"));
    let mode_combo = combo(&["System proxy", "TUN", "Manual"], 0);
    let mode_row = GtkBox::new(Orientation::Horizontal, 8);
    mode_row.append(&Label::new(Some("Mode")));
    mode_row.append(&mode_combo);
    page.append(&mode_row);
    {
        let state = Rc::clone(state);
        mode_combo.connect_changed(move |combo| {
            let Ok(state) = state.try_borrow_mut() else {
                return;
            };
            if state.syncing {
                return;
            }
            state.send(Command::SetMode(mode_from_index(combo.active())));
        });
    }
    let ports_row = GtkBox::new(Orientation::Horizontal, 12);
    let socks_spin = spin(0, 65535, 10808);
    let http_spin = spin(0, 65535, 10809);
    let mixed_spin = spin(0, 65535, 10810);
    let engine_spin = spin(0, 65535, 0);
    for (label, widget) in [
        ("SOCKS port", &socks_spin),
        ("HTTP port", &http_spin),
        ("Mixed port", &mixed_spin),
        ("Engine port (0 = auto)", &engine_spin),
    ] {
        let cell = GtkBox::new(Orientation::Vertical, 4);
        cell.append(&Label::new(Some(label)));
        cell.append(widget);
        ports_row.append(&cell);
    }
    page.append(&ports_row);
    let (socks_sw_row, socks_sw) = labeled_switch("SOCKS listener");
    let (http_sw_row, http_sw) = labeled_switch("HTTP listener");
    let (mixed_sw_row, mixed_sw) = labeled_switch("Mixed listener");
    let (allowlan_sw_row, allowlan_sw) = labeled_switch("Allow LAN");
    let listeners_row = GtkBox::new(Orientation::Horizontal, 16);
    for row in [&socks_sw_row, &http_sw_row, &mixed_sw_row, &allowlan_sw_row] {
        listeners_row.append(row);
    }
    page.append(&listeners_row);
    let proxy_user = Entry::new();
    proxy_user.set_placeholder_text(Some("LAN username"));
    let proxy_pass = Entry::new();
    proxy_pass.set_placeholder_text(Some("LAN password"));
    proxy_pass.set_visibility(false);
    let proxy_row = GtkBox::new(Orientation::Horizontal, 8);
    proxy_row.append(&proxy_user);
    proxy_row.append(&proxy_pass);
    page.append(&proxy_row);
    let (sysproxy_sw_row, sysproxy_sw) = labeled_switch("System proxy");
    let (tun_sw_row, tun_sw) = labeled_switch("TUN mode");
    let toggles = GtkBox::new(Orientation::Horizontal, 16);
    toggles.append(&sysproxy_sw_row);
    toggles.append(&tun_sw_row);
    page.append(&toggles);
    {
        let state = Rc::clone(state);
        sysproxy_sw.connect_active_notify(move |sw| {
            let Ok(state) = state.try_borrow_mut() else {
                return;
            };
            if !state.syncing {
                state.send(Command::SetSystemProxy(sw.is_active()));
            }
        });
    }
    {
        let state = Rc::clone(state);
        tun_sw.connect_active_notify(move |sw| {
            let Ok(state) = state.try_borrow_mut() else {
                return;
            };
            if !state.syncing {
                state.send(Command::SetTun(sw.is_active()));
            }
        });
    }
    page.append(&section_title("Tunnel"));
    let tun_exclude = Entry::new();
    tun_exclude.set_placeholder_text(Some("TUN bypass CIDR — 192.168.0.0/16, 10.0.0.0/8"));
    let tun_row = GtkBox::new(Orientation::Horizontal, 8);
    tun_row.append(&Label::new(Some("Bypass")));
    tun_row.append(&tun_exclude);
    let tun_mtu = spin(0, 65535, 0);
    tun_row.append(&Label::new(Some("MTU (0 = auto)")));
    tun_row.append(&tun_mtu);
    let tun_stack = combo(
        &["gvisor (userspace)", "mixed (hybrid)", "system (kernel)"],
        0,
    );
    tun_row.append(&Label::new(Some("Stack")));
    tun_row.append(&tun_stack);
    page.append(&tun_row);
    page.append(&section_title("Runtime"));
    let engine_path = Entry::new();
    engine_path.set_placeholder_text(Some("Engine path — auto-detected if empty"));
    let singbox_path = Entry::new();
    singbox_path.set_placeholder_text(Some("Sing-box path (optional)"));
    let paths_row = GtkBox::new(Orientation::Horizontal, 8);
    paths_row.append(&Label::new(Some("Engine")));
    paths_row.append(&engine_path);
    paths_row.append(&Label::new(Some("Sing-box")));
    paths_row.append(&singbox_path);
    page.append(&paths_row);
    page.append(&section_title("Startup & misc"));
    let (autostart_sw_row, autostart_sw) = labeled_switch("Launch at login");
    let (startmin_sw_row, startmin_sw) = labeled_switch("Start minimized");
    let (autoconnect_sw_row, autoconnect_sw) = labeled_switch("Connect on launch");
    let (autoreconnect_sw_row, autoreconnect_sw) = labeled_switch("Reconnect automatically");
    let startup_row = GtkBox::new(Orientation::Horizontal, 16);
    for row in [
        &autostart_sw_row,
        &startmin_sw_row,
        &autoconnect_sw_row,
        &autoreconnect_sw_row,
    ] {
        startup_row.append(row);
    }
    page.append(&startup_row);
    let language_combo = ComboBoxText::new();
    for language in Language::ALL {
        language_combo.append_text(language.label());
    }
    language_combo.set_active(Some(0));
    let theme_combo = combo(&["System", "Light", "Dark"], 0);
    let loglevel_combo = combo(&["error", "warn", "info", "debug", "trace"], 2);
    let prefs_row = GtkBox::new(Orientation::Horizontal, 12);
    for (label, widget) in [
        ("Language", &language_combo),
        ("Theme", &theme_combo),
        ("Log level", &loglevel_combo),
    ] {
        let cell = GtkBox::new(Orientation::Vertical, 4);
        cell.append(&Label::new(Some(label)));
        cell.append(widget);
        prefs_row.append(&cell);
    }
    page.append(&prefs_row);
    {
        let state = Rc::clone(state);
        language_combo.connect_changed(move |combo| {
            let Ok(state) = state.try_borrow_mut() else {
                return;
            };
            if !state.syncing {
                state.send(Command::SetLanguage(language_from_index(combo.active())));
            }
        });
    }
    {
        let state = Rc::clone(state);
        theme_combo.connect_changed(move |combo| {
            let Ok(state) = state.try_borrow_mut() else {
                return;
            };
            if state.syncing {
                return;
            }
            let theme = theme_from_index(combo.active());
            apply_theme(&state, theme);
            state.send(Command::SetTheme(theme));
        });
    }
    let latency_url = Entry::new();
    latency_url.set_placeholder_text(Some("http://www.gstatic.com/generate_204"));
    let update_url = Entry::new();
    update_url.set_placeholder_text(Some("Update manifest URL"));
    let autoupdate_spin = spin(0, 10080, 0);
    let urls_row = GtkBox::new(Orientation::Horizontal, 8);
    urls_row.append(&Label::new(Some("Latency URL")));
    urls_row.append(&latency_url);
    urls_row.append(&Label::new(Some("Update URL")));
    urls_row.append(&update_url);
    urls_row.append(&Label::new(Some("Auto-update (min)")));
    urls_row.append(&autoupdate_spin);
    page.append(&urls_row);
    let buttons = GtkBox::new(Orientation::Horizontal, 8);
    let save = Button::with_label("Save settings");
    save.add_css_class("suggested-action");
    let check_updates = Button::with_label("Check updates");
    let gen_uuid = Button::with_label("Generate UUID");
    let gen_wg = Button::with_label("Generate WG keys");
    buttons.append(&save);
    buttons.append(&check_updates);
    buttons.append(&gen_uuid);
    buttons.append(&gen_wg);
    page.append(&buttons);
    {
        let state = Rc::clone(state);
        check_updates.connect_clicked(move |_| state.borrow().send(Command::CheckUpdate));
    }
    {
        let state = Rc::clone(state);
        gen_uuid.connect_clicked(move |_| state.borrow().send(Command::GenerateUuid));
    }
    {
        let state = Rc::clone(state);
        gen_wg.connect_clicked(move |_| state.borrow().send(Command::GenerateWgKeys));
    }
    let restore_path = Entry::new();
    restore_path.set_placeholder_text(Some("Restore: /path/to/backup.json"));
    restore_path.set_hexpand(true);
    let export_path = Entry::new();
    export_path.set_placeholder_text(Some("Export: /path/to/profiles.txt"));
    export_path.set_hexpand(true);
    let files_row = GtkBox::new(Orientation::Horizontal, 8);
    let restore_btn = Button::with_label("Restore");
    let backup_btn = Button::with_label("Backup");
    let export_btn = Button::with_label("Export profiles");
    files_row.append(&restore_path);
    files_row.append(&restore_btn);
    files_row.append(&backup_btn);
    files_row.append(&export_path);
    files_row.append(&export_btn);
    page.append(&files_row);
    {
        let state = Rc::clone(state);
        let restore_path = restore_path.clone();
        restore_btn.connect_clicked(move |_| {
            let path = restore_path.text().to_string();
            if !path.trim().is_empty() {
                state.borrow().send(Command::Restore(path));
            }
        });
    }
    {
        let state = Rc::clone(state);
        backup_btn.connect_clicked(move |_| state.borrow().send(Command::Backup(String::new())));
    }
    {
        let state = Rc::clone(state);
        let export_path = export_path.clone();
        export_btn.connect_clicked(move |_| {
            let path = export_path.text().to_string();
            if !path.trim().is_empty() {
                state.borrow().send(Command::ExportProfiles(path));
            }
        });
    }
    {
        let state = Rc::clone(state);
        let save_widgets = SettingsWidgets {
            mode_combo: mode_combo.clone(),
            socks_spin: socks_spin.clone(),
            http_spin: http_spin.clone(),
            mixed_spin: mixed_spin.clone(),
            engine_spin: engine_spin.clone(),
            socks_sw: socks_sw.clone(),
            http_sw: http_sw.clone(),
            mixed_sw: mixed_sw.clone(),
            allowlan_sw: allowlan_sw.clone(),
            proxy_user: proxy_user.clone(),
            proxy_pass: proxy_pass.clone(),
            sysproxy_sw: sysproxy_sw.clone(),
            tun_sw: tun_sw.clone(),
            tun_exclude: tun_exclude.clone(),
            tun_mtu: tun_mtu.clone(),
            tun_stack: tun_stack.clone(),
            engine_path: engine_path.clone(),
            singbox_path: singbox_path.clone(),
            autostart_sw: autostart_sw.clone(),
            startmin_sw: startmin_sw.clone(),
            autoconnect_sw: autoconnect_sw.clone(),
            autoreconnect_sw: autoreconnect_sw.clone(),
            language_combo: language_combo.clone(),
            theme_combo: theme_combo.clone(),
            loglevel_combo: loglevel_combo.clone(),
            latency_url: latency_url.clone(),
            update_url: update_url.clone(),
            autoupdate_spin: autoupdate_spin.clone(),
            export_path: export_path.clone(),
            restore_path: restore_path.clone(),
        };
        save.connect_clicked(move |_| {
            let Ok(mut state) = state.try_borrow_mut() else {
                return;
            };
            read_settings_widgets(&save_widgets, &mut state.settings);
            state.send(Command::UpdateSettings(Box::new(state.settings.clone())));
        });
    }
    (
        page,
        SettingsWidgets {
            mode_combo,
            socks_spin,
            http_spin,
            mixed_spin,
            engine_spin,
            socks_sw,
            http_sw,
            mixed_sw,
            allowlan_sw,
            proxy_user,
            proxy_pass,
            sysproxy_sw,
            tun_sw,
            tun_exclude,
            tun_mtu,
            tun_stack,
            engine_path,
            singbox_path,
            autostart_sw,
            startmin_sw,
            autoconnect_sw,
            autoreconnect_sw,
            language_combo,
            theme_combo,
            loglevel_combo,
            latency_url,
            update_url,
            autoupdate_spin,
            export_path,
            restore_path,
        },
    )
}

fn labeled_switch(title: &str) -> (GtkBox, Switch) {
    let row = GtkBox::new(Orientation::Horizontal, 6);
    row.append(&Label::new(Some(title)));
    let switch = Switch::new();
    row.append(&switch);
    (row, switch)
}

fn spin_value(spin: &SpinButton) -> u16 {
    u16::try_from(spin.value() as i32).unwrap_or(0)
}

fn read_settings_widgets(w: &SettingsWidgets, settings: &mut Settings) {
    settings.local_socks_port = spin_value(&w.socks_spin);
    settings.local_http_port = spin_value(&w.http_spin);
    settings.local_mixed_port = spin_value(&w.mixed_spin);
    settings.engine_socks_port = spin_value(&w.engine_spin);
    settings.local_socks_enabled = w.socks_sw.is_active();
    settings.local_http_enabled = w.http_sw.is_active();
    settings.local_mixed_enabled = w.mixed_sw.is_active();
    settings.allow_lan = w.allowlan_sw.is_active();
    settings.proxy_username = w.proxy_user.text().to_string();
    settings.proxy_password = w.proxy_pass.text().to_string();
    settings.tun_exclude = split_list(&w.tun_exclude.text());
    settings.tun_mtu = spin_value(&w.tun_mtu);
    settings.tun_stack = tun_stack_from_index(w.tun_stack.active().unwrap_or(0));
    let engine = w.engine_path.text().to_string();
    settings.engine_path = if engine.trim().is_empty() {
        None
    } else {
        Some(engine.trim().to_owned())
    };
    let singbox = w.singbox_path.text().to_string();
    settings.singbox_path = if singbox.trim().is_empty() {
        None
    } else {
        Some(singbox.trim().to_owned())
    };
    settings.autostart = w.autostart_sw.is_active();
    settings.start_minimized = w.startmin_sw.is_active();
    settings.auto_connect = w.autoconnect_sw.is_active();
    settings.auto_reconnect = w.autoreconnect_sw.is_active();
    settings.log_level = log_level_from_index(w.loglevel_combo.active());
    settings.latency_url = w.latency_url.text().to_string();
    settings.update_url = w.update_url.text().to_string();
    settings.auto_update_minutes = u32::try_from(w.autoupdate_spin.value() as i32).unwrap_or(0);
}

fn populate_settings(w: &Widgets, settings: &Settings) {
    w.mode_combo.set_active(Some(mode_index(settings.mode)));
    w.socks_spin.set_value(f64::from(settings.local_socks_port));
    w.http_spin.set_value(f64::from(settings.local_http_port));
    w.mixed_spin.set_value(f64::from(settings.local_mixed_port));
    w.engine_spin
        .set_value(f64::from(settings.engine_socks_port));
    w.socks_sw.set_active(settings.local_socks_enabled);
    w.http_sw.set_active(settings.local_http_enabled);
    w.mixed_sw.set_active(settings.local_mixed_enabled);
    w.allowlan_sw.set_active(settings.allow_lan);
    w.proxy_user.set_text(&settings.proxy_username);
    w.proxy_pass.set_text(&settings.proxy_password);
    w.sysproxy_sw.set_active(settings.system_proxy);
    w.tun_sw.set_active(settings.tun);
    w.tun_exclude.set_text(&settings.tun_exclude.join(", "));
    w.tun_mtu.set_value(f64::from(settings.tun_mtu));
    w.tun_stack
        .set_active(Some(tun_stack_index(&settings.tun_stack)));
    w.engine_path
        .set_text(settings.engine_path.as_deref().unwrap_or(""));
    w.singbox_path
        .set_text(settings.singbox_path.as_deref().unwrap_or(""));
    w.autostart_sw.set_active(settings.autostart);
    w.startmin_sw.set_active(settings.start_minimized);
    w.autoconnect_sw.set_active(settings.auto_connect);
    w.autoreconnect_sw.set_active(settings.auto_reconnect);
    w.language_combo
        .set_active(Some(language_index(settings.language)));
    w.theme_combo.set_active(Some(theme_index(settings.theme)));
    w.loglevel_combo
        .set_active(Some(log_level_index(settings.log_level)));
    w.latency_url.set_text(&settings.latency_url);
    w.update_url.set_text(&settings.update_url);
    w.autoupdate_spin
        .set_value(settings.auto_update_minutes as f64);
    w.dns_servers.set_text(&settings.dns.servers.join(", "));
    w.dns_doh.set_text(&settings.dns.doh_servers.join(", "));
    w.dns_dot.set_text(&settings.dns.dot_servers.join(", "));
    w.dns_fake.set_active(settings.dns.fake_dns);
    w.dns_cache.set_active(settings.dns.cache);
    w.dns_split.set_active(settings.dns.split);
    w.dns_tun_hijack.set_active(settings.dns.tun_dns_hijack);
    w.dns_tun_hijack_address
        .set_text(&settings.dns.tun_dns_hijack_address);
    w.dns_tun_hijack_address
        .set_sensitive(settings.dns.tun_dns_hijack);
    w.dns_strategy
        .set_active(Some(dns_strategy_index(&settings.dns.strategy)));
    w.dns_parallel.set_active(settings.dns.parallel_query);
    w.dns_disable_fallback
        .set_active(settings.dns.disable_fallback);
    w.dns_serve_stale.set_active(settings.dns.serve_stale);
    w.dns_sys_hosts.set_active(settings.dns.use_system_hosts);
    w.dns_hosts.set_text(&settings.dns.hosts.join(", "));
    w.lanes_kind
        .set_active(Some(lane_kind_index(settings.lane.kind)));
    w.lanes_region.set_text(&settings.lane.region);
    w.lanes_city.set_text(&settings.lane.city);
    w.lanes_carrier
        .set_active(Some(lane_carrier_index(&settings.lane.carrier)));
    w.lanes_warp
        .set_active(Some(lane_warp_mode_index(&settings.lane.warp_mode)));
    w.lanes_udp
        .set_active(Some(lane_udp_index(&settings.lane.udp_via)));
    w.lanes_psiphon.set_text(&settings.lane.psiphon_protocol);
    w.lanes_chain.set_active(settings.lane.chain_warp);
    w.lanes_current
        .set_text(&format!("Current: {}", settings.lane.kind.label()));
}

#[allow(clippy::too_many_lines)]
fn refresh_widgets(shared: &Shared, widgets: &Rc<Widgets>) {
    let mut state = shared.borrow_mut();
    if state.settings_dirty {
        state.syncing = true;
        populate_settings(widgets, &state.settings.clone());
        state.syncing = false;
        state.settings_dirty = false;
        apply_theme(&state, state.settings.theme);
    }
    if state.home_dirty {
        let (status_text, status_class) = match &state.state {
            ConnectionState::Connected => ("● Connected", "success"),
            ConnectionState::Connecting => ("● Connecting…", "warning"),
            ConnectionState::Disconnecting => ("● Disconnecting…", "warning"),
            ConnectionState::Failed(_) => ("● Failed", "error"),
            ConnectionState::Disconnected => ("● Disconnected", "dim-label"),
        };
        for class in ["success", "warning", "error", "dim-label"] {
            widgets.header_status.remove_css_class(class);
        }
        widgets.header_status.add_css_class(status_class);
        widgets.header_status.set_text(status_text);
        widgets.header_engine.set_text(&state.engine_line);
        let heading = if state.settings.lane.kind.is_off() {
            state
                .selected_profile()
                .map_or_else(|| "No profile selected".to_owned(), |p| p.name.clone())
        } else {
            state.settings.lane.kind.label().to_owned()
        };
        widgets.home_name.set_text(&heading);
        let mode = mode_label(state.settings.mode);
        let subline = if state.settings.lane.kind.is_off() {
            state.selected_profile().map_or_else(
                || "Import a profile or pick a free lane to begin.".to_owned(),
                |p| {
                    format!(
                        "{mode} · {} · {}",
                        p.endpoint(),
                        format_latency(p.latency_ms)
                    )
                },
            )
        } else if state.settings.lane.chain_warp {
            format!("{mode} · Chained through WARP")
        } else {
            format!("{mode} · Direct lane")
        };
        widgets.home_sub.set_text(&subline);
        widgets.home_failed.set_text(&state.failed_message);
        widgets.home_diag.set_text(&state.diagnostics);
        let exit_text = if state.exit_info.is_empty() {
            String::new()
        } else {
            format!("Exit {}", state.exit_info)
        };
        widgets.home_exit.set_text(&exit_text);
        let action_label = if state.state.is_connected() || state.state.is_busy() {
            "Disconnect"
        } else {
            "Connect"
        };
        widgets.connect_btn.set_label(action_label);
        widgets.header_connect.set_label(action_label);
        let can_connect = state.state.is_connected()
            || state.state.is_busy()
            || !state.settings.lane.kind.is_off()
            || state.selected_profile().is_some();
        widgets.connect_btn.set_sensitive(can_connect);
        widgets.header_connect.set_sensitive(can_connect);
        rebuild_recent(&state, widgets);
        state.home_dirty = false;
    }
    let profiles_dirty = std::mem::take(&mut state.profiles_dirty);
    let subs_dirty = std::mem::take(&mut state.subs_dirty);
    let routing_dirty = std::mem::take(&mut state.routing_dirty);
    if state.traffic_dirty {
        widgets.traffic_totals.set_text(&format!(
            "{} uploaded · {} downloaded · {} connections",
            format_bytes(state.stats.up_bytes),
            format_bytes(state.stats.down_bytes),
            state.stats.total_connections
        ));
        widgets.traffic_rates.set_text(&format!(
            "↑ {}   ↓ {}      {} active / {} total",
            format_speed(state.stats.up_speed),
            format_speed(state.stats.down_speed),
            state.stats.active_connections,
            state.stats.total_connections
        ));
        widgets.home_rates.set_text(&format!(
            "↑ {}   ↓ {}      {} active / {} total",
            format_speed(state.stats.up_speed),
            format_speed(state.stats.down_speed),
            state.stats.active_connections,
            state.stats.total_connections
        ));
        let uptime_text = if state.stats.started_ms == 0 {
            "Ready to connect".to_owned()
        } else {
            format!(
                "Session uptime {}",
                format_duration(
                    ferrox_client::model::now_ms().saturating_sub(state.stats.started_ms)
                )
            )
        };
        widgets.home_uptime.set_text(&uptime_text);
        widgets.up_area.queue_draw();
        widgets.down_area.queue_draw();
        if state.traffic_visible {
            let signature = (
                state.stats.connections.len(),
                state.stats.up_bytes,
                state.stats.down_bytes,
                state.stats.total_connections,
                ferrox_client::model::now_ms() / 1_000,
            );
            if state.connections_sig != Some(signature) {
                state.connections_sig = Some(signature);
                rebuild_connections(&state, widgets);
            }
        }
        state.traffic_dirty = false;
    }
    if state.logs_dirty && state.last_rebuild.elapsed() > Duration::from_millis(500) {
        state.last_rebuild = Instant::now();
        rebuild_logs(&state, widgets);
        rebuild_recent(&state, widgets);
        state.logs_dirty = false;
    }
    drop(state);
    if profiles_dirty {
        rebuild_profiles(shared, widgets);
    }
    if subs_dirty {
        rebuild_subscriptions(shared, widgets);
    }
    if routing_dirty {
        rebuild_routing(shared, widgets);
    }
}

fn clear_list(list: &ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

fn rebuild_recent(state: &GuiState, widgets: &Widgets) {
    clear_list(&widgets.recent_list);
    for entry in state.logs.iter().rev().take(6) {
        let row = ListBoxRow::new();
        let label = Label::new(Some(&format_log(entry)));
        label.set_halign(gtk4::Align::Start);
        label.add_css_class("monospace");
        row.set_child(Some(&label));
        widgets.recent_list.append(&row);
    }
}

#[allow(clippy::too_many_lines)]
fn rebuild_profiles(shared: &Shared, widgets: &Rc<Widgets>) {
    clear_list(&widgets.profiles_list);
    let (visible, count_text, selected_id) = {
        let state = shared.borrow();
        let favorites = state
            .profiles
            .iter()
            .filter(|pr| pr.enabled && pr.favorite)
            .count();
        (
            state.visible_profiles(),
            format!(
                "{} profile(s) · {} favorite(s) · {} shown",
                state.profiles.len(),
                favorites,
                state.visible_profiles().len()
            ),
            state.settings.selected_profile,
        )
    };
    widgets.profiles_count.set_text(&count_text);

    for profile in visible {
        let row_box = GtkBox::new(Orientation::Vertical, 4);
        let top = GtkBox::new(Orientation::Horizontal, 8);
        let star = Button::with_label(if profile.favorite {
            "\u{2605}"
        } else {
            "\u{2606}"
        });
        {
            let shared = Rc::clone(shared);
            let updated = profile.clone();
            star.connect_clicked(move |_| {
                let mut next = updated.clone();
                next.favorite = !next.favorite;
                shared.borrow().send(Command::UpdateProfile(Box::new(next)));
            });
        }
        top.append(&star);
        let name = Button::with_label(&profile.name);
        name.add_css_class("flat");
        if selected_id == Some(profile.id) {
            name.add_css_class("suggested-action");
        }
        {
            let shared = Rc::clone(shared);
            let id = profile.id;
            name.connect_clicked(move |_| shared.borrow().send(Command::SelectProfile(id)));
        }
        top.append(&name);
        top.append(&Label::new(Some(profile.protocol.label())));
        top.append(&Label::new(Some(&profile.endpoint())));
        top.append(&Label::new(Some(&format_latency(profile.latency_ms))));
        if !profile.enabled {
            top.append(&Label::new(Some("disabled")));
        }
        row_box.append(&top);
        let actions = GtkBox::new(Orientation::Horizontal, 6);
        let connect = Button::with_label("Connect");
        {
            let shared = Rc::clone(shared);
            let id = profile.id;
            connect.connect_clicked(move |_| {
                let state = shared.borrow();
                state.send(Command::SelectProfile(id));
                state.send(Command::Connect);
            });
        }
        actions.append(&connect);
        let test = Button::with_label("Test");
        {
            let shared = Rc::clone(shared);
            let id = profile.id;
            test.connect_clicked(move |_| shared.borrow().send(Command::TestLatency(vec![id])));
        }
        actions.append(&test);
        let copy_link = Button::with_label("Copy link");
        {
            let link = profile
                .link
                .clone()
                .or_else(|| profile.raw.clone())
                .unwrap_or_else(|| profile.endpoint());
            copy_link.connect_clicked(move |_| copy_text(&link));
        }
        actions.append(&copy_link);
        let qr = Button::with_label("QR");
        {
            let shared = Rc::clone(shared);
            let profile = profile.clone();
            let widgets = Rc::clone(widgets);
            qr.connect_clicked(move |_| {
                if let Some(parent) = widgets.window.upgrade() {
                    open_qr_window(&shared, &parent, &profile);
                }
            });
        }
        actions.append(&qr);
        let edit = Button::with_label("Edit");
        {
            let shared = Rc::clone(shared);
            let profile = profile.clone();
            let widgets = Rc::clone(widgets);
            edit.connect_clicked(move |_| {
                if let Some(parent) = widgets.window.upgrade() {
                    open_edit_profile(&shared, &parent, &profile);
                }
            });
        }
        actions.append(&edit);
        row_box.append(&actions);
        let row = ListBoxRow::new();
        row.set_child(Some(&row_box));
        widgets.profiles_list.append(&row);
    }
}

fn rebuild_subscriptions(shared: &Shared, widgets: &Rc<Widgets>) {
    clear_list(&widgets.subs_list);
    let subs = shared.borrow().subscriptions.clone();
    for sub in subs {
        let row_box = GtkBox::new(Orientation::Vertical, 4);
        let top = GtkBox::new(Orientation::Horizontal, 8);
        let toggle = Switch::new();
        toggle.set_active(sub.enabled);
        {
            let shared = Rc::clone(shared);
            let updated = sub.clone();
            toggle.connect_active_notify(move |sw| {
                let mut next = updated.clone();
                next.enabled = sw.is_active();
                shared
                    .borrow()
                    .send(Command::SaveSubscription(Box::new(next)));
            });
        }
        top.append(&toggle);
        top.append(&Label::new(Some(&sub.name)));
        top.append(&Label::new(Some(&format!("{:?}", sub.format))));
        row_box.append(&top);
        row_box.append(&Label::new(Some(&format!(
            "{} profiles · every {} min",
            sub.profile_count, sub.auto_update_minutes
        ))));
        let actions = GtkBox::new(Orientation::Horizontal, 6);
        let refresh = Button::with_label("Refresh");
        {
            let shared = Rc::clone(shared);
            let id = sub.id;
            refresh.connect_clicked(move |_| shared.borrow().send(Command::UpdateSubscription(id)));
        }
        actions.append(&refresh);
        let edit = Button::with_label("Edit");
        {
            let shared = Rc::clone(shared);
            let sub = sub.clone();
            let widgets = Rc::clone(widgets);
            edit.connect_clicked(move |_| {
                if let Some(parent) = widgets.window.upgrade() {
                    open_sub_edit(&shared, &parent, &sub);
                }
            });
        }
        actions.append(&edit);
        let delete = Button::with_label("Delete");
        {
            let shared = Rc::clone(shared);
            let id = sub.id;
            delete.connect_clicked(move |_| shared.borrow().send(Command::RemoveSubscription(id)));
        }
        actions.append(&delete);
        row_box.append(&actions);
        let row = ListBoxRow::new();
        row.set_child(Some(&row_box));
        widgets.subs_list.append(&row);
    }
}

fn rebuild_connections(state: &GuiState, widgets: &Widgets) {
    clear_list(&widgets.conns_list);
    for connection in state.stats.connections.iter().take(200) {
        let row = ListBoxRow::new();
        let label = Label::new(Some(&format!(
            "{}  {}  ↑ {}  ↓ {}",
            connection.target,
            format_duration(ferrox_client::model::now_ms().saturating_sub(connection.started_ms)),
            format_bytes(connection.up_bytes),
            format_bytes(connection.down_bytes)
        )));
        label.set_halign(gtk4::Align::Start);
        label.add_css_class("monospace");
        row.set_child(Some(&label));
        widgets.conns_list.append(&row);
    }
}

fn rebuild_routing(shared: &Shared, widgets: &Widgets) {
    clear_list(&widgets.routing_list);
    let (rules, summary) = {
        let state = shared.borrow();
        (
            state.settings.routing.clone(),
            format!(
                "{} rule(s) · {} enabled",
                state.settings.routing.len(),
                state.settings.routing.iter().filter(|r| r.enabled).count()
            ),
        )
    };
    widgets.routing_summary.set_text(&summary);
    for (index, rule) in rules.iter().enumerate() {
        let row_box = GtkBox::new(Orientation::Horizontal, 8);
        let toggle = Switch::new();
        toggle.set_active(rule.enabled);
        {
            let shared = Rc::clone(shared);
            let rules = rules.clone();
            toggle.connect_active_notify(move |sw| {
                let mut next = rules.clone();
                if let Some(target) = next.get_mut(index) {
                    target.enabled = sw.is_active();
                }
                shared.borrow().send_routing(next);
            });
        }
        row_box.append(&toggle);
        row_box.append(&Label::new(Some(route_kind_label(rule.kind))));
        let value = Label::new(Some(&rule.value));
        value.set_hexpand(true);
        row_box.append(&value);
        row_box.append(&Label::new(Some(route_action_label(rule.action))));
        let up = Button::with_label("\u{2191}");
        {
            let shared = Rc::clone(shared);
            let rules = rules.clone();
            up.connect_clicked(move |_| {
                if index == 0 {
                    return;
                }
                let mut next = rules.clone();
                next.swap(index, index - 1);
                shared.borrow().send_routing(next);
            });
        }
        row_box.append(&up);
        let down = Button::with_label("\u{2193}");
        {
            let shared = Rc::clone(shared);
            let rules = rules.clone();
            let len = rules.len();
            down.connect_clicked(move |_| {
                if index + 1 >= len {
                    return;
                }
                let mut next = rules.clone();
                next.swap(index, index + 1);
                shared.borrow().send_routing(next);
            });
        }
        row_box.append(&down);
        let delete = Button::with_label("\u{2715}");
        {
            let shared = Rc::clone(shared);
            let rules = rules.clone();
            delete.connect_clicked(move |_| {
                let mut next = rules.clone();
                if index < next.len() {
                    next.remove(index);
                }
                shared.borrow().send_routing(next);
            });
        }
        row_box.append(&delete);
        let row = ListBoxRow::new();
        row.set_child(Some(&row_box));
        widgets.routing_list.append(&row);
    }
}

fn rebuild_logs(state: &GuiState, widgets: &Widgets) {
    let text = filtered_logs_text(state);
    widgets.logs_view.buffer().set_text(&text);
}

fn filtered_logs_text(state: &GuiState) -> String {
    let min_rank = state.log_level.saturating_sub(1);
    let query = state.log_search.to_lowercase();
    state
        .logs
        .iter()
        .filter(|entry| log_rank(entry.level) >= min_rank)
        .map(format_log)
        .filter(|line| query.is_empty() || line.to_lowercase().contains(&query))
        .collect::<Vec<_>>()
        .join("\n")
}

fn log_line(level: LogLevel, source: &str, message: &str) -> LogEntry {
    LogEntry {
        at_ms: ferrox_client::model::now_ms(),
        level,
        source: source.to_owned(),
        message: message.to_owned(),
    }
}

fn level_label(level: ToastLevel) -> LogLevel {
    match level {
        ToastLevel::Info | ToastLevel::Success => LogLevel::Info,
        ToastLevel::Warning => LogLevel::Warn,
        ToastLevel::Error => LogLevel::Error,
    }
}

fn log_rank(level: LogLevel) -> usize {
    match level {
        LogLevel::Error => 4,
        LogLevel::Warn => 3,
        LogLevel::Info => 2,
        LogLevel::Debug => 1,
        LogLevel::Trace => 0,
    }
}

fn format_time(ms: u64) -> String {
    let seconds = ms / 1000;
    format!(
        "{:02}:{:02}:{:02}",
        (seconds / 3600) % 24,
        (seconds / 60) % 60,
        seconds % 60
    )
}

fn format_duration(ms: u64) -> String {
    let seconds = ms / 1000;
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m {}s", seconds / 60, seconds % 60)
    } else {
        format!("{}h {}m", seconds / 3600, (seconds / 60) % 60)
    }
}

fn format_log(entry: &LogEntry) -> String {
    format!(
        "{} {} {}: {}",
        format_time(entry.at_ms),
        entry.level.label(),
        entry.source,
        entry.message
    )
}

fn push_history(history: &mut VecDeque<u64>, value: u64) {
    if history.len() >= HISTORY_CAP {
        history.pop_front();
    }
    history.push_back(value);
}

fn mode_label(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::System => "System proxy",
        ProxyMode::Tun => "TUN",
        ProxyMode::Manual => "Manual",
    }
}

fn mode_from_index(index: Option<u32>) -> ProxyMode {
    match index {
        Some(1) => ProxyMode::Tun,
        Some(2) => ProxyMode::Manual,
        _ => ProxyMode::System,
    }
}

fn mode_index(mode: ProxyMode) -> u32 {
    match mode {
        ProxyMode::System => 0,
        ProxyMode::Tun => 1,
        ProxyMode::Manual => 2,
    }
}

fn theme_from_index(index: Option<u32>) -> Theme {
    match index {
        Some(1) => Theme::Light,
        Some(2) => Theme::Dark,
        _ => Theme::System,
    }
}

fn theme_index(theme: Theme) -> u32 {
    match theme {
        Theme::System => 0,
        Theme::Light => 1,
        Theme::Dark => 2,
    }
}

fn language_from_index(index: Option<u32>) -> Language {
    Language::ALL
        .get(usize::try_from(index.unwrap_or(0)).unwrap_or(0))
        .copied()
        .unwrap_or_default()
}

fn language_index(language: Language) -> u32 {
    u32::try_from(
        Language::ALL
            .iter()
            .position(|candidate| *candidate == language)
            .unwrap_or(0),
    )
    .unwrap_or(0)
}

fn log_level_from_index(index: Option<u32>) -> LogLevel {
    match index {
        Some(0) => LogLevel::Error,
        Some(1) => LogLevel::Warn,
        Some(3) => LogLevel::Debug,
        Some(4) => LogLevel::Trace,
        _ => LogLevel::Info,
    }
}

fn log_level_index(level: LogLevel) -> u32 {
    match level {
        LogLevel::Error => 0,
        LogLevel::Warn => 1,
        LogLevel::Info => 2,
        LogLevel::Debug => 3,
        LogLevel::Trace => 4,
    }
}

fn lane_kind_from_index(index: Option<u32>) -> LaneKind {
    LaneKind::ALL
        .get(usize::try_from(index.unwrap_or(0)).unwrap_or(0))
        .copied()
        .unwrap_or_default()
}

fn lane_kind_index(kind: LaneKind) -> u32 {
    u32::try_from(LaneKind::ALL.iter().position(|k| *k == kind).unwrap_or(0)).unwrap_or(0)
}

fn lane_carrier_index(carrier: &str) -> u32 {
    match carrier {
        "h2" => 1,
        "h1" => 2,
        "h3" => 3,
        _ => 0,
    }
}

fn lane_warp_mode_index(mode: &str) -> u32 {
    match mode {
        "wireguard" => 1,
        "masque" => 2,
        "gool" => 3,
        "gool-classic" => 4,
        "mim" => 5,
        _ => 0,
    }
}

fn lane_udp_index(via: &str) -> u32 {
    match via {
        "direct" => 1,
        "block" => 2,
        "warp" => 3,
        "psiphon" => 4,
        "psiphon-cdn" => 5,
        _ => 0,
    }
}

const ROUTE_KINDS: [&str; 15] = [
    "Domain",
    "Domain suffix",
    "Domain keyword",
    "IP CIDR",
    "GeoIP",
    "Geosite",
    "Port",
    "Process",
    "Network",
    "Domain regex",
    "Source IP",
    "Source port",
    "Inbound tag",
    "Protocol",
    "User",
];

fn route_kind_from_index(index: u32) -> RouteKind {
    match index {
        1 => RouteKind::DomainSuffix,
        2 => RouteKind::DomainKeyword,
        3 => RouteKind::Ip,
        4 => RouteKind::GeoIp,
        5 => RouteKind::Geosite,
        6 => RouteKind::Port,
        7 => RouteKind::Process,
        8 => RouteKind::Network,
        9 => RouteKind::DomainRegex,
        10 => RouteKind::SourceIp,
        11 => RouteKind::SourcePort,
        12 => RouteKind::InboundTag,
        13 => RouteKind::Protocol,
        14 => RouteKind::User,
        _ => RouteKind::Domain,
    }
}

fn route_kind_label(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::Domain => "Domain",
        RouteKind::DomainSuffix => "Domain suffix",
        RouteKind::DomainKeyword => "Domain keyword",
        RouteKind::DomainRegex => "Domain regex",
        RouteKind::Ip => "IP CIDR",
        RouteKind::GeoIp => "GeoIP",
        RouteKind::Geosite => "Geosite",
        RouteKind::Port => "Port",
        RouteKind::Process => "Process",
        RouteKind::Network => "Network",
        RouteKind::SourceIp => "Source IP",
        RouteKind::SourcePort => "Source port",
        RouteKind::InboundTag => "Inbound tag",
        RouteKind::Protocol => "Protocol",
        RouteKind::User => "User",
    }
}

fn dns_strategy_from_index(index: u32) -> &'static str {
    match index {
        1 => "UseIPv4",
        2 => "UseIPv6",
        3 => "UseSystem",
        _ => "UseIP",
    }
}

fn dns_strategy_index(value: &str) -> u32 {
    match value {
        "UseIPv4" => 1,
        "UseIPv6" => 2,
        "UseSystem" => 3,
        _ => 0,
    }
}

fn tun_stack_from_index(index: u32) -> String {
    match index {
        1 => "mixed",
        2 => "system",
        _ => "gvisor",
    }
    .to_owned()
}

fn tun_stack_index(value: &str) -> u32 {
    match value {
        "mixed" => 1,
        "system" => 2,
        _ => 0,
    }
}

fn route_action_from_index(index: u32) -> RouteAction {
    match index {
        1 => RouteAction::Direct,
        2 => RouteAction::Block,
        _ => RouteAction::Proxy,
    }
}

fn route_action_label(action: RouteAction) -> &'static str {
    match action {
        RouteAction::Proxy => "Proxy",
        RouteAction::Direct => "Direct",
        RouteAction::Block => "Block",
    }
}

fn split_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

fn on_off(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}

fn buffer_text(view: &TextView) -> String {
    let buffer = view.buffer();
    let (start, end) = buffer.bounds();
    buffer.text(&start, &end, true).to_string()
}

fn copy_text(text: &str) {
    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        let _ = clipboard.set_text(text.to_owned());
    }
}

fn paste_text() -> Option<String> {
    arboard::Clipboard::new()
        .ok()
        .and_then(|mut clipboard| clipboard.get_text().ok())
}

fn paste_text_async<F>(callback: F)
where
    F: FnOnce(Option<String>) + 'static,
{
    if let Some(text) = paste_text() {
        callback(Some(text));
    }
}

fn open_edit_profile(shared: &Shared, parent: &ApplicationWindow, profile: &Profile) {
    open_profile_dialog(shared, parent, Some(profile));
}

fn open_add_profile(shared: &Shared, parent: &ApplicationWindow) {
    open_profile_dialog(shared, parent, None);
}

fn labeled_row<W: IsA<gtk4::Widget>>(text: &str, widget: &W) -> GtkBox {
    let row = GtkBox::new(Orientation::Horizontal, 8);
    row.append(&Label::new(Some(text)));
    widget.set_hexpand(true);
    row.append(widget);
    row
}

fn error_dialog(parent: &Window, message: &str) {
    let window = Window::builder()
        .title("Profile")
        .modal(true)
        .transient_for(parent)
        .default_width(380)
        .build();
    let content = GtkBox::new(Orientation::Vertical, 10);
    content.set_margin_top(14);
    content.set_margin_bottom(14);
    content.set_margin_start(14);
    content.set_margin_end(14);
    content.append(&Label::new(Some(message)));
    let ok = Button::with_label("OK");
    let close = window.clone();
    ok.connect_clicked(move |_| close.close());
    content.append(&ok);
    window.set_child(Some(&content));
    window.present();
}

#[allow(clippy::too_many_lines)]
fn open_profile_dialog(shared: &Shared, parent: &ApplicationWindow, existing: Option<&Profile>) {
    let existing = existing.cloned();
    let fields = existing
        .as_ref()
        .and_then(|profile| profile.link.as_deref())
        .and_then(|link| decompose(link).ok());
    let default_protocol = existing
        .as_ref()
        .map_or(Protocol::Vless, |profile| profile.protocol);
    let protocol = fields
        .as_ref()
        .map_or(default_protocol, |fields| fields.protocol);
    let window = Window::builder()
        .title(if existing.is_some() {
            "Edit profile"
        } else {
            "Add profile"
        })
        .modal(true)
        .transient_for(parent)
        .default_width(460)
        .build();
    let content = GtkBox::new(Orientation::Vertical, 8);
    content.set_margin_top(14);
    content.set_margin_bottom(14);
    content.set_margin_start(14);
    content.set_margin_end(14);
    let name_entry = Entry::new();
    name_entry.set_text(
        existing
            .as_ref()
            .map_or("", |profile| profile.name.as_str()),
    );
    let labels: Vec<&str> = PROTOCOLS.iter().map(|protocol| protocol.label()).collect();
    let protocol_combo = combo(
        &labels,
        usize::try_from(protocol_index(protocol)).unwrap_or(0),
    );
    let address_entry = Entry::new();
    address_entry.set_text(&existing.as_ref().map_or_else(String::new, |profile| {
        if profile.address.is_empty() {
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.host.clone())
        } else {
            profile.address.clone()
        }
    }));
    address_entry.set_placeholder_text(Some("example.com"));
    let port_default = default_port(protocol);
    let port_value = existing.as_ref().map_or(port_default, |profile| {
        if profile.port == 0 {
            fields.as_ref().map_or(port_default, |fields| fields.port)
        } else {
            profile.port
        }
    });
    let port_spin = spin(0, 65535, port_value);
    {
        let port_spin = port_spin.clone();
        let previous = Rc::new(std::cell::Cell::new(protocol));
        protocol_combo.connect_changed(move |combo| {
            let next = protocol_at(combo.active().unwrap_or(0));
            let old = previous.replace(next);
            let current = spin_value(&port_spin);
            if current == 0 || current == default_port(old) {
                port_spin.set_value(f64::from(default_port(next)));
            }
        });
    }
    let userinfo_entry = Entry::new();
    userinfo_entry.set_text(
        &fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.userinfo.clone()),
    );
    userinfo_entry.set_placeholder_text(Some("uuid, password, method:password or PSK"));
    userinfo_entry.set_visibility(false);
    let sni_entry = Entry::new();
    sni_entry.set_text(
        &fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("sni").to_owned()),
    );
    let transport_entry = Entry::new();
    transport_entry.set_text(
        &fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("type").to_owned()),
    );
    transport_entry.set_placeholder_text(Some("ws, grpc, http, h2, kcp, quic"));
    let path_entry = Entry::new();
    path_entry.set_text(
        &fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("path").to_owned()),
    );
    path_entry.set_placeholder_text(Some("/ws"));
    let security_entry = Entry::new();
    security_entry.set_text(
        &fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("security").to_owned()),
    );
    security_entry.set_placeholder_text(Some("tls, reality, none"));
    // Tunnel protocols carry a raw outbound: prefill the generic fields from it (server name / network / data ciphers / auth digest for OpenVPN).
    let openvpn_form = if protocol == Protocol::OpenVpn {
        existing
            .as_ref()
            .and_then(|profile| profile.raw.as_deref())
            .and_then(ferrox_client::config::openvpn_form_from_raw)
    } else {
        None
    };
    let openconnect_form = if protocol == Protocol::OpenConnect {
        existing
            .as_ref()
            .and_then(|profile| profile.raw.as_deref())
            .and_then(ferrox_client::config::openconnect_form_from_raw)
    } else {
        None
    };
    let sstp_form = if protocol == Protocol::Sstp {
        existing
            .as_ref()
            .and_then(|profile| profile.raw.as_deref())
            .and_then(ferrox_client::config::sstp_form_from_raw)
    } else {
        None
    };
    let slipstream_form = if protocol == Protocol::Slipstream {
        existing
            .as_ref()
            .and_then(|profile| profile.raw.as_deref())
            .and_then(ferrox_client::config::slipstream_form_from_raw)
    } else {
        None
    };
    let ikev2_form = if protocol == Protocol::Ikev2 {
        existing
            .as_ref()
            .and_then(|profile| profile.raw.as_deref())
            .and_then(ferrox_client::config::ikev2_form_from_raw)
    } else {
        None
    };
    if let Some(form) = &openvpn_form {
        userinfo_entry.set_text(&ferrox_client::config::join_user_pass(
            &form.username,
            &form.password,
        ));
        sni_entry.set_text(&form.server_name);
        transport_entry.set_text(&form.network);
        path_entry.set_text(&form.data_ciphers);
        security_entry.set_text(&form.auth);
    }
    if let Some(form) = &openconnect_form {
        userinfo_entry.set_text(&ferrox_client::config::join_user_pass(
            &form.username,
            &form.password,
        ));
    }
    if let Some(form) = &sstp_form {
        address_entry.set_text(&form.server);
        port_spin.set_value(f64::from(form.port));
        userinfo_entry.set_text(&ferrox_client::config::join_user_pass(
            &form.username,
            &form.password,
        ));
        sni_entry.set_text(&form.server_name);
        transport_entry.set_text(&form.auth_methods);
        path_entry.set_text(&form.identity);
    }
    if let Some(form) = &ikev2_form {
        address_entry.set_text(&form.server);
        port_spin.set_value(f64::from(form.port));
        userinfo_entry.set_text(&ferrox_client::config::join_user_pass(
            &form.username,
            &form.password,
        ));
        transport_entry.set_text(&form.transport);
    }
    if let Some(form) = &slipstream_form {
        address_entry.set_text(&form.domain);
        port_spin.set_value(f64::from(form.port));
        transport_entry.set_text(&form.resolvers);
        path_entry.set_text(&form.encoding);
        security_entry.set_text(&form.congestion);
        sni_entry.set_text(&form.server_name);
    }
    let ssh_box = GtkBox::new(Orientation::Vertical, 8);
    let private_key_view = TextView::new();
    private_key_view.buffer().set_text(
        &fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("private_key").to_owned()),
    );
    private_key_view.set_wrap_mode(gtk4::WrapMode::Char);
    let private_key_scroll = ScrolledWindow::new();
    private_key_scroll.set_child(Some(&private_key_view));
    private_key_scroll.set_min_content_height(96);
    ssh_box.append(&labeled_row("Private key", &private_key_scroll));
    let private_key_path_entry = Entry::new();
    private_key_path_entry.set_text(&fields.as_ref().map_or_else(String::new, |fields| {
        fields.param("private_key_path").to_owned()
    }));
    private_key_path_entry.set_placeholder_text(Some("/path/to/id_ed25519"));
    ssh_box.append(&labeled_row("Key path", &private_key_path_entry));
    let host_key_entry = Entry::new();
    host_key_entry.set_text(
        &fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("host_key").to_owned()),
    );
    host_key_entry.set_placeholder_text(Some("SHA256:..."));
    ssh_box.append(&labeled_row("Pinned host key", &host_key_entry));
    let host_key_algorithms_entry = Entry::new();
    host_key_algorithms_entry.set_text(&fields.as_ref().map_or_else(String::new, |fields| {
        fields.param("host_key_algorithms").to_owned()
    }));
    ssh_box.append(&labeled_row(
        "Host key algorithms",
        &host_key_algorithms_entry,
    ));
    let client_version_entry = Entry::new();
    client_version_entry.set_text(&fields.as_ref().map_or_else(String::new, |fields| {
        fields.param("client_version").to_owned()
    }));
    ssh_box.append(&labeled_row("Client version", &client_version_entry));
    ssh_box.set_visible(protocol == Protocol::Ssh);
    let openvpn_box = GtkBox::new(Orientation::Vertical, 8);
    let ca_view = TextView::new();
    ca_view.buffer().set_text(
        &openvpn_form
            .as_ref()
            .map_or_else(String::new, |form| form.ca_cert.clone()),
    );
    ca_view.set_wrap_mode(gtk4::WrapMode::Char);
    let ca_scroll = ScrolledWindow::new();
    ca_scroll.set_child(Some(&ca_view));
    ca_scroll.set_min_content_height(96);
    openvpn_box.append(&labeled_row("CA certificate (PEM)", &ca_scroll));
    let auth_key_path_entry = Entry::new();
    auth_key_path_entry.set_text(
        &openvpn_form
            .as_ref()
            .map_or_else(String::new, |form| form.auth_key_path.clone()),
    );
    auth_key_path_entry.set_placeholder_text(Some("/path/to/tls-auth.key"));
    openvpn_box.append(&labeled_row("TLS-auth key path", &auth_key_path_entry));
    let auth_direction_entry = Entry::new();
    auth_direction_entry.set_text(
        &openvpn_form
            .as_ref()
            .map_or_else(String::new, |form| form.auth_direction.clone()),
    );
    auth_direction_entry.set_placeholder_text(Some("client / server"));
    openvpn_box.append(&labeled_row("TLS-auth direction", &auth_direction_entry));
    let auth_key_entry = Entry::new();
    auth_key_entry.set_text(
        &openvpn_form
            .as_ref()
            .map_or_else(String::new, |form| form.auth_key.clone()),
    );
    openvpn_box.append(&labeled_row("TLS-auth key (inline)", &auth_key_entry));
    openvpn_box.set_visible(protocol == Protocol::OpenVpn);
    let openconnect_box = GtkBox::new(Orientation::Vertical, 8);
    let auth_group_entry = Entry::new();
    auth_group_entry.set_text(
        &openconnect_form
            .as_ref()
            .map_or_else(String::new, |form| form.auth_group.clone()),
    );
    openconnect_box.append(&labeled_row("Auth group", &auth_group_entry));
    let cookie_entry = Entry::new();
    cookie_entry.set_text(
        &openconnect_form
            .as_ref()
            .map_or_else(String::new, |form| form.cookie.clone()),
    );
    cookie_entry.set_visibility(false);
    openconnect_box.append(&labeled_row("Cookie", &cookie_entry));
    openconnect_box.set_visible(protocol == Protocol::OpenConnect);
    let sstp_box = GtkBox::new(Orientation::Vertical, 8);
    let sstp_mtu = spin(0, 65_535, sstp_form.as_ref().map_or(0, |form| form.mtu));
    sstp_box.append(&labeled_row("SSTP MTU", &sstp_mtu));
    let sstp_mppe = Switch::new();
    sstp_mppe.set_active(sstp_form.as_ref().is_some_and(|form| form.mppe));
    sstp_box.append(&labeled_row("MPPE", &sstp_mppe));
    let sstp_insecure = Switch::new();
    sstp_insecure.set_active(sstp_form.as_ref().is_some_and(|form| form.insecure));
    sstp_box.append(&labeled_row("Allow insecure TLS", &sstp_insecure));
    let sstp_disable_sni = Switch::new();
    sstp_disable_sni.set_active(sstp_form.as_ref().is_some_and(|form| form.disable_sni));
    sstp_box.append(&labeled_row("Disable SNI", &sstp_disable_sni));
    let sstp_ca_view = TextView::new();
    sstp_ca_view.buffer().set_text(
        &sstp_form
            .as_ref()
            .map_or_else(String::new, |form| form.ca_cert.clone()),
    );
    sstp_ca_view.set_wrap_mode(gtk4::WrapMode::Char);
    let sstp_ca_scroll = ScrolledWindow::new();
    sstp_ca_scroll.set_child(Some(&sstp_ca_view));
    sstp_ca_scroll.set_min_content_height(72);
    sstp_box.append(&labeled_row(
        "CA certificate (PEM or path)",
        &sstp_ca_scroll,
    ));
    let sstp_client_cert_view = TextView::new();
    sstp_client_cert_view.buffer().set_text(
        &sstp_form
            .as_ref()
            .map_or_else(String::new, |form| form.client_cert.clone()),
    );
    sstp_client_cert_view.set_wrap_mode(gtk4::WrapMode::Char);
    let sstp_client_cert_scroll = ScrolledWindow::new();
    sstp_client_cert_scroll.set_child(Some(&sstp_client_cert_view));
    sstp_client_cert_scroll.set_min_content_height(64);
    sstp_box.append(&labeled_row(
        "Client certificate (EAP-TLS)",
        &sstp_client_cert_scroll,
    ));
    let sstp_client_key_view = TextView::new();
    sstp_client_key_view.buffer().set_text(
        &sstp_form
            .as_ref()
            .map_or_else(String::new, |form| form.client_key.clone()),
    );
    sstp_client_key_view.set_wrap_mode(gtk4::WrapMode::Char);
    let sstp_client_key_scroll = ScrolledWindow::new();
    sstp_client_key_scroll.set_child(Some(&sstp_client_key_view));
    sstp_client_key_scroll.set_min_content_height(64);
    sstp_box.append(&labeled_row("Client key", &sstp_client_key_scroll));
    let sstp_cert_pins_entry = Entry::new();
    sstp_cert_pins_entry.set_text(
        &sstp_form
            .as_ref()
            .map_or_else(String::new, |form| form.cert_pins.clone()),
    );
    sstp_box.append(&labeled_row(
        "Certificate SHA-256 pins",
        &sstp_cert_pins_entry,
    ));
    let sstp_spki_pins_entry = Entry::new();
    sstp_spki_pins_entry.set_text(
        &sstp_form
            .as_ref()
            .map_or_else(String::new, |form| form.spki_pins.clone()),
    );
    sstp_box.append(&labeled_row("SPKI SHA-256 pins", &sstp_spki_pins_entry));
    let sstp_alpn_entry = Entry::new();
    sstp_alpn_entry.set_text(
        &sstp_form
            .as_ref()
            .map_or_else(String::new, |form| form.alpn.clone()),
    );
    sstp_box.append(&labeled_row("ALPN", &sstp_alpn_entry));
    sstp_box.set_visible(protocol == Protocol::Sstp);
    let slipstream_box = GtkBox::new(Orientation::Vertical, 8);
    let slipstream_source_port = spin(
        0,
        65_535,
        slipstream_form.as_ref().map_or(0, |form| form.source_port),
    );
    slipstream_box.append(&labeled_row("Source port", &slipstream_source_port));
    let slipstream_multipath = Switch::new();
    slipstream_multipath.set_active(slipstream_form.as_ref().is_none_or(|form| form.multipath));
    slipstream_box.append(&labeled_row("Multipath", &slipstream_multipath));
    let slipstream_zero_rtt = Switch::new();
    slipstream_zero_rtt.set_active(slipstream_form.as_ref().is_none_or(|form| form.zero_rtt));
    slipstream_box.append(&labeled_row("0-RTT", &slipstream_zero_rtt));
    let slipstream_per_stream = Switch::new();
    slipstream_per_stream.set_active(
        slipstream_form
            .as_ref()
            .is_none_or(|form| form.per_stream_destinations),
    );
    slipstream_box.append(&labeled_row(
        "Per-stream destinations",
        &slipstream_per_stream,
    ));
    let slipstream_batch = Switch::new();
    slipstream_batch.set_active(slipstream_form.as_ref().is_some_and(|form| form.batch));
    slipstream_box.append(&labeled_row("Batch responses", &slipstream_batch));
    let slipstream_tcp_batch = Switch::new();
    slipstream_tcp_batch.set_active(slipstream_form.as_ref().is_some_and(|form| form.tcp_batch));
    slipstream_box.append(&labeled_row("Adaptive TCP batch", &slipstream_tcp_batch));
    let slipstream_ca_view = TextView::new();
    slipstream_ca_view.buffer().set_text(
        &slipstream_form
            .as_ref()
            .map_or_else(String::new, |form| form.ca_cert.clone()),
    );
    slipstream_ca_view.set_wrap_mode(gtk4::WrapMode::Char);
    let slipstream_ca_scroll = ScrolledWindow::new();
    slipstream_ca_scroll.set_child(Some(&slipstream_ca_view));
    slipstream_ca_scroll.set_min_content_height(72);
    slipstream_box.append(&labeled_row(
        "CA certificate (PEM or path)",
        &slipstream_ca_scroll,
    ));
    slipstream_box.set_visible(protocol == Protocol::Slipstream);
    let ikev2_box = GtkBox::new(Orientation::Vertical, 8);
    let ikev2_psk_entry = Entry::new();
    ikev2_psk_entry.set_visibility(false);
    ikev2_psk_entry.set_text(
        &ikev2_form
            .as_ref()
            .map_or_else(String::new, |form| form.pre_shared_key.clone()),
    );
    ikev2_box.append(&labeled_row(
        "Pre-shared key (or username:password above for EAP-MSCHAPv2)",
        &ikev2_psk_entry,
    ));
    let ikev2_local_id_entry = Entry::new();
    ikev2_local_id_entry.set_text(
        &ikev2_form
            .as_ref()
            .map_or_else(String::new, |form| form.local_id.clone()),
    );
    ikev2_box.append(&labeled_row("Local ID", &ikev2_local_id_entry));
    let ikev2_remote_id_entry = Entry::new();
    ikev2_remote_id_entry.set_text(
        &ikev2_form
            .as_ref()
            .map_or_else(String::new, |form| form.remote_id.clone()),
    );
    ikev2_box.append(&labeled_row("Remote ID", &ikev2_remote_id_entry));
    let ikev2_ca_view = TextView::new();
    ikev2_ca_view.buffer().set_text(
        &ikev2_form
            .as_ref()
            .map_or_else(String::new, |form| form.ca_cert.clone()),
    );
    ikev2_ca_view.set_wrap_mode(gtk4::WrapMode::Char);
    let ikev2_ca_scroll = ScrolledWindow::new();
    ikev2_ca_scroll.set_child(Some(&ikev2_ca_view));
    ikev2_ca_scroll.set_min_content_height(72);
    ikev2_box.append(&labeled_row(
        "Server CA certificate (PEM)",
        &ikev2_ca_scroll,
    ));
    let ikev2_client_cert_view = TextView::new();
    ikev2_client_cert_view.buffer().set_text(
        &ikev2_form
            .as_ref()
            .map_or_else(String::new, |form| form.client_cert.clone()),
    );
    ikev2_client_cert_view.set_wrap_mode(gtk4::WrapMode::Char);
    let ikev2_client_cert_scroll = ScrolledWindow::new();
    ikev2_client_cert_scroll.set_child(Some(&ikev2_client_cert_view));
    ikev2_client_cert_scroll.set_min_content_height(64);
    ikev2_box.append(&labeled_row(
        "Client certificate (PEM)",
        &ikev2_client_cert_scroll,
    ));
    let ikev2_client_key_view = TextView::new();
    ikev2_client_key_view.buffer().set_text(
        &ikev2_form
            .as_ref()
            .map_or_else(String::new, |form| form.client_key.clone()),
    );
    ikev2_client_key_view.set_wrap_mode(gtk4::WrapMode::Char);
    let ikev2_client_key_scroll = ScrolledWindow::new();
    ikev2_client_key_scroll.set_child(Some(&ikev2_client_key_view));
    ikev2_client_key_scroll.set_min_content_height(64);
    ikev2_box.append(&labeled_row(
        "Client private key (PEM)",
        &ikev2_client_key_scroll,
    ));
    ikev2_box.set_visible(protocol == Protocol::Ikev2);
    {
        let ssh_box = ssh_box.clone();
        let openvpn_box = openvpn_box.clone();
        let openconnect_box = openconnect_box.clone();
        let sstp_box = sstp_box.clone();
        let slipstream_box = slipstream_box.clone();
        let ikev2_box = ikev2_box.clone();
        protocol_combo.connect_changed(move |combo| {
            let selected = protocol_at(combo.active().unwrap_or(0));
            ssh_box.set_visible(selected == Protocol::Ssh);
            openvpn_box.set_visible(selected == Protocol::OpenVpn);
            openconnect_box.set_visible(selected == Protocol::OpenConnect);
            sstp_box.set_visible(selected == Protocol::Sstp);
            slipstream_box.set_visible(selected == Protocol::Slipstream);
            ikev2_box.set_visible(selected == Protocol::Ikev2);
        });
    }
    let enabled_sw = Switch::new();
    enabled_sw.set_active(existing.as_ref().is_none_or(|profile| profile.enabled));
    content.append(&labeled_row("Name", &name_entry));
    content.append(&labeled_row("Protocol", &protocol_combo));
    content.append(&labeled_row("Server", &address_entry));
    let port_row = GtkBox::new(Orientation::Horizontal, 8);
    port_row.append(&Label::new(Some("Port")));
    port_row.append(&port_spin);
    content.append(&port_row);
    content.append(&labeled_row("Credential", &userinfo_entry));
    content.append(&labeled_row("SNI", &sni_entry));
    content.append(&labeled_row("Transport", &transport_entry));
    content.append(&labeled_row("Path", &path_entry));
    content.append(&labeled_row("Security", &security_entry));
    content.append(&ssh_box);
    content.append(&openvpn_box);
    content.append(&openconnect_box);
    content.append(&sstp_box);
    content.append(&slipstream_box);
    content.append(&ikev2_box);
    let enabled_row = GtkBox::new(Orientation::Horizontal, 8);
    enabled_row.append(&Label::new(Some("Enabled")));
    enabled_row.append(&enabled_sw);
    content.append(&enabled_row);
    let hint = Label::new(Some("Leave transport and security blank for a plain link."));
    hint.set_halign(gtk4::Align::Start);
    content.append(&hint);
    let buttons = GtkBox::new(Orientation::Horizontal, 8);
    let save = Button::with_label("Save");
    save.add_css_class("suggested-action");
    let delete = Button::with_label("Delete");
    let cancel = Button::with_label("Cancel");
    buttons.append(&save);
    if existing.is_some() {
        buttons.append(&delete);
    }
    buttons.append(&cancel);
    content.append(&buttons);
    window.set_child(Some(&content));
    {
        let shared = Rc::clone(shared);
        let window = window.clone();
        let name_entry = name_entry.clone();
        let protocol_combo = protocol_combo.clone();
        let address_entry = address_entry.clone();
        let port_spin = port_spin.clone();
        let userinfo_entry = userinfo_entry.clone();
        let sni_entry = sni_entry.clone();
        let transport_entry = transport_entry.clone();
        let path_entry = path_entry.clone();
        let security_entry = security_entry.clone();
        let private_key_view = private_key_view.clone();
        let private_key_path_entry = private_key_path_entry.clone();
        let host_key_entry = host_key_entry.clone();
        let host_key_algorithms_entry = host_key_algorithms_entry.clone();
        let client_version_entry = client_version_entry.clone();
        let ca_view = ca_view.clone();
        let auth_key_path_entry = auth_key_path_entry.clone();
        let auth_direction_entry = auth_direction_entry.clone();
        let auth_key_entry = auth_key_entry.clone();
        let auth_group_entry = auth_group_entry.clone();
        let sstp_mtu = sstp_mtu.clone();
        let sstp_mppe = sstp_mppe.clone();
        let sstp_insecure = sstp_insecure.clone();
        let sstp_disable_sni = sstp_disable_sni.clone();
        let sstp_ca_view = sstp_ca_view.clone();
        let sstp_client_cert_view = sstp_client_cert_view.clone();
        let sstp_client_key_view = sstp_client_key_view.clone();
        let sstp_cert_pins_entry = sstp_cert_pins_entry.clone();
        let sstp_spki_pins_entry = sstp_spki_pins_entry.clone();
        let sstp_alpn_entry = sstp_alpn_entry.clone();
        let slipstream_source_port = slipstream_source_port.clone();
        let slipstream_multipath = slipstream_multipath.clone();
        let slipstream_zero_rtt = slipstream_zero_rtt.clone();
        let slipstream_per_stream = slipstream_per_stream.clone();
        let slipstream_batch = slipstream_batch.clone();
        let slipstream_tcp_batch = slipstream_tcp_batch.clone();
        let slipstream_ca_view = slipstream_ca_view.clone();
        let ikev2_psk_entry = ikev2_psk_entry.clone();
        let ikev2_local_id_entry = ikev2_local_id_entry.clone();
        let ikev2_remote_id_entry = ikev2_remote_id_entry.clone();
        let ikev2_ca_view = ikev2_ca_view.clone();
        let ikev2_client_cert_view = ikev2_client_cert_view.clone();
        let ikev2_client_key_view = ikev2_client_key_view.clone();
        let enabled_sw = enabled_sw.clone();
        let existing = existing.clone();
        save.connect_clicked(move |_| {
            let protocol = protocol_at(protocol_combo.active().unwrap_or(0));
            let new_name = name_entry.text().to_string();
            let new_enabled = enabled_sw.is_active();
            if matches!(
                protocol,
                Protocol::OpenVpn
                    | Protocol::OpenConnect
                    | Protocol::Sstp
                    | Protocol::Slipstream
                    | Protocol::Ikev2
            ) {
                if address_entry.text().trim().is_empty() {
                    error_dialog(&window, "a server address is required");
                    return;
                }
                let (username, password) =
                    ferrox_client::config::split_user_pass(&userinfo_entry.text());
                let raw = if protocol == Protocol::OpenVpn {
                    let extra_servers = existing
                        .as_ref()
                        .and_then(|profile| profile.raw.as_deref())
                        .and_then(ferrox_client::config::openvpn_form_from_raw)
                        .map_or_else(Vec::new, |form| form.extra_servers);
                    let buffer = ca_view.buffer();
                    let ca = buffer.text(&buffer.start_iter(), &buffer.end_iter(), false);
                    ferrox_client::config::openvpn_outbound_json(
                        &ferrox_client::config::OpenVpnForm {
                            server: address_entry.text().trim().to_owned(),
                            port: spin_value(&port_spin),
                            network: transport_entry.text().trim().to_ascii_lowercase(),
                            username,
                            password,
                            server_name: sni_entry.text().trim().to_owned(),
                            ca_cert: ca.trim().to_owned(),
                            auth_key: auth_key_entry.text().trim().to_owned(),
                            auth_key_path: auth_key_path_entry.text().trim().to_owned(),
                            auth_direction: auth_direction_entry.text().trim().to_ascii_lowercase(),
                            data_ciphers: path_entry.text().trim().to_owned(),
                            auth: security_entry.text().trim().to_owned(),
                            extra_servers,
                            ..ferrox_client::config::OpenVpnForm::default()
                        },
                    )
                } else if protocol == Protocol::OpenConnect {
                    let cookie = existing
                        .as_ref()
                        .and_then(|profile| profile.raw.as_deref())
                        .and_then(ferrox_client::config::openconnect_form_from_raw)
                        .map_or_else(String::new, |form| form.cookie);
                    ferrox_client::config::openconnect_outbound_json(
                        &ferrox_client::config::OpenConnectForm {
                            server: address_entry.text().trim().to_owned(),
                            username,
                            password,
                            auth_group: auth_group_entry.text().trim().to_owned(),
                            cookie,
                        },
                    )
                } else if protocol == Protocol::Sstp {
                    let view_text = |view: &TextView| {
                        let buffer = view.buffer();
                        buffer
                            .text(&buffer.start_iter(), &buffer.end_iter(), false)
                            .trim()
                            .to_owned()
                    };
                    ferrox_client::config::sstp_outbound_json(&ferrox_client::config::SstpForm {
                        server: address_entry.text().trim().to_owned(),
                        port: spin_value(&port_spin),
                        username,
                        password,
                        identity: path_entry.text().trim().to_owned(),
                        auth_methods: transport_entry.text().trim().to_owned(),
                        mppe: sstp_mppe.is_active(),
                        mtu: spin_value(&sstp_mtu),
                        server_name: sni_entry.text().trim().to_owned(),
                        insecure: sstp_insecure.is_active(),
                        disable_sni: sstp_disable_sni.is_active(),
                        ca_cert: view_text(&sstp_ca_view),
                        client_cert: view_text(&sstp_client_cert_view),
                        client_key: view_text(&sstp_client_key_view),
                        cert_pins: sstp_cert_pins_entry.text().trim().to_owned(),
                        spki_pins: sstp_spki_pins_entry.text().trim().to_owned(),
                        alpn: sstp_alpn_entry.text().trim().to_owned(),
                    })
                } else if protocol == Protocol::Ikev2 {
                    let view_text = |view: &TextView| {
                        let buffer = view.buffer();
                        buffer
                            .text(&buffer.start_iter(), &buffer.end_iter(), false)
                            .trim()
                            .to_owned()
                    };
                    let psk = ikev2_psk_entry.text().trim().to_owned();
                    let has_user = !username.is_empty() || !password.is_empty();
                    let client_cert = view_text(&ikev2_client_cert_view);
                    let client_key = view_text(&ikev2_client_key_view);
                    let has_cert = !client_cert.is_empty() || !client_key.is_empty();
                    if !psk.is_empty() && (has_user || has_cert) {
                        error_dialog(&window, "IKEv2 uses one credential: a PSK, username:password (EAP), or a client certificate and key");
                        return;
                    }
                    if psk.is_empty()
                        && !((!username.is_empty() && !password.is_empty())
                            || (!client_cert.is_empty() && !client_key.is_empty()))
                    {
                        error_dialog(&window, "IKEv2 needs a PSK, username:password (EAP-MSCHAPv2), or a client certificate and key");
                        return;
                    }
                    if has_cert && (client_cert.is_empty() || client_key.is_empty()) {
                        error_dialog(&window, "IKEv2 client certificate authentication needs both the certificate and the key");
                        return;
                    }
                    let (username, password) = if psk.is_empty() {
                        (username, password)
                    } else {
                        (String::new(), String::new())
                    };
                    ferrox_client::config::ikev2_outbound_json(&ferrox_client::config::Ikev2Form {
                        server: address_entry.text().trim().to_owned(),
                        port: spin_value(&port_spin),
                        transport: transport_entry.text().trim().to_owned(),
                        pre_shared_key: psk,
                        username,
                        password,
                        local_id: ikev2_local_id_entry.text().trim().to_owned(),
                        remote_id: ikev2_remote_id_entry.text().trim().to_owned(),
                        mtu: 0,
                        ca_cert: view_text(&ikev2_ca_view),
                        client_cert,
                        client_key,
                    })
                } else {
                    let view_text = |view: &TextView| {
                        let buffer = view.buffer();
                        buffer
                            .text(&buffer.start_iter(), &buffer.end_iter(), false)
                            .trim()
                            .to_owned()
                    };
                    ferrox_client::config::slipstream_outbound_json(
                        &ferrox_client::config::SlipstreamForm {
                            domain: address_entry.text().trim().to_owned(),
                            resolvers: transport_entry.text().trim().to_owned(),
                            port: spin_value(&port_spin),
                            encoding: path_entry.text().trim().to_owned(),
                            congestion: security_entry.text().trim().to_owned(),
                            multipath: slipstream_multipath.is_active(),
                            zero_rtt: slipstream_zero_rtt.is_active(),
                            per_stream_destinations: slipstream_per_stream.is_active(),
                            source_port: spin_value(&slipstream_source_port),
                            server_name: sni_entry.text().trim().to_owned(),
                            ca_cert: view_text(&slipstream_ca_view),
                            batch: slipstream_batch.is_active(),
                            tcp_batch: slipstream_tcp_batch.is_active(),
                        },
                    )
                };
                let endpoint = if protocol == Protocol::Slipstream {
                    let resolvers = transport_entry.text().to_string();
                    resolvers
                        .split(',')
                        .map(str::trim)
                        .find(|resolver| !resolver.is_empty())
                        .map_or_else(|| address_entry.text().trim().to_owned(), ToOwned::to_owned)
                } else {
                    address_entry.text().trim().to_owned()
                };
                let is_new = existing.is_none();
                let mut updated = existing
                    .clone()
                    .unwrap_or_else(|| Profile::new(new_name.clone(), protocol));
                updated.name = new_name;
                updated.protocol = protocol;
                updated.address.clear();
                updated.address.push_str(&endpoint);
                updated.port = spin_value(&port_spin);
                updated.link = None;
                updated.raw = Some(raw);
                updated.enabled = new_enabled;
                let command = if is_new {
                    Command::AddProfile(Box::new(updated))
                } else {
                    Command::UpdateProfile(Box::new(updated))
                };
                shared.borrow().send(command);
                window.close();
                return;
            }
            if let Some(profile) = &existing
                && profile.link.is_none()
                && profile.raw.is_some()
            {
                let mut updated = profile.clone();
                updated.name = new_name;
                updated.enabled = new_enabled;
                shared
                    .borrow()
                    .send(Command::UpdateProfile(Box::new(updated)));
                window.close();
                return;
            }
            if protocol == Protocol::Wireguard {
                error_dialog(
                    &window,
                    "WireGuard needs a full link or raw config; paste it with Import.",
                );
                return;
            }
            let mut fields = existing
                .as_ref()
                .and_then(|profile| profile.link.as_deref())
                .and_then(|link| decompose(link).ok())
                .filter(|fields| fields.protocol == protocol)
                .unwrap_or_else(|| LinkFields::new(protocol));
            fields.name = new_name;
            fields.host = address_entry.text().to_string();
            fields.port = spin_value(&port_spin);
            fields.userinfo = userinfo_entry.text().to_string();
            fields.set_param("sni", &sni_entry.text());
            fields.set_param("type", &transport_entry.text());
            fields.set_param("path", &path_entry.text());
            fields.set_param("security", &security_entry.text());
            if protocol == Protocol::Ssh {
                let buffer = private_key_view.buffer();
                let key = buffer.text(&buffer.start_iter(), &buffer.end_iter(), false);
                fields.set_param("private_key", key.trim());
                fields.set_param("private_key_path", &private_key_path_entry.text());
                fields.set_param("host_key", &host_key_entry.text());
                fields.set_param("host_key_algorithms", &host_key_algorithms_entry.text());
                fields.set_param("client_version", &client_version_entry.text());
            }
            let link = match compose(&fields) {
                Ok(link) => link,
                Err(error) => {
                    error_dialog(&window, &error);
                    return;
                }
            };
            let is_new = existing.is_none();
            let mut updated = existing
                .clone()
                .unwrap_or_else(|| Profile::new(fields.name.clone(), protocol));
            updated.name = fields.name;
            updated.protocol = protocol;
            updated.address = fields.host;
            updated.port = fields.port;
            updated.link = Some(link);
            updated.raw = None;
            updated.enabled = new_enabled;
            let command = if is_new {
                Command::AddProfile(Box::new(updated))
            } else {
                Command::UpdateProfile(Box::new(updated))
            };
            shared.borrow().send(command);
            window.close();
        });
    }
    if let Some(id) = existing.as_ref().map(|profile| profile.id) {
        let shared = Rc::clone(shared);
        let window = window.clone();
        let delete_button = delete.clone();
        let confirm = Rc::new(std::cell::Cell::new(false));
        delete.connect_clicked(move |_| {
            if confirm.get() {
                shared.borrow().send(Command::RemoveProfile(id));
                window.close();
            } else {
                confirm.set(true);
                delete_button.set_label("Confirm delete?");
            }
        });
    }
    {
        let window = window.clone();
        cancel.connect_clicked(move |_| window.close());
    }
    if let Ok(mut state) = shared.try_borrow_mut() {
        state.edit_window = Some(window.clone());
    }
    window.present();
}

fn open_qr_window(shared: &Shared, parent: &ApplicationWindow, profile: &Profile) {
    let link = profile
        .link
        .clone()
        .or_else(|| profile.raw.clone())
        .unwrap_or_else(|| profile.endpoint());
    let window = Window::builder()
        .title(format!("QR · {}", profile.name))
        .modal(true)
        .transient_for(parent)
        .default_width(280)
        .build();
    let content = GtkBox::new(Orientation::Vertical, 10);
    content.set_margin_top(14);
    content.set_margin_bottom(14);
    content.set_margin_start(14);
    content.set_margin_end(14);
    match ferrox_client::qr::raster(&link) {
        Ok(([width, height], gray)) => {
            let rgba: Vec<u8> = gray
                .iter()
                .flat_map(|value| [*value, *value, *value, 255])
                .collect();
            let pixbuf = gtk4::gdk_pixbuf::Pixbuf::from_bytes(
                &gtk4::glib::Bytes::from(&rgba),
                gtk4::gdk_pixbuf::Colorspace::Rgb,
                true,
                8,
                i32::try_from(width).unwrap_or(0),
                i32::try_from(height).unwrap_or(0),
                i32::try_from(width * 4).unwrap_or(0),
            );
            let texture = gtk4::gdk::Texture::for_pixbuf(&pixbuf);
            let picture = Picture::for_paintable(&texture);
            picture.set_size_request(220, 220);
            content.append(&picture);
        }
        Err(error) => {
            content.append(&Label::new(Some(&format!("qr: {error}"))));
        }
    }
    let copy = Button::with_label("Copy link");
    copy.connect_clicked(move |_| copy_text(&link));
    content.append(&copy);
    window.set_child(Some(&content));
    if let Ok(mut state) = shared.try_borrow_mut() {
        state.qr_window = Some(window.clone());
    }
    window.present();
}

fn open_sub_edit(shared: &Shared, parent: &ApplicationWindow, sub: &Subscription) {
    let window = Window::builder()
        .title("Edit subscription")
        .modal(true)
        .transient_for(parent)
        .default_width(440)
        .build();
    let content = GtkBox::new(Orientation::Vertical, 10);
    content.set_margin_top(14);
    content.set_margin_bottom(14);
    content.set_margin_start(14);
    content.set_margin_end(14);
    let name_entry = Entry::new();
    name_entry.set_text(&sub.name);
    let url_entry = Entry::new();
    url_entry.set_text(&sub.url);
    let format_combo = combo(
        &["V2ray", "Clash", "SingBox", "Xray"],
        format_index(sub.format),
    );
    let auto_spin = spin(
        0,
        10080,
        u16::try_from(sub.auto_update_minutes).unwrap_or(0),
    );
    let enabled_sw = Switch::new();
    enabled_sw.set_active(sub.enabled);
    let name_row = GtkBox::new(Orientation::Horizontal, 8);
    name_row.append(&Label::new(Some("Name")));
    name_row.append(&name_entry);
    content.append(&name_row);
    let url_row = GtkBox::new(Orientation::Horizontal, 8);
    url_row.append(&Label::new(Some("URL")));
    url_row.append(&url_entry);
    content.append(&url_row);
    let format_row = GtkBox::new(Orientation::Horizontal, 8);
    format_row.append(&Label::new(Some("Format")));
    format_row.append(&format_combo);
    content.append(&format_row);
    let auto_row = GtkBox::new(Orientation::Horizontal, 8);
    auto_row.append(&Label::new(Some("Auto-update (min)")));
    auto_row.append(&auto_spin);
    content.append(&auto_row);
    let enabled_row = GtkBox::new(Orientation::Horizontal, 8);
    enabled_row.append(&Label::new(Some("Enabled")));
    enabled_row.append(&enabled_sw);
    content.append(&enabled_row);
    let save = Button::with_label("Save");
    save.add_css_class("suggested-action");
    content.append(&save);
    {
        let shared = Rc::clone(shared);
        let window = window.clone();
        let base = sub.clone();
        save.connect_clicked(move |_| {
            let mut updated = base.clone();
            updated.name = name_entry.text().to_string();
            updated.url = url_entry.text().to_string();
            updated.format = format_from_index(format_combo.active());
            updated.auto_update_minutes = u32::from(spin_value(&auto_spin));
            updated.enabled = enabled_sw.is_active();
            shared
                .borrow()
                .send(Command::SaveSubscription(Box::new(updated)));
            window.close();
        });
    }
    window.set_child(Some(&content));
    if let Ok(mut state) = shared.try_borrow_mut() {
        state.sub_window = Some(window.clone());
    }
    window.present();
}

fn apply_theme(_state: &GuiState, theme: Theme) {
    if let Some(settings) = gtk4::Settings::default() {
        static SYSTEM_PREFER_DARK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let system_dark = *SYSTEM_PREFER_DARK
            .get_or_init(|| settings.property("gtk-application-prefer-dark-theme"));
        let prefer_dark = match theme {
            Theme::Dark => true,
            Theme::Light => false,
            Theme::System => system_dark,
        };
        settings.set_property("gtk-application-prefer-dark-theme", prefer_dark);
    }
}

fn format_index(format: SubscriptionFormat) -> usize {
    match format {
        SubscriptionFormat::V2ray => 0,
        SubscriptionFormat::Clash => 1,
        SubscriptionFormat::SingBox => 2,
        SubscriptionFormat::Xray => 3,
    }
}

fn format_from_index(index: Option<u32>) -> SubscriptionFormat {
    match index {
        Some(1) => SubscriptionFormat::Clash,
        Some(2) => SubscriptionFormat::SingBox,
        Some(3) => SubscriptionFormat::Xray,
        _ => SubscriptionFormat::V2ray,
    }
}
