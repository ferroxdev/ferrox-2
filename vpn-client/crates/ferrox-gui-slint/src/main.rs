slint::include_modules!();

use ferrox_client::config::normalize_tun_mtu;
use ferrox_client::model::now_ms;
use ferrox_client::share::{LinkFields, compose, decompose};
use ferrox_client::{
    Client, Command, ConnectionState, DnsSettings, Event, FoxyAccount, LaneKind, LaneSettings,
    Language, LogLevel, Profile, Protocol, ProxyMode, RouteAction, RouteKind, RoutingRule,
    Settings, Subscription, SubscriptionFormat, Theme as AppTheme, format_bytes, format_latency,
    format_speed,
};
use slint::{Color, ModelRc, VecModel};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type Shared<T> = Arc<Mutex<T>>;

fn private_temp_file(name: &str, bytes: &[u8]) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write as _;
    let dir = std::env::temp_dir();
    let mut last = std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp name taken");
    for attempt in 0..16u32 {
        let candidate = if attempt == 0 {
            dir.join(name)
        } else {
            dir.join(format!("{name}.{}.{attempt}", std::process::id()))
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        set_private_mode(&mut options);
        match options.open(&candidate) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes) {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(error);
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

#[cfg(unix)]
fn set_private_mode(options: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn set_private_mode(_: &mut std::fs::OpenOptions) {}

#[derive(Clone)]
struct LogItem {
    row: LogRow,
    search: String,
}

type StatsKey = (u64, u64, u64, u64, usize, u64, u64, u64);
type ConnectionsKey = (usize, u64, u64, u64, u64);

#[derive(Clone)]
struct State {
    settings: Shared<Settings>,
    raw_profiles: Shared<Vec<Profile>>,
    raw_subscriptions: Shared<Vec<Subscription>>,
    logs: Shared<VecDeque<LogItem>>,
    profile_filter: Shared<String>,
    log_filter: Shared<String>,
    log_level: Shared<i32>,
    sort: Shared<i32>,
    down_history: Shared<Vec<u64>>,
    up_history: Shared<Vec<u64>>,
    last_stats: Shared<Option<StatsKey>>,
    history_models: Shared<Option<(Vec<f32>, Vec<f32>)>>,
    connections_sig: Shared<Option<ConnectionsKey>>,
    connected: Arc<std::sync::atomic::AtomicBool>,
    startup: Arc<std::sync::atomic::AtomicBool>,
    toast_seq: Arc<AtomicU64>,
    last_log_refresh: Arc<Mutex<Option<Instant>>>,
}

impl State {
    fn new() -> Self {
        Self {
            settings: Arc::new(Mutex::new(Settings::default())),
            raw_profiles: Arc::new(Mutex::new(Vec::new())),
            raw_subscriptions: Arc::new(Mutex::new(Vec::new())),
            logs: Arc::new(Mutex::new(VecDeque::new())),
            profile_filter: Arc::new(Mutex::new(String::new())),
            log_filter: Arc::new(Mutex::new(String::new())),
            log_level: Arc::new(Mutex::new(0)),
            sort: Arc::new(Mutex::new(0)),
            down_history: Arc::new(Mutex::new(Vec::new())),
            up_history: Arc::new(Mutex::new(Vec::new())),
            last_stats: Arc::new(Mutex::new(None)),
            history_models: Arc::new(Mutex::new(None)),
            connections_sig: Arc::new(Mutex::new(None)),
            connected: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            startup: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            toast_seq: Arc::new(AtomicU64::new(0)),
            last_log_refresh: Arc::new(Mutex::new(None)),
        }
    }

    fn refresh_profiles(&self, ui: &AppWindow) {
        let (selected, lane) = {
            let settings = self.settings.lock().expect("settings lock");
            (settings.selected_profile, settings.lane.clone())
        };
        let lane_active = !lane.kind.is_off();
        let selected = if lane_active { None } else { selected };
        let query = self
            .profile_filter
            .lock()
            .expect("profile filter lock")
            .to_lowercase();
        let sort = *self.sort.lock().expect("sort lock");
        let (rows, chosen) = {
            let profiles = self.raw_profiles.lock().expect("profiles lock");
            let mut list: Vec<&Profile> = profiles
                .iter()
                .filter(|profile| profile_matches(profile, &query))
                .collect();
            sort_profiles(&mut list, sort);
            let rows: Vec<ProfileRow> = list
                .iter()
                .map(|profile| profile_row(profile, selected))
                .collect();
            let chosen = selected
                .and_then(|id| profiles.iter().find(|profile| profile.id == id))
                .or_else(|| profiles.first())
                .cloned();
            (rows, chosen)
        };
        ui.set_profiles(ModelRc::new(VecModel::from(rows)));
        if lane_active {
            ui.set_selected_id("".into());
            ui.set_selected_name(lane.kind.label().into());
            ui.set_selected_endpoint(
                if lane.chain_warp {
                    "Chained through WARP"
                } else {
                    "Direct lane"
                }
                .into(),
            );
            ui.set_selected_latency("—".into());
            ui.set_selected_latency_color(Color::from_rgb_u8(139, 147, 167));
            return;
        }
        if let Some(profile) = chosen {
            let endpoint = profile.endpoint();
            let latency = format_latency(profile.latency_ms);
            let tint = latency_color(profile.latency_ms);
            ui.set_selected_id(profile.id.to_string().into());
            ui.set_selected_name(profile.name.into());
            ui.set_selected_endpoint(endpoint.into());
            ui.set_selected_latency(latency.into());
            ui.set_selected_latency_color(tint);
        } else {
            ui.set_selected_id("".into());
            ui.set_selected_name("No profile selected".into());
            ui.set_selected_endpoint("".into());
            ui.set_selected_latency("—".into());
            ui.set_selected_latency_color(Color::from_rgb_u8(139, 147, 167));
        }
    }

    fn refresh_logs(&self, ui: &AppWindow) {
        let query = self
            .log_filter
            .lock()
            .expect("log filter lock")
            .to_lowercase();
        let level = *self.log_level.lock().expect("log level lock");
        let rows: Vec<LogRow> = {
            let logs = self.logs.lock().expect("logs lock");
            logs.iter()
                .filter(|item| {
                    level_matches(level, &item.row.level)
                        && (query.is_empty() || item.search.contains(&query))
                })
                .map(|item| item.row.clone())
                .collect()
        };
        let recent: Vec<LogRow> = rows.iter().rev().take(6).cloned().collect();
        ui.set_logs(ModelRc::new(VecModel::from(rows)));
        ui.set_recent_logs(ModelRc::new(VecModel::from(recent)));
    }

    fn refresh_recent_logs(&self, ui: &AppWindow) {
        let query = self
            .log_filter
            .lock()
            .expect("log filter lock")
            .to_lowercase();
        let level = *self.log_level.lock().expect("log level lock");
        let recent: Vec<LogRow> = {
            let logs = self.logs.lock().expect("logs lock");
            let mut recent: Vec<LogRow> = logs
                .iter()
                .rev()
                .filter(|item| {
                    level_matches(level, &item.row.level)
                        && (query.is_empty() || item.search.contains(&query))
                })
                .take(6)
                .map(|item| item.row.clone())
                .collect();
            recent.reverse();
            recent
        };
        ui.set_recent_logs(ModelRc::new(VecModel::from(recent)));
    }
}

fn tray_icon() -> slint::Image {
    const SIZE: u32 = 32;
    let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(SIZE, SIZE);
    let bytes = buffer.make_mut_bytes();
    for y in 0..SIZE {
        for x in 0..SIZE {
            let index = usize::try_from((y * SIZE + x) * 4).unwrap_or(0);
            let corner = !(8..=23).contains(&x) && !(8..=23).contains(&y);
            let dx = i64::from(x) - if x < 8 { 8 } else { 23 };
            let dy = i64::from(y) - if y < 8 { 8 } else { 23 };
            if corner && dx * dx + dy * dy > 64 {
                bytes[index..index + 4].copy_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            let letter = (11..=14).contains(&x) && (8..=24).contains(&y)
                || (11..=22).contains(&x) && (8..=12).contains(&y)
                || (11..=20).contains(&x) && (14..=18).contains(&y);
            let color = if letter {
                [255, 255, 255, 255]
            } else {
                [59, 130, 246, 255]
            };
            bytes[index..index + 4].copy_from_slice(&color);
        }
    }
    slint::Image::from_rgba8(buffer)
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let ui = AppWindow::new()?;
    let state = State::new();
    ui.window()
        .set_position(slint::PhysicalPosition::new(120, 80));
    let (start_minimized, geometry) = match ferrox_client::storage::Store::load() {
        Ok(store) => (store.settings.start_minimized, store.settings.window),
        Err(_) => (false, ferrox_client::model::WindowState::default()),
    };
    if geometry.width >= 480.0 && geometry.height >= 360.0 {
        // Clamp restored geometry: a window saved on a large display must not resurrect taller than a small laptop screen (elements below the fold read as missing).
        ui.window().set_size(slint::LogicalSize::new(
            geometry.width.min(1600.0),
            geometry.height.min(720.0),
        ));
    }
    if !start_minimized {
        ui.show()?;
    }
    eprintln!("ferrox-gui-slint ready");
    eprintln!(
        "ferrox-gui-slint ready in {} ms",
        started.elapsed().as_millis()
    );

    let client_slot = Rc::new(RefCell::new(None));
    let tray_slot = Rc::new(RefCell::new(None));
    let start_slot = Rc::clone(&client_slot);
    let start_tray = Rc::clone(&tray_slot);
    let ui_weak = ui.as_weak();
    let start_state = state.clone();
    slint::Timer::single_shot(Duration::from_millis(50), move || {
        let Some(ui) = ui_weak.upgrade() else {
            return;
        };
        let client_started = Instant::now();
        let mut client = match Client::start() {
            Ok(client) => client,
            Err(error) => {
                let _ = ui.show();
                let message = format!("Cannot start the service: {error}");
                ui.set_status(message.clone().into());
                show_toast(&ui, message, 2, &start_state.toast_seq);
                return;
            }
        };
        let handle = client.handle().clone();
        eprintln!(
            "ferrox-gui-slint client in {} ms",
            client_started.elapsed().as_millis()
        );
        if let Some(events) = client.take_events() {
            let ui_weak = ui.as_weak();
            let state = start_state.clone();
            if let Err(error) = thread::Builder::new()
                .name("ferrox-slint-events".to_owned())
                .spawn(move || {
                    // Clipboard round-trips can block for tens of ms talking to X11/Wayland: do that work here, never on the UI thread, and hand the UI a plain toast.
                    let clipboard_or_toast = |event: Event| -> Event {
                        match event {
                            Event::ToolOutput { title, text } => {
                                let copied = arboard::Clipboard::new()
                                    .and_then(|mut clipboard| clipboard.set_text(text.clone()))
                                    .is_ok();
                                Event::Toast {
                                    level: if copied {
                                        ferrox_client::ToastLevel::Success
                                    } else {
                                        ferrox_client::ToastLevel::Info
                                    },
                                    message: if copied {
                                        format!("{title} copied")
                                    } else {
                                        format!("{title}: {text}")
                                    },
                                }
                            }
                            other => other,
                        }
                    };
                    while let Ok(event) = events.recv() {
                        let mut batch = Vec::with_capacity(64);
                        batch.push(clipboard_or_toast(event));
                        while batch.len() < 256 {
                            match events.try_recv() {
                                Ok(event) => batch.push(clipboard_or_toast(event)),
                                Err(_) => break,
                            }
                        }
                        let ui_weak = ui_weak.clone();
                        let state = state.clone();
                        let shutdown = batch.iter().any(|event| matches!(event, Event::Shutdown));
                        let posted = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak.upgrade() {
                                let mut logs_changed = false;
                                for event in batch {
                                    logs_changed |= apply_event(&ui, event, &state);
                                }
                                if logs_changed {
                                    refresh_logs_for_page(&ui, &state);
                                }
                            }
                        });
                        if posted.is_err() || shutdown {
                            break;
                        }
                    }
                })
            {
                eprintln!("cannot start the event thread: {error}");
            }
        }
        *start_slot.borrow_mut() = Some(client);
        match TrayMenu::new() {
            Ok(tray) => {
                tray.set_tray_icon(tray_icon());
                tray.set_tray_tooltip("Ferrox".into());
                let tray_weak = ui.as_weak();
                tray.on_show_window(move || {
                    if let Some(ui) = tray_weak.upgrade() {
                        let _ = ui.show();
                        ui.window().request_redraw();
                    }
                });
                let h = handle.clone();
                let s = start_state.clone();
                tray.on_toggle_connect(move || {
                    if s.connected.load(Ordering::Relaxed) {
                        h.post(Command::Disconnect);
                    } else {
                        h.post(Command::Connect);
                    }
                });
                tray.on_quit(|| {
                    let _ = slint::quit_event_loop();
                });
                *start_tray.borrow_mut() = Some(tray);
            }
            Err(error) => eprintln!("cannot create tray: {error}"),
        }
        wire(&ui, &handle, &start_state);
    });
    ui.run()?;
    if let Some(client) = client_slot.borrow_mut().take() {
        let window = ui.window();
        let scale = f64::from(window.scale_factor());
        let size = window.size();
        client.handle().post(Command::SetWindow {
            width: (f64::from(size.width) / scale) as f32,
            height: (f64::from(size.height) / scale) as f32,
            maximized: window.is_maximized(),
        });
        client.shutdown();
    }
    drop(tray_slot.borrow_mut().take());
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn wire(ui: &AppWindow, handle: &ferrox_client::ClientHandle, state: &State) {
    let h = handle.clone();
    ui.on_connect(move || h.post(Command::Connect));
    let h = handle.clone();
    ui.on_disconnect(move || h.post(Command::Disconnect));

    let h = handle.clone();
    ui.on_select_profile(move |id| {
        if let Some(id) = parse_id(&id) {
            h.post(Command::SelectProfile(id));
        }
    });
    let h = handle.clone();
    ui.on_remove_profile(move |id| {
        if let Some(id) = parse_id(&id) {
            h.post(Command::RemoveProfile(id));
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_edit_profile(move |id| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(id) = parse_id(&id) else { return };
        let profile = {
            let profiles = s.raw_profiles.lock().expect("profiles lock");
            profiles.iter().find(|profile| profile.id == id).cloned()
        };
        let Some(profile) = profile else { return };
        let fields = profile
            .link
            .as_deref()
            .and_then(|link| decompose(link).ok());
        let protocol = fields
            .as_ref()
            .map_or(profile.protocol, |fields| fields.protocol);
        ui.set_edit_id(profile.id.to_string().into());
        ui.set_edit_name(profile.name.clone().into());
        ui.set_edit_protocol(protocol_index(protocol));
        let address = if profile.address.is_empty() {
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.host.clone())
        } else {
            profile.address.clone()
        };
        ui.set_edit_address(address.into());
        let port = if profile.port == 0 {
            fields.as_ref().map_or(443, |fields| fields.port)
        } else {
            profile.port
        };
        ui.set_edit_port(i32::from(port));
        ui.set_edit_userinfo(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.userinfo.clone())
                .into(),
        );
        ui.set_edit_sni(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.param("sni").to_owned())
                .into(),
        );
        ui.set_edit_transport(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.param("type").to_owned())
                .into(),
        );
        ui.set_edit_path(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.param("path").to_owned())
                .into(),
        );
        ui.set_edit_security(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.param("security").to_owned())
                .into(),
        );
        ui.set_edit_private_key(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.param("private_key").to_owned())
                .into(),
        );
        ui.set_edit_private_key_path(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| {
                    fields.param("private_key_path").to_owned()
                })
                .into(),
        );
        ui.set_edit_host_key(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| fields.param("host_key").to_owned())
                .into(),
        );
        ui.set_edit_host_key_algorithms(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| {
                    fields.param("host_key_algorithms").to_owned()
                })
                .into(),
        );
        ui.set_edit_client_version(
            fields
                .as_ref()
                .map_or_else(String::new, |fields| {
                    fields.param("client_version").to_owned()
                })
                .into(),
        );
        ui.set_edit_ca_cert(String::new().into());
        ui.set_edit_auth_key(String::new().into());
        ui.set_edit_auth_key_path(String::new().into());
        ui.set_edit_auth_direction(String::new().into());
        ui.set_edit_auth_group(String::new().into());
        ui.set_edit_cookie(String::new().into());
        ui.set_edit_mtu(0);
        ui.set_edit_source_port(0);
        ui.set_edit_mppe(false);
        ui.set_edit_insecure(false);
        ui.set_edit_disable_sni(false);
        ui.set_edit_client_cert(String::new().into());
        ui.set_edit_client_key(String::new().into());
        ui.set_edit_ikev2_psk(String::new().into());
        ui.set_edit_ikev2_local_id(String::new().into());
        ui.set_edit_ikev2_remote_id(String::new().into());
        ui.set_edit_cert_pins(String::new().into());
        ui.set_edit_spki_pins(String::new().into());
        ui.set_edit_alpn(String::new().into());
        ui.set_edit_multipath(true);
        ui.set_edit_zero_rtt(true);
        ui.set_edit_per_stream(true);
        ui.set_edit_batch(false);
        ui.set_edit_tcp_batch(false);
        if protocol == Protocol::OpenVpn
            && let Some(form) = profile
                .raw
                .as_deref()
                .and_then(ferrox_client::config::openvpn_form_from_raw)
        {
            ui.set_edit_userinfo(
                ferrox_client::config::join_user_pass(&form.username, &form.password).into(),
            );
            ui.set_edit_sni(form.server_name.into());
            ui.set_edit_transport(form.network.into());
            ui.set_edit_path(form.data_ciphers.into());
            ui.set_edit_security(form.auth.into());
            ui.set_edit_ca_cert(form.ca_cert.into());
            ui.set_edit_auth_key(form.auth_key.into());
            ui.set_edit_auth_key_path(form.auth_key_path.into());
            ui.set_edit_auth_direction(form.auth_direction.into());
        }
        if protocol == Protocol::OpenConnect
            && let Some(form) = profile
                .raw
                .as_deref()
                .and_then(ferrox_client::config::openconnect_form_from_raw)
        {
            ui.set_edit_userinfo(
                ferrox_client::config::join_user_pass(&form.username, &form.password).into(),
            );
            ui.set_edit_auth_group(form.auth_group.into());
            ui.set_edit_cookie(form.cookie.into());
        }
        if protocol == Protocol::Sstp
            && let Some(form) = profile
                .raw
                .as_deref()
                .and_then(ferrox_client::config::sstp_form_from_raw)
        {
            ui.set_edit_userinfo(
                ferrox_client::config::join_user_pass(&form.username, &form.password).into(),
            );
            ui.set_edit_sni(form.server_name.into());
            ui.set_edit_transport(form.auth_methods.into());
            ui.set_edit_path(form.identity.into());
            ui.set_edit_ca_cert(form.ca_cert.into());
            ui.set_edit_mtu(i32::from(form.mtu));
            ui.set_edit_mppe(form.mppe);
            ui.set_edit_insecure(form.insecure);
            ui.set_edit_disable_sni(form.disable_sni);
            ui.set_edit_client_cert(form.client_cert.into());
            ui.set_edit_client_key(form.client_key.into());
            ui.set_edit_cert_pins(form.cert_pins.into());
            ui.set_edit_spki_pins(form.spki_pins.into());
            ui.set_edit_alpn(form.alpn.into());
        }
        if protocol == Protocol::Ikev2
            && let Some(form) = profile
                .raw
                .as_deref()
                .and_then(ferrox_client::config::ikev2_form_from_raw)
        {
            ui.set_edit_address(form.server.into());
            ui.set_edit_port(i32::from(form.port));
            ui.set_edit_userinfo(
                ferrox_client::config::join_user_pass(&form.username, &form.password).into(),
            );
            ui.set_edit_transport(form.transport.into());
            ui.set_edit_ikev2_psk(form.pre_shared_key.into());
            ui.set_edit_ikev2_local_id(form.local_id.into());
            ui.set_edit_ikev2_remote_id(form.remote_id.into());
            ui.set_edit_ca_cert(form.ca_cert.into());
            ui.set_edit_client_cert(form.client_cert.into());
            ui.set_edit_client_key(form.client_key.into());
        }
        if protocol == Protocol::Slipstream
            && let Some(form) = profile
                .raw
                .as_deref()
                .and_then(ferrox_client::config::slipstream_form_from_raw)
        {
            ui.set_edit_address(form.domain.into());
            ui.set_edit_port(i32::from(form.port));
            ui.set_edit_transport(form.resolvers.into());
            ui.set_edit_path(form.encoding.into());
            ui.set_edit_security(form.congestion.into());
            ui.set_edit_sni(form.server_name.into());
            ui.set_edit_ca_cert(form.ca_cert.into());
            ui.set_edit_source_port(i32::from(form.source_port));
            ui.set_edit_multipath(form.multipath);
            ui.set_edit_zero_rtt(form.zero_rtt);
            ui.set_edit_per_stream(form.per_stream_destinations);
            ui.set_edit_batch(form.batch);
            ui.set_edit_tcp_batch(form.tcp_batch);
        }
        ui.set_edit_enabled(profile.enabled);
        ui.set_show_profile(true);
    });

    let h = handle.clone();
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_save_profile(move |form| {
        let Some(ui) = weak.upgrade() else {
            return false;
        };
        let target = if form.id.is_empty() {
            None
        } else {
            parse_id(&form.id)
        };
        let existing = target.and_then(|id| {
            let profiles = s.raw_profiles.lock().expect("profiles lock");
            profiles.iter().find(|profile| profile.id == id).cloned()
        });
        let selected = protocol_at(form.protocol);
        if matches!(
            selected,
            Protocol::OpenVpn
                | Protocol::OpenConnect
                | Protocol::Sstp
                | Protocol::Slipstream
                | Protocol::Ikev2
        ) {
            // Tunnel protocols carry a raw outbound (CA/key material, full server URLs): the generic fields map onto the settings document the shared builders in ferrox-client produce.
            if form.address.trim().is_empty() {
                show_toast(
                    &ui,
                    "a server address is required".to_owned(),
                    2,
                    &s.toast_seq,
                );
                return false;
            }
            let (username, password) = ferrox_client::config::split_user_pass(&form.userinfo);
            let port = u16::try_from(form.port).unwrap_or(0);
            let raw = if selected == Protocol::OpenVpn {
                let extra_servers = existing
                    .as_ref()
                    .and_then(|profile| profile.raw.as_deref())
                    .and_then(ferrox_client::config::openvpn_form_from_raw)
                    .map_or_else(Vec::new, |form| form.extra_servers);
                ferrox_client::config::openvpn_outbound_json(&ferrox_client::config::OpenVpnForm {
                    server: form.address.trim().to_owned(),
                    port: u16::try_from(form.port).unwrap_or(0),
                    network: form.transport.trim().to_ascii_lowercase(),
                    username,
                    password,
                    server_name: form.sni.trim().to_owned(),
                    ca_cert: form.ca_cert.trim().to_owned(),
                    auth_key: form.auth_key.trim().to_owned(),
                    auth_key_path: form.auth_key_path.trim().to_owned(),
                    auth_direction: form.auth_direction.trim().to_ascii_lowercase(),
                    data_ciphers: form.path.trim().to_owned(),
                    auth: form.security.trim().to_owned(),
                    extra_servers,
                    ..ferrox_client::config::OpenVpnForm::default()
                })
            } else if selected == Protocol::OpenConnect {
                ferrox_client::config::openconnect_outbound_json(
                    &ferrox_client::config::OpenConnectForm {
                        server: form.address.trim().to_owned(),
                        username,
                        password,
                        auth_group: form.auth_group.trim().to_owned(),
                        cookie: form.cookie.trim().to_owned(),
                    },
                )
            } else if selected == Protocol::Sstp {
                ferrox_client::config::sstp_outbound_json(&ferrox_client::config::SstpForm {
                    server: form.address.trim().to_owned(),
                    port,
                    username,
                    password,
                    identity: form.path.trim().to_owned(),
                    auth_methods: form.transport.trim().to_owned(),
                    mppe: form.mppe,
                    mtu: u16::try_from(form.mtu).unwrap_or(0),
                    server_name: form.sni.trim().to_owned(),
                    insecure: form.insecure,
                    disable_sni: form.disable_sni,
                    ca_cert: form.ca_cert.trim().to_owned(),
                    client_cert: form.client_cert.trim().to_owned(),
                    client_key: form.client_key.trim().to_owned(),
                    cert_pins: form.cert_pins.trim().to_owned(),
                    spki_pins: form.spki_pins.trim().to_owned(),
                    alpn: form.alpn.trim().to_owned(),
                })
            } else if selected == Protocol::Ikev2 {
                let psk = form.ikev2_psk.trim();
                let has_user = !username.is_empty() || !password.is_empty();
                let has_cert = !form.client_cert.trim().is_empty()
                    || !form.client_key.trim().is_empty();
                if !psk.is_empty() && (has_user || has_cert) {
                    show_toast(
                        &ui,
                        "IKEv2 uses one credential: a PSK, username:password (EAP), or a client certificate and key".to_owned(),
                        2,
                        &s.toast_seq,
                    );
                    return false;
                }
                if psk.is_empty()
                    && !((!username.is_empty() && !password.is_empty())
                        || (!form.client_cert.trim().is_empty()
                            && !form.client_key.trim().is_empty()))
                {
                    show_toast(
                        &ui,
                        "IKEv2 needs a PSK, username:password (EAP-MSCHAPv2), or a client certificate and key".to_owned(),
                        2,
                        &s.toast_seq,
                    );
                    return false;
                }
                if has_cert
                    && (form.client_cert.trim().is_empty() || form.client_key.trim().is_empty())
                {
                    show_toast(
                        &ui,
                        "IKEv2 client certificate authentication needs both the certificate and the key".to_owned(),
                        2,
                        &s.toast_seq,
                    );
                    return false;
                }
                let (username, password) = if psk.is_empty() {
                    (username, password)
                } else {
                    (String::new(), String::new())
                };
                ferrox_client::config::ikev2_outbound_json(&ferrox_client::config::Ikev2Form {
                    server: form.address.trim().to_owned(),
                    port,
                    transport: form.transport.trim().to_owned(),
                    pre_shared_key: psk.to_owned(),
                    username,
                    password,
                    local_id: form.ikev2_local_id.trim().to_owned(),
                    remote_id: form.ikev2_remote_id.trim().to_owned(),
                    mtu: 0,
                    ca_cert: form.ca_cert.trim().to_owned(),
                    client_cert: form.client_cert.trim().to_owned(),
                    client_key: form.client_key.trim().to_owned(),
                })
            } else {
                ferrox_client::config::slipstream_outbound_json(
                    &ferrox_client::config::SlipstreamForm {
                        domain: form.address.trim().to_owned(),
                        resolvers: form.transport.trim().to_owned(),
                        port,
                        encoding: form.path.trim().to_owned(),
                        congestion: form.security.trim().to_owned(),
                        multipath: form.multipath,
                        zero_rtt: form.zero_rtt,
                        per_stream_destinations: form.per_stream,
                        source_port: u16::try_from(form.source_port).unwrap_or(0),
                        server_name: form.sni.trim().to_owned(),
                        ca_cert: form.ca_cert.trim().to_owned(),
                        batch: form.batch,
                        tcp_batch: form.tcp_batch,
                    },
                )
            };
            let endpoint = if selected == Protocol::Slipstream {
                form.transport
                    .split([',', '\n'])
                    .map(str::trim)
                    .find(|resolver| !resolver.is_empty())
                    .unwrap_or_else(|| form.address.trim())
            } else {
                form.address.trim()
            };
            let mut updated =
                existing.unwrap_or_else(|| Profile::new(form.name.to_string(), selected));
            updated.name = form.name.to_string();
            updated.protocol = selected;
            updated.address.clear();
            updated.address.push_str(endpoint);
            updated.port = port;
            updated.link = None;
            updated.raw = Some(raw);
            updated.enabled = form.enabled;
            if target.is_some() {
                h.post(Command::UpdateProfile(Box::new(updated)));
            } else {
                h.post(Command::AddProfile(Box::new(updated)));
            }
            s.refresh_profiles(&ui);
            return true;
        }
        if let Some(profile) = &existing
            && profile.link.is_none()
            && profile.raw.is_some()
        {
            let mut updated = profile.clone();
            updated.name = form.name.to_string();
            updated.enabled = form.enabled;
            h.post(Command::UpdateProfile(Box::new(updated)));
            s.refresh_profiles(&ui);
            return true;
        }
        let protocol = protocol_at(form.protocol);
        if protocol == Protocol::Wireguard {
            show_toast(
                &ui,
                "WireGuard needs a full link or raw config; paste it with Import".to_owned(),
                2,
                &s.toast_seq,
            );
            return false;
        }
        let mut fields = existing
            .as_ref()
            .and_then(|profile| profile.link.as_deref())
            .and_then(|link| decompose(link).ok())
            .filter(|fields| fields.protocol == protocol)
            .unwrap_or_else(|| LinkFields::new(protocol));
        fields.name = form.name.to_string();
        fields.host = form.address.to_string();
        fields.port = u16::try_from(form.port).unwrap_or(0);
        fields.userinfo = form.userinfo.to_string();
        fields.set_param("sni", &form.sni);
        fields.set_param("type", &form.transport);
        fields.set_param("path", &form.path);
        fields.set_param("security", &form.security);
        if protocol == Protocol::Ssh {
            fields.set_param("private_key", &form.private_key);
            fields.set_param("private_key_path", &form.private_key_path);
            fields.set_param("host_key", &form.host_key);
            fields.set_param("host_key_algorithms", &form.host_key_algorithms);
            fields.set_param("client_version", &form.client_version);
        }
        let link = match compose(&fields) {
            Ok(link) => link,
            Err(error) => {
                show_toast(&ui, error, 2, &s.toast_seq);
                return false;
            }
        };
        let mut updated = existing.unwrap_or_else(|| Profile::new(fields.name.clone(), protocol));
        updated.name = fields.name;
        updated.protocol = protocol;
        updated.address = fields.host;
        updated.port = fields.port;
        updated.link = Some(link);
        updated.raw = None;
        updated.enabled = form.enabled;
        if target.is_some() {
            h.post(Command::UpdateProfile(Box::new(updated)));
        } else {
            h.post(Command::AddProfile(Box::new(updated)));
        }
        s.refresh_profiles(&ui);
        true
    });

    let h = handle.clone();
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_toggle_favorite(move |id| {
        let Some(id) = parse_id(&id) else { return };
        let updated = {
            let mut profiles = s.raw_profiles.lock().expect("profiles lock");
            let Some(profile) = profiles.iter_mut().find(|profile| profile.id == id) else {
                return;
            };
            profile.favorite = !profile.favorite;
            profile.clone()
        };
        h.post(Command::UpdateProfile(Box::new(updated)));
        if let Some(ui) = weak.upgrade() {
            s.refresh_profiles(&ui);
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_copy_profile(move |id| {
        let Some(id) = parse_id(&id) else { return };
        let Some(ui) = weak.upgrade() else { return };
        let text = {
            let profiles = s.raw_profiles.lock().expect("profiles lock");
            let Some(profile) = profiles.iter().find(|profile| profile.id == id) else {
                return;
            };
            profile
                .link
                .clone()
                .or_else(|| profile.raw.clone())
                .unwrap_or_else(|| profile.endpoint())
        };
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text)) {
            Ok(()) => show_toast(&ui, "profile copied".to_owned(), 1, &s.toast_seq),
            Err(error) => show_toast(&ui, format!("clipboard: {error}"), 2, &s.toast_seq),
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_open_qr(move |id| {
        let Some(ui) = weak.upgrade() else { return };
        let Some(id) = parse_id(&id) else {
            show_toast(&ui, "select a profile first".to_owned(), 2, &s.toast_seq);
            return;
        };
        let profile = {
            let profiles = s.raw_profiles.lock().expect("profiles lock");
            profiles.iter().find(|profile| profile.id == id).cloned()
        };
        let Some(profile) = profile else {
            show_toast(&ui, "profile is gone".to_owned(), 2, &s.toast_seq);
            return;
        };
        let Some(link) = profile.link.clone() else {
            show_toast(&ui, "profile has no share link".to_owned(), 2, &s.toast_seq);
            return;
        };
        match ferrox_client::qr::png(&link) {
            Ok(bytes) => {
                let name = format!("ferrox-qr-{id}.png");
                let path = match private_temp_file(&name, &bytes) {
                    Ok(path) => path,
                    Err(error) => {
                        show_toast(&ui, format!("qr: {error}"), 2, &s.toast_seq);
                        return;
                    }
                };
                let loaded = slint::Image::load_from_path(&path);
                let _ = std::fs::remove_file(&path);
                match loaded {
                    Ok(image) => {
                        ui.set_qr_name(profile.name.into());
                        ui.set_qr_image(image);
                        ui.set_show_qr(true);
                    }
                    Err(error) => show_toast(&ui, format!("qr: {error}"), 2, &s.toast_seq),
                }
            }
            Err(error) => show_toast(&ui, format!("qr: {error}"), 2, &s.toast_seq),
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_sort_profiles(move |index| {
        *s.sort.lock().expect("sort lock") = index;
        if let Some(ui) = weak.upgrade() {
            s.refresh_profiles(&ui);
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_filter_profiles(move |text| {
        *s.profile_filter.lock().expect("profile filter lock") = text.to_string();
        if let Some(ui) = weak.upgrade() {
            s.refresh_profiles(&ui);
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_filter_logs(move |text| {
        *s.log_filter.lock().expect("log filter lock") = text.to_string();
        if let Some(ui) = weak.upgrade() {
            s.refresh_logs(&ui);
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_set_log_level_filter(move |level| {
        *s.log_level.lock().expect("log level lock") = level;
        if let Some(ui) = weak.upgrade() {
            s.refresh_logs(&ui);
        }
    });

    let h = handle.clone();
    ui.on_refresh_stats(move || h.post(Command::RefreshStats));

    let h = handle.clone();
    ui.on_reset_stats(move || h.post(Command::ResetStats));

    let h = handle.clone();
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_page_changed(move |page| {
        h.post(Command::SetStatsDetail(page == 3));
        if let Some(ui) = weak.upgrade() {
            if page == 7 {
                s.refresh_logs(&ui);
            } else if page == 0 {
                s.refresh_recent_logs(&ui);
            }
        }
    });

    let h = handle.clone();
    ui.on_import_text(move |text| {
        h.post(Command::ImportText {
            text: text.to_string(),
            subscription: None,
        });
    });
    let h = handle.clone();
    ui.on_import_file(move |path| {
        h.post(Command::ImportFile {
            path: path.to_string(),
        });
    });
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_paste_clipboard(move || {
        let Some(ui) = weak.upgrade() else { return };
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.get_text()) {
            Ok(text) => ui.set_import_text_value(text.into()),
            Err(error) => {
                show_toast(&ui, format!("clipboard: {error}"), 2, &s.toast_seq);
            }
        }
    });
    let h = handle.clone();
    ui.on_test_latency(move |id| {
        if let Some(id) = parse_id(&id) {
            h.post(Command::TestLatency(vec![id]));
        }
    });
    let h = handle.clone();
    ui.on_test_all(move || h.post(Command::TestLatency(Vec::new())));

    let h = handle.clone();
    ui.on_add_subscription(move |form| {
        let subscription = Subscription {
            id: 0,
            name: form.name.to_string(),
            url: form.url.to_string(),
            format: match form.format {
                1 => SubscriptionFormat::Clash,
                2 => SubscriptionFormat::SingBox,
                3 => SubscriptionFormat::Xray,
                _ => SubscriptionFormat::V2ray,
            },
            auto_update_minutes: u32::try_from(form.minutes).unwrap_or(0),
            enabled: true,
            ..Subscription::default()
        };
        h.post(Command::AddSubscription(Box::new(subscription)));
    });
    let h = handle.clone();
    let s = state.clone();
    ui.on_save_subscription(move |form| {
        let Some(id) = parse_id(&form.id) else { return };
        let enabled = s
            .raw_subscriptions
            .lock()
            .expect("subscriptions lock")
            .iter()
            .find(|subscription| subscription.id == id)
            .is_none_or(|subscription| subscription.enabled);
        let subscription = Subscription {
            id,
            name: form.name.to_string(),
            url: form.url.to_string(),
            format: match form.format {
                1 => SubscriptionFormat::Clash,
                2 => SubscriptionFormat::SingBox,
                3 => SubscriptionFormat::Xray,
                _ => SubscriptionFormat::V2ray,
            },
            auto_update_minutes: u32::try_from(form.minutes).unwrap_or(0),
            enabled,
            ..Subscription::default()
        };
        h.post(Command::SaveSubscription(Box::new(subscription)));
    });
    let h = handle.clone();
    let s = state.clone();
    ui.on_toggle_subscription(move |id| {
        let Some(id) = parse_id(&id) else { return };
        let subscription = {
            let mut subscriptions = s.raw_subscriptions.lock().expect("subscriptions lock");
            let Some(subscription) = subscriptions.iter_mut().find(|item| item.id == id) else {
                return;
            };
            subscription.enabled = !subscription.enabled;
            subscription.clone()
        };
        h.post(Command::SaveSubscription(Box::new(subscription)));
    });
    let h = handle.clone();
    ui.on_remove_subscription(move |id| {
        if let Some(id) = parse_id(&id) {
            h.post(Command::RemoveSubscription(id));
        }
    });
    let h = handle.clone();
    ui.on_update_subscription(move |id| {
        if let Some(id) = parse_id(&id) {
            h.post(Command::UpdateSubscription(id));
        }
    });
    let h = handle.clone();
    ui.on_update_all_subscriptions(move || h.post(Command::UpdateAllSubscriptions));

    let h = handle.clone();
    let settings = state.settings.clone();
    ui.on_save_settings(move |form| {
        let mut settings = settings.lock().expect("settings lock");
        settings.language = language_from_index(form.language);
        settings.theme = theme_from_index(form.theme);
        settings.mode = mode_from_index(form.mode);
        settings.system_proxy = form.system_proxy;
        settings.tun = form.tun;
        settings.tun_exclude = split_list(form.tun_exclude.as_str());
        settings.tun_mtu = normalize_tun_mtu(u16::try_from(form.tun_mtu).unwrap_or(0));
        settings.tun_stack = tun_stack_from_index(form.tun_stack);
        settings.local_socks_port = u16::try_from(form.socks_port).unwrap_or(10808);
        settings.local_http_port = u16::try_from(form.http_port).unwrap_or(10809);
        settings.local_mixed_port = u16::try_from(form.mixed_port).unwrap_or(10810);
        settings.local_socks_enabled = form.socks_enabled;
        settings.local_http_enabled = form.http_enabled;
        settings.local_mixed_enabled = form.mixed_enabled;
        settings.engine_socks_port = u16::try_from(form.engine_port).unwrap_or(0);
        settings.allow_lan = form.allow_lan;
        settings.proxy_username = form.proxy_username.to_string();
        settings.proxy_password = form.proxy_password.to_string();
        settings.autostart = form.autostart;
        settings.start_minimized = form.start_minimized;
        settings.auto_connect = form.auto_connect;
        settings.auto_reconnect = form.auto_reconnect;
        settings.auto_update_minutes = u32::try_from(form.auto_update_minutes).unwrap_or(0);
        settings.engine_path = optional(form.engine_path.as_str());
        settings.singbox_path = optional(form.singbox_path.as_str());
        settings.log_level = log_level_from_index(form.log_level);
        settings.latency_url = form.latency_url.to_string();
        settings.update_url = form.update_url.to_string();
        h.post(Command::UpdateSettings(Box::new(settings.clone())));
    });

    let h = handle.clone();
    let weak = ui.as_weak();
    ui.on_apply_lane(move || {
        let Some(ui) = weak.upgrade() else { return };
        h.post(Command::SetLane(Box::new(lane_from_ui(&ui))));
    });
    let h = handle.clone();
    let weak = ui.as_weak();
    ui.on_quick_lane(move |index| {
        let Some(ui) = weak.upgrade() else { return };
        let kind = lane_kind_from_index(index);
        if kind.is_off() {
            return;
        }
        if kind.needs_region() {
            h.post(Command::FetchLaneRegions(kind));
        }
        if kind == LaneKind::Foxy && ui.get_foxy_email().trim().is_empty() {
            ui.set_show_foxy(true);
            return;
        }
        let mut lane = lane_from_ui(&ui);
        lane.kind = kind;
        h.post(Command::QuickConnectLane(Box::new(lane)));
    });
    let h = handle.clone();
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_connect_foxy(move || {
        let Some(ui) = weak.upgrade() else { return };
        let account = FoxyAccount {
            email: ui.get_foxy_email().trim().to_owned(),
            password: ui.get_foxy_password().to_string(),
        };
        if account.email.is_empty() || account.password.is_empty() {
            show_toast(
                &ui,
                "Enter the Foxy email and password, or paste a link/config.".to_owned(),
                2,
                &s.toast_seq,
            );
            return;
        }
        ui.set_foxy_password("".into());
        ui.set_show_foxy(false);
        h.post(Command::ConnectFoxy(Box::new(account)));
    });
    let h = handle.clone();
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_connect_foxy_text(move |text| {
        let Some(ui) = weak.upgrade() else { return };
        let text = text.trim().to_owned();
        if text.is_empty() {
            show_toast(
                &ui,
                "Paste a Foxy link or config first.".to_owned(),
                2,
                &s.toast_seq,
            );
            return;
        }
        ui.set_foxy_password("".into());
        ui.set_foxy_text("".into());
        ui.set_show_foxy(false);
        h.post(Command::ConnectFoxyText(text));
    });
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_paste_foxy(move || {
        let Some(ui) = weak.upgrade() else { return };
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.get_text()) {
            Ok(text) => ui.set_foxy_text(text.into()),
            Err(error) => show_toast(&ui, format!("clipboard: {error}"), 2, &s.toast_seq),
        }
    });
    let h = handle.clone();
    ui.on_fetch_lane_regions(move |index| {
        h.post(Command::FetchLaneRegions(lane_kind_from_index(index)));
    });
    let weak = ui.as_weak();
    ui.on_select_lane_region(move |value| {
        let Some(ui) = weak.upgrade() else { return };
        if value == "Automatic" {
            ui.set_lane_region("".into());
            return;
        }
        let code = value.split(" — ").next().unwrap_or(&value);
        ui.set_lane_region(code.into());
    });
    let h = handle.clone();
    let weak = ui.as_weak();
    ui.on_save_foxy_account(move || {
        let Some(ui) = weak.upgrade() else { return };
        let account = FoxyAccount {
            email: ui.get_foxy_email().to_string(),
            password: ui.get_foxy_password().to_string(),
        };
        ui.set_foxy_password("".into());
        h.post(Command::SaveFoxyAccount(Box::new(account)));
    });

    let h = handle.clone();
    ui.on_check_update(move || h.post(Command::CheckUpdate));

    let h = handle.clone();
    ui.on_check_exit(move || h.post(Command::CheckExit));

    let h = handle.clone();
    ui.on_tool_uuid(move || h.post(Command::GenerateUuid));

    let h = handle.clone();
    ui.on_tool_wg(move || h.post(Command::GenerateWgKeys));

    let h = handle.clone();
    let settings = state.settings.clone();
    ui.on_save_dns(move |form| {
        let dns = DnsSettings {
            servers: split_list(form.servers.as_str()),
            doh_servers: split_list(form.doh.as_str()),
            dot_servers: split_list(form.dot.as_str()),
            fake_dns: form.fake_dns,
            cache: form.cache,
            split: form.split,
            tun_dns_hijack: form.tun_hijack,
            tun_dns_hijack_address: form.tun_hijack_address.to_string(),
            strategy: dns_strategy_from_index(form.strategy),
            parallel_query: form.parallel_query,
            disable_fallback: form.disable_fallback,
            serve_stale: form.serve_stale,
            use_system_hosts: form.use_system_hosts,
            hosts: split_list(form.hosts.as_str()),
        };
        settings.lock().expect("settings lock").dns = dns.clone();
        h.post(Command::SetDns(dns));
    });

    let h = handle.clone();
    let settings = state.settings.clone();
    ui.on_add_route(move |form| {
        let rule = RoutingRule::new(
            route_kind_from_index(form.kind),
            form.value.to_string(),
            route_action_from_index(form.action),
        );
        let mut settings = settings.lock().expect("settings lock");
        settings.routing.push(rule);
        let rules = settings.routing.clone();
        drop(settings);
        h.post(Command::SetRouting(rules));
    });
    let h = handle.clone();
    let settings = state.settings.clone();
    ui.on_remove_route(move |index| {
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        let mut settings = settings.lock().expect("settings lock");
        if index < settings.routing.len() {
            settings.routing.remove(index);
        }
        let rules = settings.routing.clone();
        drop(settings);
        h.post(Command::SetRouting(rules));
    });
    let h = handle.clone();
    let settings = state.settings.clone();
    ui.on_toggle_route(move |index| {
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        let rules = {
            let mut settings = settings.lock().expect("settings lock");
            let Some(rule) = settings.routing.get_mut(index) else {
                return;
            };
            rule.enabled = !rule.enabled;
            settings.routing.clone()
        };
        h.post(Command::SetRouting(rules));
    });
    let h = handle.clone();
    let settings = state.settings.clone();
    ui.on_move_route(move |index, delta| {
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        let rules = {
            let mut settings = settings.lock().expect("settings lock");
            let delta = isize::try_from(delta).unwrap_or(0);
            let target = index.checked_add_signed(delta).unwrap_or(usize::MAX);
            if index >= settings.routing.len() || target >= settings.routing.len() {
                return;
            }
            settings.routing.swap(index, target);
            settings.routing.clone()
        };
        h.post(Command::SetRouting(rules));
    });

    let h = handle.clone();
    ui.on_validate_config(move |text, format| {
        h.post(Command::ValidateConfig {
            text: text.to_string(),
            format: format.to_string(),
        });
    });
    let h = handle.clone();
    ui.on_connect_raw(move |text, format| {
        h.post(Command::ConnectRaw {
            text: text.to_string(),
            format: format.to_string(),
        });
    });
    let h = handle.clone();
    ui.on_backup(move || h.post(Command::Backup(String::new())));
    let h = handle.clone();
    ui.on_restore(move |path| h.post(Command::Restore(path.to_string())));
    let h = handle.clone();
    ui.on_export_profiles(move |path| h.post(Command::ExportProfiles(path.to_string())));
    let h = handle.clone();
    ui.on_clear_logs(move || h.post(Command::ClearLogs));
    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_copy_logs(move || {
        let Some(ui) = weak.upgrade() else { return };
        let query = s.log_filter.lock().expect("log filter lock").to_lowercase();
        let level = *s.log_level.lock().expect("log level lock");
        let text = {
            let logs = s.logs.lock().expect("logs lock");
            logs.iter()
                .filter(|item| {
                    level_matches(level, &item.row.level)
                        && (query.is_empty() || item.search.contains(&query))
                })
                .map(|item| {
                    format!(
                        "{} {} {}: {}",
                        item.row.time, item.row.level, item.row.source, item.row.message
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text)) {
            Ok(()) => show_toast(&ui, "logs copied".to_owned(), 1, &s.toast_seq),
            Err(error) => show_toast(&ui, format!("clipboard: {error}"), 2, &s.toast_seq),
        }
    });

    let s = state.clone();
    let weak = ui.as_weak();
    ui.on_copy_diagnostics(move || {
        let Some(ui) = weak.upgrade() else { return };
        let mode = match ui.get_mode_index() {
            0 => "system proxy",
            1 => "TUN",
            _ => "manual",
        };
        let on_off = |enabled: bool| if enabled { "on" } else { "off" };
        let text = format!(
            "ferrox diagnostics\nmode: {mode}\nsocks: {} ({})\nhttp: {} ({})\nmixed: {} ({})\nengine port: {}\nlane: {}{}{}\nengine: {}\nlast error: {}",
            ui.get_socks_port(),
            on_off(ui.get_socks_enabled()),
            ui.get_http_port(),
            on_off(ui.get_http_enabled()),
            ui.get_mixed_port(),
            on_off(ui.get_mixed_enabled()),
            ui.get_engine_port(),
            ui.get_lane_name().as_str(),
            if ui.get_lane_region().is_empty() {
                String::new()
            } else {
                format!(" · {}", ui.get_lane_region().as_str())
            },
            if ui.get_lane_city().is_empty() {
                String::new()
            } else {
                format!(" / {}", ui.get_lane_city().as_str())
            },
            ui.get_engine().as_str(),
            ui.get_failed_message().as_str(),
        );
        match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text)) {
            Ok(()) => show_toast(&ui, "diagnostics copied".to_owned(), 1, &s.toast_seq),
            Err(error) => show_toast(&ui, format!("clipboard: {error}"), 2, &s.toast_seq),
        }
    });

    let h = handle.clone();
    ui.on_set_language(move |value| h.post(Command::SetLanguage(language_from_label(&value))));
    let h = handle.clone();
    ui.on_set_theme(move |value| h.post(Command::SetTheme(theme_from_label(&value))));
    let h = handle.clone();
    ui.on_set_mode(move |value| h.post(Command::SetMode(mode_from_label(&value))));
    let h = handle.clone();
    ui.on_toggle_system_proxy(move |on| h.post(Command::SetSystemProxy(on)));
    let h = handle.clone();
    ui.on_toggle_tun(move |on| h.post(Command::SetTun(on)));
}

#[allow(clippy::too_many_lines)]
fn apply_event(ui: &AppWindow, event: Event, state: &State) -> bool {
    let mut logs_changed = false;
    match event {
        Event::Ready => {
            let language = current_language(state);
            ui.set_status(ferrox_client::i18n::t(language, "ready").into());
        }
        Event::Profiles(list) => {
            *state.raw_profiles.lock().expect("profiles lock") = list;
            state.refresh_profiles(ui);
        }
        Event::Subscriptions(list) => {
            let rows: Vec<SubscriptionRow> = list.iter().map(subscription_row).collect();
            ui.set_subscriptions(ModelRc::new(VecModel::from(rows)));
            *state.raw_subscriptions.lock().expect("subscriptions lock") = list;
        }
        Event::Settings(value) => {
            apply_settings(ui, &value);
            let start_minimized = value.start_minimized;
            let profiles_changed = {
                let mut settings = state.settings.lock().expect("settings lock");
                let changed = settings.selected_profile != value.selected_profile
                    || settings.lane != value.lane;
                *settings = *value;
                changed
            };
            if profiles_changed {
                state.refresh_profiles(ui);
            }
            if state.startup.swap(false, Ordering::Relaxed) && start_minimized {
                let _ = ui.hide();
            }
        }
        Event::State(value) => {
            state.connected.store(
                matches!(value, ConnectionState::Connected),
                Ordering::Relaxed,
            );
            if !matches!(value, ConnectionState::Connected) {
                ui.set_exit_info("".into());
            }
            apply_state(ui, &value, current_language(state));
        }
        Event::Stats(snapshot) => apply_stats(ui, &snapshot, state),
        Event::Log(entry) => {
            let mut logs = state.logs.lock().expect("logs lock");
            logs.push_back(log_item(&entry));
            while logs.len() > 600 {
                logs.pop_front();
            }
            logs_changed = true;
        }
        Event::Logs(list) => {
            let mut rows: VecDeque<LogItem> = list.iter().map(log_item).collect();
            let excess = rows.len().saturating_sub(600);
            rows.drain(..excess);
            *state.logs.lock().expect("logs lock") = rows;
            logs_changed = true;
        }
        Event::LogsCleared => {
            state.logs.lock().expect("logs lock").clear();
            logs_changed = true;
        }
        Event::Toast { level, message } => {
            let prefix = match level {
                ferrox_client::ToastLevel::Error => "Error: ",
                ferrox_client::ToastLevel::Warning => "Warning: ",
                ferrox_client::ToastLevel::Success => "Done: ",
                ferrox_client::ToastLevel::Info => "",
            };
            let tint = match level {
                ferrox_client::ToastLevel::Error | ferrox_client::ToastLevel::Warning => 2,
                ferrox_client::ToastLevel::Success => 1,
                ferrox_client::ToastLevel::Info => 0,
            };
            show_toast(ui, format!("{prefix}{message}"), tint, &state.toast_seq);
        }
        Event::FoxyAccount { email } => {
            ui.set_foxy_email(email.into());
        }
        Event::LaneRegions { kind: _, regions } => {
            let mut codes: Vec<slint::SharedString> = Vec::with_capacity(regions.len() + 1);
            codes.push("Automatic".into());
            codes.extend(regions.iter().map(|region| {
                if region.name.is_empty() || region.name == region.code {
                    region.code.clone()
                } else {
                    format!("{} — {}", region.code, region.name)
                }
                .into()
            }));
            ui.set_lane_regions(ModelRc::new(VecModel::from(codes)));
        }
        Event::Update {
            current,
            latest,
            url,
        } => apply_update(ui, &current, &latest, &url, state),
        Event::ToolOutput { title, text } => {
            // Clipboard work happens in the event pump; this arm is only a defensive fallback.
            show_toast(ui, format!("{title}: {text}"), 1, &state.toast_seq);
        }
        Event::ExitInfo {
            ip,
            country,
            warp,
            latency_ms,
        } => {
            let mut label = ip.clone();
            if !country.is_empty() {
                label.push_str(" · ");
                label.push_str(&country);
            }
            if warp {
                label.push_str(" · WARP");
            }
            label.push_str(" · ");
            label.push_str(&latency_ms.to_string());
            label.push_str(" ms");
            ui.set_exit_info(label.into());
        }
        Event::Error(message) => {
            ui.set_status(message.clone().into());
            show_toast(ui, message, 2, &state.toast_seq);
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
            ui.set_engine(
                format!(
                    "pid {pid} · socks {} · http {} · mixed {}",
                    listener(socks_port),
                    listener(http_port),
                    listener(mixed_port)
                )
                .into(),
            );
            let front = if socks_port != 0 {
                socks_port
            } else if mixed_port != 0 {
                mixed_port
            } else {
                http_port
            };
            ui.set_status(format!("Engine ready on 127.0.0.1:{front}").into());
        }
        Event::Diagnostics(text) => {
            ui.set_diagnostics_message(text.into());
        }
        Event::ConfigValid { ok, message } => {
            ui.set_config_status(if ok { "valid".to_owned() } else { message }.into());
        }
        Event::Shutdown => {
            let language = current_language(state);
            ui.set_status(ferrox_client::i18n::t(language, "stopped").into());
        }
    }
    logs_changed
}

fn apply_update(ui: &AppWindow, current: &str, latest: &str, url: &str, state: &State) {
    if latest == current || latest.is_empty() {
        show_toast(ui, format!("up to date: {current}"), 1, &state.toast_seq);
    } else {
        show_toast(
            ui,
            format!("update {latest} available (current {current}) · {url}"),
            0,
            &state.toast_seq,
        );
    }
}

fn refresh_logs_for_page(ui: &AppWindow, state: &State) {
    match ui.get_page() {
        0 => state.refresh_recent_logs(ui),
        // The full log model rebuilds up to 600 rows: during a startup burst that lands on every event batch and thrashes layout. Coalesce to ~10 Hz; the next batch refreshes again.
        7 => {
            let mut last = state.last_log_refresh.lock().expect("log refresh lock");
            let due = last.is_none_or(|at| at.elapsed() >= Duration::from_millis(100));
            if due {
                *last = Some(Instant::now());
                drop(last);
                state.refresh_logs(ui);
            }
        }
        _ => {}
    }
}

fn apply_stats(ui: &AppWindow, snapshot: &ferrox_client::Stats, state: &State) {
    let key = (
        snapshot.down_speed,
        snapshot.up_speed,
        snapshot.down_bytes,
        snapshot.up_bytes,
        snapshot.active_connections,
        snapshot.total_connections,
        snapshot.started_ms,
        if snapshot.started_ms == 0 {
            0
        } else {
            now_ms() / 1000
        },
    );
    let changed = {
        let mut last = state.last_stats.lock().expect("stats signature lock");
        if last.as_ref() == Some(&key) {
            false
        } else {
            *last = Some(key);
            true
        }
    };
    if changed {
        ui.set_down_speed(format_speed(snapshot.down_speed).into());
        ui.set_up_speed(format_speed(snapshot.up_speed).into());
        ui.set_down_total(format_bytes(snapshot.down_bytes).into());
        ui.set_up_total(format_bytes(snapshot.up_bytes).into());
        ui.set_connections(snapshot.active_connections.to_string().into());
        ui.set_total_connections(snapshot.total_connections.to_string().into());
        let uptime = if snapshot.started_ms == 0 {
            "0s".to_owned()
        } else {
            format_duration(now_ms().saturating_sub(snapshot.started_ms))
        };
        ui.set_uptime(uptime.into());
    }
    push_history(&state.down_history, snapshot.down_speed);
    push_history(&state.up_history, snapshot.up_speed);
    if ui.get_page() == 0 {
        let (down, up) = normalized_histories(&state.down_history, &state.up_history);
        let mut cached = state.history_models.lock().expect("history model lock");
        if cached
            .as_ref()
            .is_none_or(|(cached_down, cached_up)| cached_down != &down || cached_up != &up)
        {
            *cached = Some((down.clone(), up.clone()));
            drop(cached);
            ui.set_down_history(ModelRc::new(VecModel::from(down)));
            ui.set_up_history(ModelRc::new(VecModel::from(up)));
        }
    }
    if ui.get_page() == 3 {
        let signature: ConnectionsKey = (
            snapshot.connections.len(),
            snapshot.up_bytes,
            snapshot.down_bytes,
            snapshot.total_connections,
            now_ms() / 1_000,
        );
        let mut cached = state
            .connections_sig
            .lock()
            .expect("connections signature lock");
        if cached.as_ref() != Some(&signature) {
            *cached = Some(signature);
            drop(cached);
            let rows: Vec<ConnectionRow> =
                snapshot.connections.iter().map(connection_row).collect();
            ui.set_connections_model(ModelRc::new(VecModel::from(rows)));
        }
    }
}

fn show_toast(ui: &AppWindow, message: String, level: i32, seq: &Arc<AtomicU64>) {
    let id = seq.fetch_add(1, Ordering::Relaxed) + 1;
    ui.set_toast(message.into());
    ui.set_toast_level(level);
    let weak = ui.as_weak();
    let seq = Arc::clone(seq);
    slint::Timer::single_shot(Duration::from_secs(3), move || {
        if seq.load(Ordering::Relaxed) == id
            && let Some(ui) = weak.upgrade()
        {
            ui.set_toast("".into());
        }
    });
}

fn lane_kind_index(kind: LaneKind) -> i32 {
    match kind {
        LaneKind::Off => 0,
        LaneKind::Foxy => 1,
        LaneKind::Veepn => 2,
        LaneKind::Psiphon => 3,
        LaneKind::PsiphonCdn => 4,
        LaneKind::Opera => 5,
        LaneKind::Warp => 6,
    }
}

fn lane_kind_from_index(index: i32) -> LaneKind {
    LaneKind::ALL
        .get(usize::try_from(index).unwrap_or(0))
        .copied()
        .unwrap_or_default()
}

fn lane_carrier_index(carrier: &str) -> i32 {
    match carrier {
        "h2" => 1,
        "h1" => 2,
        "h3" => 3,
        _ => 0,
    }
}

fn lane_warp_mode_index(mode: &str) -> i32 {
    match mode {
        "wireguard" => 1,
        "masque" => 2,
        "gool" => 3,
        "gool-classic" => 4,
        "mim" => 5,
        _ => 0,
    }
}

fn lane_udp_index(via: &str) -> i32 {
    match via {
        "direct" => 1,
        "block" => 2,
        "warp" => 3,
        "psiphon" => 4,
        "psiphon-cdn" => 5,
        _ => 0,
    }
}

fn lane_from_ui(ui: &AppWindow) -> LaneSettings {
    LaneSettings {
        kind: lane_kind_from_index(ui.get_lane_kind_index()),
        region: ui.get_lane_region().to_string(),
        city: ui.get_lane_city().to_string(),
        carrier: ["auto", "h2", "h1", "h3"][usize::try_from(ui.get_lane_carrier_index())
            .unwrap_or(0)
            .min(3)]
        .to_owned(),
        warp_mode: ["auto", "wireguard", "masque", "gool", "gool-classic", "mim"][usize::try_from(
            ui.get_lane_warp_mode_index(),
        )
        .unwrap_or(0)
        .min(5)]
        .to_owned(),
        chain_warp: ui.get_lane_chain_warp(),
        udp_via: ["", "direct", "block", "warp", "psiphon", "psiphon-cdn"]
            [usize::try_from(ui.get_lane_udp_index()).unwrap_or(0).min(5)]
        .to_owned(),
        psiphon_protocol: ui.get_lane_psiphon_protocol().to_string(),
        bind_interface: ui.get_lane_bind_interface().to_string(),
    }
}

fn apply_settings(ui: &AppWindow, settings: &Settings) {
    apply_labels(ui, settings.language);
    ui.set_language_index(language_index(settings.language));
    ui.set_theme_index(theme_index(settings.theme));
    ui.set_mode_index(mode_index(settings.mode));
    ui.set_mode_label(mode_name(settings.mode).into());
    ui.set_system_proxy(settings.system_proxy);
    ui.set_tun(settings.tun);
    ui.set_tun_exclude(settings.tun_exclude.join(", ").into());
    ui.set_tun_mtu(i32::from(settings.tun_mtu));
    ui.set_tun_stack_index(tun_stack_index(&settings.tun_stack));
    ui.set_socks_port(i32::from(settings.local_socks_port));
    ui.set_http_port(i32::from(settings.local_http_port));
    ui.set_mixed_port(i32::from(settings.local_mixed_port));
    ui.set_socks_enabled(settings.local_socks_enabled);
    ui.set_http_enabled(settings.local_http_enabled);
    ui.set_mixed_enabled(settings.local_mixed_enabled);
    ui.set_engine_port(i32::from(settings.engine_socks_port));
    ui.set_allow_lan(settings.allow_lan);
    ui.set_proxy_username(settings.proxy_username.clone().into());
    ui.set_proxy_password(settings.proxy_password.clone().into());
    ui.set_autostart(settings.autostart);
    ui.set_start_minimized(settings.start_minimized);
    ui.set_auto_connect(settings.auto_connect);
    ui.set_auto_reconnect(settings.auto_reconnect);
    ui.set_auto_update_minutes(i32::try_from(settings.auto_update_minutes).unwrap_or(0));
    ui.set_engine_path(settings.engine_path.clone().unwrap_or_default().into());
    ui.set_singbox_path(settings.singbox_path.clone().unwrap_or_default().into());
    ui.set_log_level_index(log_level_index(settings.log_level));
    ui.set_latency_url(settings.latency_url.clone().into());
    ui.set_update_url(settings.update_url.clone().into());
    ui.set_lane_kind_index(lane_kind_index(settings.lane.kind));
    ui.set_lane_name(settings.lane.kind.label().into());
    ui.set_lane_region(settings.lane.region.clone().into());
    ui.set_lane_city(settings.lane.city.clone().into());
    ui.set_lane_carrier_index(lane_carrier_index(&settings.lane.carrier));
    ui.set_lane_warp_mode_index(lane_warp_mode_index(&settings.lane.warp_mode));
    ui.set_lane_chain_warp(settings.lane.chain_warp);
    ui.set_lane_udp_index(lane_udp_index(&settings.lane.udp_via));
    ui.set_lane_psiphon_protocol(settings.lane.psiphon_protocol.clone().into());
    ui.set_lane_bind_interface(settings.lane.bind_interface.clone().into());
    ui.set_dns_servers(settings.dns.servers.join(", ").into());
    ui.set_dns_doh(settings.dns.doh_servers.join(", ").into());
    ui.set_dns_dot(settings.dns.dot_servers.join(", ").into());
    ui.set_dns_fake(settings.dns.fake_dns);
    ui.set_dns_cache(settings.dns.cache);
    ui.set_dns_split(settings.dns.split);
    ui.set_dns_tun_hijack(settings.dns.tun_dns_hijack);
    ui.set_dns_tun_hijack_address(settings.dns.tun_dns_hijack_address.clone().into());
    ui.set_dns_strategy_index(dns_strategy_index(&settings.dns.strategy));
    ui.set_dns_parallel_query(settings.dns.parallel_query);
    ui.set_dns_disable_fallback(settings.dns.disable_fallback);
    ui.set_dns_serve_stale(settings.dns.serve_stale);
    ui.set_dns_use_system_hosts(settings.dns.use_system_hosts);
    ui.set_dns_hosts(settings.dns.hosts.join(", ").into());
    let rows: Vec<RouteRow> = settings
        .routing
        .iter()
        .map(|rule| RouteRow {
            kind: route_kind_label(rule.kind).into(),
            value: rule.value.clone().into(),
            action: route_action_label(rule.action).into(),
            enabled: rule.enabled,
        })
        .collect();
    ui.set_routes(ModelRc::new(VecModel::from(rows)));
    ui.global::<Theme>()
        .set_force_dark(matches!(settings.theme, AppTheme::Dark));
    ui.global::<Theme>()
        .set_force_light(matches!(settings.theme, AppTheme::Light));
}

fn apply_labels(ui: &AppWindow, language: Language) {
    let t = |key| ferrox_client::i18n::t(language, key);
    ui.set_label_home(t("home").into());
    ui.set_label_profiles(t("profiles").into());
    ui.set_label_subscriptions(t("subscriptions").into());
    ui.set_label_traffic(t("traffic").into());
    ui.set_label_routing(t("routing").into());
    ui.set_label_dns(t("dns").into());
    ui.set_label_settings(t("settings").into());
    ui.set_label_logs(t("logs").into());
    ui.set_label_connect(t("connect").into());
    ui.set_label_disconnect(t("disconnect").into());
    ui.set_label_cancel(t("cancel").into());
    ui.set_label_connecting(t("connecting").into());
    ui.set_label_connected(t("connected").into());
    ui.set_label_disconnected(t("disconnected").into());
    ui.set_label_failed(t("failed").into());
    ui.set_label_protected(t("protected").into());
    ui.set_label_not_protected(t("not_protected").into());
    ui.set_label_ready(t("ready").into());
    ui.set_label_stopped(t("stopped").into());
}

fn current_language(state: &State) -> Language {
    state.settings.lock().expect("settings lock").language
}

fn apply_state(ui: &AppWindow, state: &ConnectionState, language: Language) {
    let t = |key| ferrox_client::i18n::t(language, key);
    match state {
        ConnectionState::Disconnected => {
            ui.set_connected(false);
            ui.set_connecting(false);
            ui.set_failed_message("".into());
            ui.set_status(t("disconnected").into());
            ui.set_uptime("0s".into());
        }
        ConnectionState::Connecting => {
            ui.set_connected(false);
            ui.set_connecting(true);
            ui.set_status(t("connecting").into());
        }
        ConnectionState::Connected => {
            ui.set_connected(true);
            ui.set_connecting(false);
            ui.set_failed_message("".into());
            ui.set_status(t("connected").into());
        }
        ConnectionState::Disconnecting => {
            ui.set_connected(false);
            ui.set_connecting(true);
            ui.set_status("Stopping…".into());
        }
        ConnectionState::Failed(message) => {
            ui.set_connected(false);
            ui.set_connecting(false);
            ui.set_failed_message(message.clone().into());
            ui.set_status(message.clone().into());
            ui.set_uptime("0s".into());
        }
    }
}

fn push_history(history: &Shared<Vec<u64>>, value: u64) {
    let mut history = history.lock().expect("history lock");
    if history.len() == 48 {
        history.remove(0);
    }
    history.push(value);
}

#[allow(clippy::cast_precision_loss)]
fn normalized_histories(down: &Shared<Vec<u64>>, up: &Shared<Vec<u64>>) -> (Vec<f32>, Vec<f32>) {
    let down = down.lock().expect("history lock");
    let up = up.lock().expect("history lock");
    let max = down
        .iter()
        .chain(up.iter())
        .copied()
        .max()
        .unwrap_or(0)
        .max(1) as f32;
    let normalize = |values: &[u64]| {
        values
            .iter()
            .map(|value| (*value as f32 / max).clamp(0.0, 1.0))
            .collect()
    };
    (normalize(&down), normalize(&up))
}

fn profile_matches(profile: &Profile, query: &str) -> bool {
    query.is_empty()
        || profile.name.to_lowercase().contains(query)
        || profile.address.to_lowercase().contains(query)
        || profile.endpoint().to_lowercase().contains(query)
        || profile.protocol.label().to_lowercase().contains(query)
}

fn level_matches(filter: i32, level: &str) -> bool {
    match filter {
        1 => level == "error",
        2 => level == "warn",
        3 => level == "info",
        4 => level == "debug",
        5 => level == "trace",
        _ => true,
    }
}

fn sort_profiles(list: &mut [&Profile], sort: i32) {
    list.sort_by(|a, b| {
        b.favorite.cmp(&a.favorite).then_with(|| match sort {
            1 => a
                .latency_ms
                .unwrap_or(u32::MAX)
                .cmp(&b.latency_ms.unwrap_or(u32::MAX)),
            2 => a.protocol.label().cmp(b.protocol.label()),
            3 => b.last_used.unwrap_or(0).cmp(&a.last_used.unwrap_or(0)),
            _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        })
    });
}

fn profile_row(profile: &Profile, selected: Option<u64>) -> ProfileRow {
    ProfileRow {
        id: profile.id.to_string().into(),
        name: profile.name.clone().into(),
        protocol: profile.protocol.label().into(),
        endpoint: profile.endpoint().into(),
        address: profile.address.clone().into(),
        port: i32::from(profile.port),
        latency: format_latency(profile.latency_ms).into(),
        latency_color: latency_color(profile.latency_ms),
        subscription: profile
            .subscription
            .map_or_else(String::new, |id| id.to_string())
            .into(),
        favorite: profile.favorite,
        enabled: profile.enabled,
        selected: selected == Some(profile.id),
    }
}

fn latency_color(ms: Option<u32>) -> Color {
    match ms {
        Some(ms) if ms <= 100 => Color::from_rgb_u8(34, 197, 94),
        Some(ms) if ms <= 300 => Color::from_rgb_u8(245, 158, 11),
        Some(_) => Color::from_rgb_u8(239, 68, 68),
        None => Color::from_rgb_u8(139, 147, 167),
    }
}

fn connection_row(connection: &ferrox_client::ConnectionStat) -> ConnectionRow {
    ConnectionRow {
        id: connection.id.to_string().into(),
        target: connection.target.clone().into(),
        age: format_duration(now_ms().saturating_sub(connection.started_ms)).into(),
        up: format_bytes(connection.up_bytes).into(),
        down: format_bytes(connection.down_bytes).into(),
    }
}

fn subscription_row(subscription: &Subscription) -> SubscriptionRow {
    SubscriptionRow {
        id: subscription.id.to_string().into(),
        name: subscription.name.clone().into(),
        url: subscription.url.clone().into(),
        format: match subscription.format {
            SubscriptionFormat::V2ray => "v2rayN".into(),
            SubscriptionFormat::Clash => "Clash".into(),
            SubscriptionFormat::SingBox => "sing-box".into(),
            SubscriptionFormat::Xray => "xray".into(),
        },
        minutes: i32::try_from(subscription.auto_update_minutes).unwrap_or(0),
        last: subscription
            .last_updated
            .map_or_else(|| "never".to_owned(), format_time)
            .into(),
        count: i32::try_from(subscription.profile_count).unwrap_or(0),
        enabled: subscription.enabled,
    }
}

fn log_item(entry: &ferrox_client::LogEntry) -> LogItem {
    let row = LogRow {
        time: format_time(entry.at_ms).into(),
        level: entry.level.label().into(),
        source: entry.source.clone().into(),
        message: entry.message.clone().into(),
    };
    let search = format!("{} {} {}", row.level, row.source, row.message).to_lowercase();
    LogItem { row, search }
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
        format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60)
    }
}

fn parse_id(value: &str) -> Option<u64> {
    value.parse().ok()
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

fn protocol_at(index: i32) -> Protocol {
    usize::try_from(index)
        .ok()
        .and_then(|index| PROTOCOLS.get(index).copied())
        .unwrap_or(Protocol::Vless)
}

fn protocol_index(protocol: Protocol) -> i32 {
    PROTOCOLS
        .iter()
        .position(|candidate| *candidate == protocol)
        .map_or(0, |index| i32::try_from(index).unwrap_or(0))
}

fn optional(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn tun_stack_from_index(index: i32) -> String {
    match index {
        1 => "mixed",
        2 => "system",
        _ => "gvisor",
    }
    .to_owned()
}

fn tun_stack_index(value: &str) -> i32 {
    match value {
        "mixed" => 1,
        "system" => 2,
        _ => 0,
    }
}

fn dns_strategy_from_index(index: i32) -> String {
    match index {
        1 => "UseIPv4",
        2 => "UseIPv6",
        3 => "UseSystem",
        _ => "UseIP",
    }
    .to_owned()
}

fn dns_strategy_index(value: &str) -> i32 {
    match value {
        "UseIPv4" => 1,
        "UseIPv6" => 2,
        "UseSystem" => 3,
        _ => 0,
    }
}

fn language_index(language: Language) -> i32 {
    match language {
        Language::English => 0,
        Language::Persian => 1,
        Language::Chinese => 2,
        Language::Russian => 3,
        Language::Spanish => 4,
        Language::Arabic => 5,
    }
}

fn language_from_index(index: i32) -> Language {
    match index {
        1 => Language::Persian,
        2 => Language::Chinese,
        3 => Language::Russian,
        4 => Language::Spanish,
        5 => Language::Arabic,
        _ => Language::English,
    }
}

fn language_from_label(value: &str) -> Language {
    match value {
        "فارسی" => Language::Persian,
        "简体中文" | "中文" => Language::Chinese,
        "Русский" => Language::Russian,
        "Español" => Language::Spanish,
        "العربية" => Language::Arabic,
        _ => Language::English,
    }
}

fn theme_index(theme: AppTheme) -> i32 {
    match theme {
        AppTheme::System => 0,
        AppTheme::Light => 1,
        AppTheme::Dark => 2,
    }
}

fn theme_from_index(index: i32) -> AppTheme {
    match index {
        1 => AppTheme::Light,
        2 => AppTheme::Dark,
        _ => AppTheme::System,
    }
}

fn theme_from_label(value: &str) -> AppTheme {
    match value {
        "Light" => AppTheme::Light,
        "Dark" => AppTheme::Dark,
        _ => AppTheme::System,
    }
}

fn mode_index(mode: ProxyMode) -> i32 {
    match mode {
        ProxyMode::System => 0,
        ProxyMode::Tun => 1,
        ProxyMode::Manual => 2,
    }
}

fn mode_name(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::System => "Local proxy",
        ProxyMode::Tun => "TUN",
        ProxyMode::Manual => "Manual",
    }
}

fn mode_from_index(index: i32) -> ProxyMode {
    match index {
        1 => ProxyMode::Tun,
        2 => ProxyMode::Manual,
        _ => ProxyMode::System,
    }
}

fn mode_from_label(value: &str) -> ProxyMode {
    match value {
        "TUN" => ProxyMode::Tun,
        "Manual" => ProxyMode::Manual,
        _ => ProxyMode::System,
    }
}

fn log_level_index(level: LogLevel) -> i32 {
    match level {
        LogLevel::Trace => 0,
        LogLevel::Debug => 1,
        LogLevel::Info => 2,
        LogLevel::Warn => 3,
        LogLevel::Error => 4,
    }
}

fn log_level_from_index(index: i32) -> LogLevel {
    match index {
        0 => LogLevel::Trace,
        1 => LogLevel::Debug,
        3 => LogLevel::Warn,
        4 => LogLevel::Error,
        _ => LogLevel::Info,
    }
}

fn route_kind_from_index(index: i32) -> RouteKind {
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

fn route_action_from_index(index: i32) -> RouteAction {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, host: &str) -> Profile {
        Profile {
            name: name.to_owned(),
            address: host.to_owned(),
            port: 443,
            ..Profile::default()
        }
    }

    #[test]
    fn profile_filter_matches_name_host_and_protocol() {
        let item = profile("Tokyo edge", "jp.example.com");
        assert!(profile_matches(&item, ""));
        assert!(profile_matches(&item, "tokyo"));
        assert!(profile_matches(&item, "example"));
        assert!(profile_matches(&item, "custom"));
        assert!(!profile_matches(&item, "berlin"));
    }

    #[test]
    fn log_filter_respects_level_and_text() {
        let item = log_item(&ferrox_client::LogEntry {
            at_ms: 0,
            level: LogLevel::Warn,
            source: "engine".to_owned(),
            message: "handshake timed out".to_owned(),
        });
        assert!(level_matches(0, &item.row.level));
        assert!(level_matches(2, &item.row.level));
        assert!(!level_matches(1, &item.row.level));
        assert!(item.search.contains("handshake"));
        assert!(!item.search.contains("dns"));
    }

    #[test]
    fn duration_is_readable() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(61_000), "1m 1s");
        assert_eq!(format_duration(3_661_000), "1h 1m");
    }

    #[test]
    fn favorites_sort_before_latency() {
        let mut favorite = profile("Zulu", "z.example");
        favorite.favorite = true;
        favorite.latency_ms = Some(300);
        let mut fast = profile("Alpha", "a.example");
        fast.latency_ms = Some(10);
        let mut slow = profile("Bravo", "b.example");
        slow.latency_ms = Some(200);
        let mut list = vec![&slow, &favorite, &fast];
        sort_profiles(&mut list, 1);
        assert_eq!(list[0].name, "Zulu");
        assert_eq!(list[1].name, "Alpha");
        assert_eq!(list[2].name, "Bravo");
    }

    #[test]
    fn history_caps_and_normalizes() {
        let down: Shared<Vec<u64>> = Arc::new(Mutex::new(Vec::new()));
        let up: Shared<Vec<u64>> = Arc::new(Mutex::new(Vec::new()));
        for value in 0..60 {
            push_history(&down, value);
            push_history(&up, value / 2);
        }
        assert_eq!(down.lock().expect("down").len(), 48);
        assert_eq!(down.lock().expect("down")[0], 12);
        let (down, up) = normalized_histories(&down, &up);
        assert_eq!(down.len(), 48);
        assert!(down.iter().all(|value| (0.0..=1.0).contains(value)));
        assert!(down.iter().any(|value| (value - 1.0).abs() < f32::EPSILON));
        assert!(up.iter().all(|value| (0.0..=1.0).contains(value)));
    }
}
