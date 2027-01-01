//! macOS native frontend: `AppKit` controls wired to the same service the Slint
//! frontend uses. A sidebar switches between eight panels; an event thread wakes
//! the main loop, so an idle window costs no timer ticks.

use ferrox_client::config::normalize_tun_mtu;
use ferrox_client::model::{
    ConnectionState, FoxyAccount, LaneKind, LaneSettings, Language, LogLevel, Profile, Protocol,
    ProxyMode, RouteAction, RouteKind, RoutingRule, Settings, Subscription, SubscriptionFormat,
    Theme, ToastLevel, now_ms,
};
use ferrox_client::share::{LinkFields, compose, decompose, default_port};
use ferrox_client::{
    ClientHandle, Command, Event, LogEntry, format_bytes, format_latency, format_speed,
};
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSAlertSecondButtonReturn, NSAlertThirdButtonReturn,
    NSAppearance, NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSApplication,
    NSApplicationActivationPolicy, NSAutoresizingMaskOptions, NSBackingStoreType, NSBox, NSBoxType,
    NSButton, NSButtonType, NSCellImagePosition, NSColor, NSControlStateValueOff,
    NSControlStateValueOn, NSEventModifierFlags, NSFont, NSImage, NSImageScaling, NSImageView,
    NSMenu, NSMenuItem, NSModalResponseOK, NSOpenPanel, NSPasteboard, NSPasteboardTypeString,
    NSPopUpButton, NSSavePanel, NSScrollView, NSSearchField, NSSecureTextField, NSStatusBar,
    NSStatusItem, NSTextAlignment, NSTextField, NSTextView, NSTitlePosition,
    NSVariableStatusItemLength, NSView, NSVisualEffectBlendingMode, NSVisualEffectMaterial,
    NSVisualEffectState, NSVisualEffectView, NSWindow, NSWindowStyleMask,
};
use objc2_foundation::{
    NSData, NSObject, NSObjectNSThreadPerformAdditions, NSObjectProtocol, NSPoint, NSRect, NSSize,
    NSString, NSTimer,
};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

const LOG_LINES: usize = 1000;

struct MainThreadTarget(usize);

unsafe impl Send for MainThreadTarget {}

struct ControllerIvars {
    window: Retained<NSWindow>,
    status_item: Retained<NSStatusItem>,
    startup: Cell<bool>,
    handle: ClientHandle,
    inbox: Arc<Mutex<VecDeque<Event>>>,
    wake: Arc<AtomicBool>,
    profiles: RefCell<Vec<Profile>>,
    subscriptions: RefCell<Vec<Subscription>>,
    settings: RefCell<Settings>,
    language: RefCell<Language>,
    state: RefCell<ConnectionState>,
    logs: RefCell<VecDeque<String>>,
    log_dirty: Cell<bool>,
    log_filter: RefCell<String>,
    status: Retained<NSTextField>,
    status_dot: Retained<NSView>,
    sidebar_state: Retained<NSTextField>,
    connection: Retained<NSTextField>,
    engine: Retained<NSTextField>,
    stats: Retained<NSTextField>,
    traffic_totals: Retained<NSTextField>,
    reset_stats: Retained<NSButton>,
    refresh_traffic: Retained<NSButton>,
    traffic_spark: Retained<NSTextField>,
    down_history: RefCell<VecDeque<u64>>,
    up_history: RefCell<VecDeque<u64>>,
    home_status: Retained<NSTextField>,
    home_profile: Retained<NSTextField>,
    home_endpoint: Retained<NSTextField>,
    home_diagnostics: Retained<NSTextField>,
    home_rates: Retained<NSTextField>,
    home_uptime: Retained<NSTextField>,
    home_log: Retained<NSTextField>,
    home_exit: Retained<NSTextField>,
    home_activity: Retained<NSTextView>,
    home_connect: Retained<NSButton>,
    home_test: Retained<NSButton>,
    home_check_exit: Retained<NSButton>,
    home_import: Retained<NSButton>,
    home_proxy: Retained<NSButton>,
    home_tun: Retained<NSButton>,
    quick_lanes: Vec<Retained<NSButton>>,
    profile_count: Retained<NSTextField>,
    subscription: Retained<NSTextField>,
    socks_port: Retained<NSTextField>,
    http_port: Retained<NSTextField>,
    mixed_port: Retained<NSTextField>,
    socks_enabled: Retained<NSButton>,
    http_enabled: Retained<NSButton>,
    mixed_enabled: Retained<NSButton>,
    tun_exclude: Retained<NSTextField>,
    tun_mtu: Retained<NSTextField>,
    tun_stack: Retained<NSPopUpButton>,
    latency_url: Retained<NSTextField>,
    dns_servers: Retained<NSTextField>,
    dns_doh: Retained<NSTextField>,
    dns_dot: Retained<NSTextField>,
    dns_fake: Retained<NSButton>,
    dns_cache: Retained<NSButton>,
    dns_split: Retained<NSButton>,
    dns_tun_hijack: Retained<NSButton>,
    dns_tun_hijack_address: Retained<NSTextField>,
    dns_strategy: Retained<NSPopUpButton>,
    dns_parallel: Retained<NSButton>,
    dns_disable_fallback: Retained<NSButton>,
    dns_serve_stale: Retained<NSButton>,
    dns_sys_hosts: Retained<NSButton>,
    dns_hosts: Retained<NSTextField>,
    dns_summary: Retained<NSTextField>,
    dns_presets: Vec<Retained<NSButton>>,
    route_presets: Vec<Retained<NSButton>>,
    engine_port: Retained<NSTextField>,
    engine_path: Retained<NSTextField>,
    singbox_path: Retained<NSTextField>,
    autostart: Retained<NSButton>,
    start_minimized: Retained<NSButton>,
    auto_connect: Retained<NSButton>,
    auto_reconnect: Retained<NSButton>,
    auto_update: Retained<NSTextField>,
    update_url: Retained<NSTextField>,
    check_update: Retained<NSButton>,
    save_dns: Retained<NSButton>,
    save_settings: Retained<NSButton>,
    log_view: Retained<NSTextView>,
    log_search: Retained<NSSearchField>,
    log_filter_level: Retained<NSPopUpButton>,
    log_level_filter: Cell<usize>,
    active_panel: Cell<usize>,
    clear_logs: Retained<NSButton>,
    copy_logs: Retained<NSButton>,
    copy_diagnostics: Retained<NSButton>,
    subscription_count: Retained<NSTextField>,
    subscription_list: Retained<NSPopUpButton>,
    subscription_selected: Cell<usize>,
    edit_sub: Retained<NSButton>,
    remove_sub: Retained<NSButton>,
    update_sub: Retained<NSButton>,
    toggle_sub: Retained<NSButton>,
    language_popup: Retained<NSPopUpButton>,
    theme_popup: Retained<NSPopUpButton>,
    mode_popup: Retained<NSPopUpButton>,
    allow_lan: Retained<NSButton>,
    proxy_username: Retained<NSTextField>,
    proxy_password: Retained<NSSecureTextField>,
    log_level_popup: Retained<NSPopUpButton>,
    backup: Retained<NSButton>,
    restore: Retained<NSButton>,
    export: Retained<NSButton>,
    open_file: Retained<NSButton>,
    raw_config: Retained<NSButton>,
    show_qr: Retained<NSButton>,
    config_status: Retained<NSTextField>,
    routing_popup: Retained<NSPopUpButton>,
    routing_summary: Retained<NSTextField>,
    routing_selected: Cell<usize>,
    add_route: Retained<NSButton>,
    remove_route: Retained<NSButton>,
    toggle_route: Retained<NSButton>,
    route_up: Retained<NSButton>,
    route_down: Retained<NSButton>,
    connections_view: Retained<NSTextView>,
    connect: Retained<NSButton>,
    popup: Retained<NSPopUpButton>,
    profile_search: Retained<NSSearchField>,
    lane_kind: Retained<NSPopUpButton>,
    lane_region: Retained<NSTextField>,
    lane_city: Retained<NSTextField>,
    lane_regions: Retained<NSPopUpButton>,
    lane_carrier: Retained<NSPopUpButton>,
    lane_warp_mode: Retained<NSPopUpButton>,
    lane_chain: Retained<NSButton>,
    lane_udp: Retained<NSPopUpButton>,
    lane_psiphon: Retained<NSTextField>,
    lane_bind_interface: RefCell<String>,
    lane_refresh: Retained<NSButton>,
    lane_apply: Retained<NSButton>,
    foxy_email: Retained<NSTextField>,
    foxy_password: Retained<NSSecureTextField>,
    foxy_save: Retained<NSButton>,
    foxy_clipboard: Retained<NSButton>,
    favorite: Retained<NSButton>,
    profile_filter: RefCell<String>,
    visible_profiles: RefCell<Vec<u64>>,
    copy_link: Retained<NSButton>,
    add_profile: Retained<NSButton>,
    edit_profile: Retained<NSButton>,
    delete_profile: Retained<NSButton>,
    profile_details: Retained<NSTextField>,
    test_profile: Retained<NSButton>,
    import: Retained<NSTextField>,
    paste_import: Retained<NSButton>,
    subscription_button: Retained<NSButton>,
    update_subs: Retained<NSButton>,
    proxy: Retained<NSButton>,
    tun: Retained<NSButton>,
    panels: Vec<Retained<NSView>>,
    nav: Vec<Retained<NSButton>>,
    nav_pages: Vec<usize>,
}

define_class!(
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = ControllerIvars]
    struct Controller;

    unsafe impl NSObjectProtocol for Controller {}

    impl Controller {
        #[unsafe(method(tick:))]
        fn tick(&self, _sender: *mut AnyObject) {
            self.ivars().wake.store(false, Ordering::Release);
            loop {
                let next = self.ivars().inbox.lock().unwrap().pop_front();
                match next {
                    Some(event) => self.apply(event),
                    None => break,
                }
            }
            if self.ivars().log_dirty.replace(false) {
                self.flush_logs();
            }
        }

        #[unsafe(method(connect:))]
        fn connect(&self, _sender: &AnyObject) {
            let state = self.ivars().state.borrow().clone();
            let command = if state.is_busy() || state == ConnectionState::Connected {
                Command::Disconnect
            } else {
                Command::Connect
            };
            let _ = self.ivars().handle.send(command);
        }

        #[unsafe(method(editProfile:))]
        fn edit_profile(&self, _sender: &AnyObject) {
            let Some(profile) = self.selected_profile() else {
                return;
            };
            self.profile_dialog(Some(profile));
        }

        #[unsafe(method(addProfile:))]
        fn add_profile(&self, _sender: &AnyObject) {
            self.profile_dialog(None);
        }

        #[unsafe(method(copyLink:))]
        fn copy_link(&self, _sender: &AnyObject) {
            let Some(profile) = self.selected_profile() else {
                return;
            };
            let text = profile
                .link
                .clone()
                .or_else(|| profile.raw.clone())
                .unwrap_or_else(|| profile.endpoint());
            let pasteboard = NSPasteboard::generalPasteboard();
            pasteboard.clearContents();
            pasteboard.setString_forType(
                &NSString::from_str(&text),
                unsafe { NSPasteboardTypeString },
            );
        }

        #[unsafe(method(showQr:))]
        fn show_qr(&self, _sender: &AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let Some(profile) = self.selected_profile() else {
                return;
            };
            let Some(link) = profile.link.clone() else {
                let alert = NSAlert::new(mtm);
                alert.setMessageText(&NSString::from_str("No share link"));
                alert.setInformativeText(&NSString::from_str(
                    "This profile has no link to encode.",
                ));
                alert.addButtonWithTitle(&NSString::from_str("OK"));
                alert.runModal();
                return;
            };
            let bytes = match ferrox_client::qr::png(&link) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let alert = NSAlert::new(mtm);
                    alert.setMessageText(&NSString::from_str("QR generation failed"));
                    alert.setInformativeText(&NSString::from_str(&error));
                    alert.addButtonWithTitle(&NSString::from_str("OK"));
                    alert.runModal();
                    return;
                }
            };
            let data = NSData::with_bytes(&bytes);
            let Some(image) = NSImage::initWithData(mtm.alloc(), &data) else {
                return;
            };
            let view = NSImageView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 260.0, 260.0));
            view.setImage(Some(&image));
            view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
            let alert = NSAlert::new(mtm);
            if let Some(icon) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str("qrcode"),
                None,
            ) {
                unsafe { alert.setIcon(Some(&icon)) };
            }
            alert.setMessageText(&NSString::from_str(&profile.name));
            alert.setInformativeText(&NSString::from_str("Scan to import this profile."));
            alert.setAccessoryView(Some(&view));
            alert.addButtonWithTitle(&NSString::from_str("Close"));
            alert.runModal();
        }

        #[unsafe(method(pasteImport:))]
        fn paste_import(&self, _sender: &AnyObject) {            let pasteboard = NSPasteboard::generalPasteboard();
            if let Some(text) = pasteboard.stringForType(unsafe { NSPasteboardTypeString }) {
                self.ivars().import.setStringValue(&text);
            }
        }

        #[unsafe(method(showWindow:))]
        fn show_window(&self, _sender: &AnyObject) {
            self.ivars().window.makeKeyAndOrderFront(None);
            if let Some(mtm) = MainThreadMarker::new() {
                NSApplication::sharedApplication(mtm).activate();
            }
        }

        #[unsafe(method(import:))]
        fn import(&self, _sender: &AnyObject) {
            let text = self.ivars().import.stringValue().to_string();
            if !text.trim().is_empty() {
                let _ = self
                    .ivars()
                    .handle
                    .send(Command::ImportText { text, subscription: None });
                self.ivars().import.setStringValue(&NSString::from_str(""));
            }
        }

        #[unsafe(method(test:))]
        fn test(&self, _sender: &AnyObject) {
            let ids = self.ivars().profiles.borrow().iter().map(|p| p.id).collect();
            let _ = self.ivars().handle.send(Command::TestLatency(ids));
        }

        #[unsafe(method(testProfile:))]
        fn test_profile(&self, _sender: &AnyObject) {
            if let Some(profile) = self.selected_profile() {
                let _ = self
                    .ivars()
                    .handle
                    .send(Command::TestLatency(vec![profile.id]));
            }
        }

        #[unsafe(method(checkExit:))]
        fn check_exit(&self, _sender: &AnyObject) {
            let _ = self.ivars().handle.send(Command::CheckExit);
        }

        #[unsafe(method(resetStats:))]
        fn reset_stats(&self, _sender: &AnyObject) {
            let _ = self.ivars().handle.send(Command::ResetStats);
        }

        #[unsafe(method(toggleFavorite:))]
        fn toggle_favorite(&self, _sender: &AnyObject) {
            let Some(mut profile) = self.selected_profile() else {
                return;
            };
            profile.favorite = !profile.favorite;
            let _ = self
                .ivars()
                .handle
                .send(Command::UpdateProfile(Box::new(profile)));
        }

        #[unsafe(method(searchProfiles:))]
        fn search_profiles(&self, sender: &NSSearchField) {
            self.ivars()
                .profile_filter
                .replace(sender.stringValue().to_string());
            self.rebuild_popup();
        }

        #[unsafe(method(selectProfile:))]
        fn select_profile(&self, sender: &NSPopUpButton) {
            let index = sender.indexOfSelectedItem();
            let id = usize::try_from(index)
                .ok()
                .and_then(|i| self.ivars().visible_profiles.borrow().get(i).copied());
            if let Some(id) = id {
                let _ = self.ivars().handle.send(Command::SelectProfile(id));
            }
        }

        #[unsafe(method(toggleProxy:))]
        fn toggle_proxy(&self, sender: &NSButton) {
            let on = sender.state() == NSControlStateValueOn;
            self.ivars().proxy.setState(sender.state());
            self.ivars().home_proxy.setState(sender.state());
            let _ = self.ivars().handle.send(Command::SetSystemProxy(on));
        }

        #[unsafe(method(toggleTun:))]
        fn toggle_tun(&self, sender: &NSButton) {
            let on = sender.state() == NSControlStateValueOn;
            self.ivars().tun.setState(sender.state());
            self.ivars().home_tun.setState(sender.state());
            let _ = self.ivars().handle.send(Command::SetTun(on));
        }

        #[unsafe(method(showHome:))]
        fn show_home(&self, _sender: &AnyObject) {
            self.show_panel(0);
        }

        #[unsafe(method(showProfiles:))]
        fn show_profiles(&self, _sender: &AnyObject) {
            self.show_panel(1);
        }

        #[unsafe(method(showSubscriptions:))]
        fn show_subscriptions(&self, _sender: &AnyObject) {
            self.show_panel(2);
        }

        #[unsafe(method(showTraffic:))]
        fn show_traffic(&self, _sender: &AnyObject) {
            self.show_panel(3);
        }

        #[unsafe(method(showRouting:))]
        fn show_routing(&self, _sender: &AnyObject) {
            self.show_panel(4);
        }

        #[unsafe(method(showDns:))]
        fn show_dns(&self, _sender: &AnyObject) {
            self.show_panel(5);
        }

        #[unsafe(method(showSettings:))]
        fn show_settings(&self, _sender: &AnyObject) {
            self.show_panel(6);
        }

        #[unsafe(method(showLogs:))]
        fn show_logs(&self, _sender: &AnyObject) {
            self.show_panel(7);
        }

        #[unsafe(method(refreshStats:))]
        fn refresh_stats(&self, _sender: &AnyObject) {
            let _ = self.ivars().handle.send(Command::RefreshStats);
        }

        #[unsafe(method(toggleSubscription:))]
        fn toggle_subscription(&self, _sender: &AnyObject) {
            let index = self.ivars().subscription_list.indexOfSelectedItem();
            let Some(mut subscription) = usize::try_from(index)
                .ok()
                .and_then(|index| self.ivars().subscriptions.borrow().get(index).cloned())
            else {
                return;
            };
            subscription.enabled = !subscription.enabled;
            self.ivars()
                .subscription_selected
                .set(usize::try_from(index).unwrap_or(0));
            let _ = self
                .ivars()
                .handle
                .send(Command::SaveSubscription(Box::new(subscription)));
        }

        #[unsafe(method(dnsPreset:))]
        fn dns_preset(&self, sender: &NSButton) {
            let (servers, doh) = match sender.title().to_string().as_str() {
                "Cloudflare" => (
                    "1.1.1.1, 1.0.0.1",
                    "https://cloudflare-dns.com/dns-query",
                ),
                "Google" => ("8.8.8.8, 8.8.4.4", "https://dns.google/dns-query"),
                "Quad9" => (
                    "9.9.9.9, 149.112.112.112",
                    "https://dns.quad9.net/dns-query",
                ),
                _ => ("", ""),
            };
            self.ivars()
                .dns_servers
                .setStringValue(&NSString::from_str(servers));
            self.ivars()
                .dns_doh
                .setStringValue(&NSString::from_str(doh));
            if servers.is_empty() {
                self.ivars()
                    .dns_dot
                    .setStringValue(&NSString::from_str(""));
            }
        }

        #[unsafe(method(saveSettings:))]
        fn save_settings(&self, _sender: &AnyObject) {
            let mut settings = self.ivars().settings.borrow().clone();
            if let Ok(port) = self.ivars().socks_port.stringValue().to_string().parse() {
                settings.local_socks_port = port;
            }
            if let Ok(port) = self.ivars().http_port.stringValue().to_string().parse() {
                settings.local_http_port = port;
            }
            settings.engine_socks_port =
                self.ivars().engine_port.stringValue().to_string().trim().parse().unwrap_or(0);
            if let Ok(port) = self.ivars().mixed_port.stringValue().to_string().parse() {
                settings.local_mixed_port = port;
            }
            settings.local_socks_enabled =
                self.ivars().socks_enabled.state() == NSControlStateValueOn;
            settings.local_http_enabled =
                self.ivars().http_enabled.state() == NSControlStateValueOn;
            settings.local_mixed_enabled =
                self.ivars().mixed_enabled.state() == NSControlStateValueOn;
            settings.latency_url = self.ivars().latency_url.stringValue().to_string();
            settings.tun_exclude =
                split_list(&self.ivars().tun_exclude.stringValue().to_string());
            if let Ok(mtu) = self
                .ivars()
                .tun_mtu
                .stringValue()
                .to_string()
                .parse::<u16>()
            {
                settings.tun_mtu = normalize_tun_mtu(mtu);
            }
            tun_stack_from_index(self.ivars().tun_stack.indexOfSelectedItem())
                .clone_into(&mut settings.tun_stack);
            settings.autostart = self.ivars().autostart.state() == NSControlStateValueOn;
            settings.start_minimized =
                self.ivars().start_minimized.state() == NSControlStateValueOn;
            settings.auto_connect =
                self.ivars().auto_connect.state() == NSControlStateValueOn;
            settings.auto_reconnect =
                self.ivars().auto_reconnect.state() == NSControlStateValueOn;
            if let Ok(minutes) = self.ivars().auto_update.stringValue().to_string().parse() {
                settings.auto_update_minutes = minutes;
            }
            settings.update_url = self.ivars().update_url.stringValue().to_string();
            settings.language = language_from_index(self.ivars().language_popup.indexOfSelectedItem());
            settings.theme = theme_from_index(self.ivars().theme_popup.indexOfSelectedItem());
            settings.mode = mode_from_index(self.ivars().mode_popup.indexOfSelectedItem());
            settings.allow_lan = self.ivars().allow_lan.state() == NSControlStateValueOn;
            settings.proxy_username = self.ivars().proxy_username.stringValue().to_string();
            settings.proxy_password = self.ivars().proxy_password.stringValue().to_string();
            settings.system_proxy =
                self.ivars().proxy.state() == NSControlStateValueOn;
            settings.tun = self.ivars().tun.state() == NSControlStateValueOn;
            let engine_path = self.ivars().engine_path.stringValue().to_string();
            settings.engine_path = (!engine_path.trim().is_empty()).then_some(engine_path);
            let singbox_path = self.ivars().singbox_path.stringValue().to_string();
            settings.singbox_path =
                (!singbox_path.trim().is_empty()).then_some(singbox_path);
            settings.log_level =
                log_level_from_index(self.ivars().log_level_popup.indexOfSelectedItem());
            let _ = self
                .ivars()
                .handle
                .send(Command::UpdateSettings(Box::new(settings)));
        }

        #[unsafe(method(fetchLaneRegions:))]
        fn fetch_lane_regions(&self, _sender: &AnyObject) {
            let kind = lane_kind_from_index(self.ivars().lane_kind.indexOfSelectedItem());
            let _ = self.ivars().handle.send(Command::FetchLaneRegions(kind));
        }

        #[unsafe(method(selectLaneRegion:))]
        fn select_lane_region(&self, _sender: &AnyObject) {
            if let Some(title) = self.ivars().lane_regions.titleOfSelectedItem() {
                let title = title.to_string();
                if title == "Automatic" {
                    self.ivars()
                        .lane_region
                        .setStringValue(&NSString::from_str(""));
                    return;
                }
                let code = title.split(" — ").next().unwrap_or(&title);
                self.ivars()
                    .lane_region
                    .setStringValue(&NSString::from_str(code));
            }
        }

        #[unsafe(method(useFoxyClipboard:))]
        fn use_foxy_clipboard(&self, _sender: &AnyObject) {
            let pasteboard = NSPasteboard::generalPasteboard();
            if let Some(text) = pasteboard.stringForType(unsafe { NSPasteboardTypeString }) {
                let text = text.to_string();
                if !text.trim().is_empty() {
                    let _ = self.ivars().handle.send(Command::ConnectFoxyText(text));
                }
            }
        }

        #[unsafe(method(saveFoxyAccount:))]
        fn save_foxy_account(&self, _sender: &AnyObject) {
            let account = FoxyAccount {
                email: self.ivars().foxy_email.stringValue().to_string(),
                password: self.ivars().foxy_password.stringValue().to_string(),
            };
            self.ivars()
                .foxy_password
                .setStringValue(&NSString::from_str(""));
            let _ = self
                .ivars()
                .handle
                .send(Command::SaveFoxyAccount(Box::new(account)));
        }

        #[unsafe(method(quickLane:))]
        fn quick_lane(&self, sender: &NSButton) {
            let Some(index) = self
                .ivars()
                .quick_lanes
                .iter()
                .position(|button| std::ptr::eq(button.as_ref(), sender))
            else {
                return;
            };
            let kind = match index {
                0 => LaneKind::Warp,
                1 => LaneKind::Opera,
                2 => LaneKind::Psiphon,
                3 => LaneKind::PsiphonCdn,
                4 => LaneKind::Veepn,
                5 => LaneKind::Foxy,
                _ => return,
            };
            if kind.needs_region() {
                let _ = self.ivars().handle.send(Command::FetchLaneRegions(kind));
            }
            if kind == LaneKind::Foxy
                && self
                    .ivars()
                    .foxy_email
                    .stringValue()
                    .to_string()
                    .trim()
                    .is_empty()
            {
                match prompt_foxy_account() {
                    Some(FoxyPrompt::Account(account)) => {
                        let _ = self
                            .ivars()
                            .handle
                            .send(Command::ConnectFoxy(Box::new(account)));
                    }
                    Some(FoxyPrompt::Text(text)) => {
                        let _ = self.ivars().handle.send(Command::ConnectFoxyText(text));
                    }
                    None => {}
                }
                return;
            }
            let mut lane = self.lane_from_controls();
            lane.kind = kind;
            let _ = self
                .ivars()
                .handle
                .send(Command::QuickConnectLane(Box::new(lane)));
        }

        #[unsafe(method(applyLane:))]
        fn apply_lane(&self, _sender: &AnyObject) {
            let previous = self.ivars().settings.borrow().lane.kind;
            let lane = self.lane_from_controls();
            let kind = lane.kind;
            let _ = self.ivars().handle.send(Command::SetLane(Box::new(lane)));
            if kind != previous && !kind.is_off() {
                let _ = self.ivars().handle.send(Command::FetchLaneRegions(kind));
            }
        }

        #[unsafe(method(checkUpdate:))]
        fn check_update(&self, _sender: &AnyObject) {
            let _ = self.ivars().handle.send(Command::CheckUpdate);
        }

        #[unsafe(method(saveDns:))]
        fn save_dns(&self, _sender: &AnyObject) {
            let mut dns = self.ivars().settings.borrow().dns.clone();
            dns.servers = split_list(&self.ivars().dns_servers.stringValue().to_string());
            dns.doh_servers = split_list(&self.ivars().dns_doh.stringValue().to_string());
            dns.dot_servers = split_list(&self.ivars().dns_dot.stringValue().to_string());
            dns.fake_dns = self.ivars().dns_fake.state() == NSControlStateValueOn;
            dns.cache = self.ivars().dns_cache.state() == NSControlStateValueOn;
            dns.split = self.ivars().dns_split.state() == NSControlStateValueOn;
            dns.tun_dns_hijack = self.ivars().dns_tun_hijack.state() == NSControlStateValueOn;
            dns.tun_dns_hijack_address = self
                .ivars()
                .dns_tun_hijack_address
                .stringValue()
                .to_string();
            dns_strategy_from_index(self.ivars().dns_strategy.indexOfSelectedItem())
                .clone_into(&mut dns.strategy);
            dns.parallel_query = self.ivars().dns_parallel.state() == NSControlStateValueOn;
            dns.disable_fallback =
                self.ivars().dns_disable_fallback.state() == NSControlStateValueOn;
            dns.serve_stale = self.ivars().dns_serve_stale.state() == NSControlStateValueOn;
            dns.use_system_hosts = self.ivars().dns_sys_hosts.state() == NSControlStateValueOn;
            dns.hosts = self
                .ivars()
                .dns_hosts
                .stringValue()
                .to_string()
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect();
            let _ = self.ivars().handle.send(Command::SetDns(dns));
        }

        #[unsafe(method(languageChanged:))]
        fn language_changed(&self, sender: &NSPopUpButton) {
            let _ = self
                .ivars()
                .handle
                .send(Command::SetLanguage(language_from_index(
                    sender.indexOfSelectedItem(),
                )));
        }

        #[unsafe(method(themeChanged:))]
        fn theme_changed(&self, sender: &NSPopUpButton) {
            let _ = self
                .ivars()
                .handle
                .send(Command::SetTheme(theme_from_index(sender.indexOfSelectedItem())));
        }

        #[unsafe(method(modeChanged:))]
        fn mode_changed(&self, sender: &NSPopUpButton) {
            let _ = self
                .ivars()
                .handle
                .send(Command::SetMode(mode_from_index(sender.indexOfSelectedItem())));
        }


        #[unsafe(method(removeProfile:))]
        fn remove_profile(&self, _sender: &AnyObject) {
            let Some(profile) = self.selected_profile() else {
                return;
            };
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let alert = NSAlert::new(mtm);
            alert.setMessageText(&NSString::from_str(&format!("Delete {}?", profile.name)));
            alert.setInformativeText(&NSString::from_str("This cannot be undone."));
            alert.addButtonWithTitle(&NSString::from_str("Delete"));
            alert.addButtonWithTitle(&NSString::from_str("Cancel"));
            if alert.runModal() == NSAlertFirstButtonReturn {
                let _ = self
                    .ivars()
                    .handle
                    .send(Command::RemoveProfile(profile.id));
            }
        }

        #[unsafe(method(addSubscription:))]
        fn add_subscription(&self, _sender: &AnyObject) {
            let url = self.ivars().subscription.stringValue().to_string();
            if url.trim().is_empty() {
                return;
            }
            let subscription = Subscription {
                id: 0,
                name: url.clone(),
                url,
                format: SubscriptionFormat::V2ray,
                auto_update_minutes: 60,
                enabled: true,
                ..Subscription::default()
            };
            self.ivars().subscription_selected.set(usize::MAX);
            let _ = self
                .ivars()
                .handle
                .send(Command::AddSubscription(Box::new(subscription)));
            self.ivars()
                .subscription
                .setStringValue(&NSString::from_str(""));
        }

        #[unsafe(method(updateSubscriptions:))]
        fn update_subscriptions(&self, _sender: &AnyObject) {
            let _ = self.ivars().handle.send(Command::UpdateAllSubscriptions);
        }

        #[unsafe(method(editSubscription:))]
        fn edit_subscription(&self, _sender: &AnyObject) {
            let index = self.ivars().subscription_list.indexOfSelectedItem();
            let Some(mut subscription) = usize::try_from(index)
                .ok()
                .and_then(|index| self.ivars().subscriptions.borrow().get(index).cloned())
            else {
                return;
            };
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let accessory = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 420.0, 230.0));
            let name_label = NSTextField::labelWithString(&NSString::from_str("Name"), mtm);
            name_label.setFrame(rect(0.0, 196.0, 80.0, 18.0));
            let name =
                NSTextField::textFieldWithString(&NSString::from_str(&subscription.name), mtm);
            name.setFrame(rect(90.0, 188.0, 310.0, 26.0));
            let url_label = NSTextField::labelWithString(&NSString::from_str("URL"), mtm);
            url_label.setFrame(rect(0.0, 156.0, 80.0, 18.0));
            let url = NSTextField::textFieldWithString(&NSString::from_str(&subscription.url), mtm);
            url.setFrame(rect(90.0, 148.0, 310.0, 26.0));
            let format_label = NSTextField::labelWithString(&NSString::from_str("Format"), mtm);
            format_label.setFrame(rect(0.0, 116.0, 80.0, 18.0));
            let format = NSPopUpButton::new(mtm);
            format.setFrame(rect(90.0, 108.0, 160.0, 28.0));
            for label in ["v2rayN", "Clash", "sing-box", "xray"] {
                format.addItemWithTitle(&NSString::from_str(label));
            }
            format.selectItemAtIndex(subscription_format_index(subscription.format));
            let auto_label =
                NSTextField::labelWithString(&NSString::from_str("Auto-update (min)"), mtm);
            auto_label.setFrame(rect(0.0, 76.0, 80.0, 18.0));
            let auto = NSTextField::textFieldWithString(
                &NSString::from_str(&subscription.auto_update_minutes.to_string()),
                mtm,
            );
            auto.setFrame(rect(90.0, 68.0, 100.0, 26.0));
            let enabled = unsafe {
                NSButton::buttonWithTitle_target_action(
                    &NSString::from_str("Enabled"),
                    None,
                    None,
                    mtm,
                )
            };
            enabled.setButtonType(NSButtonType::Switch);
            enabled.setFrame(rect(90.0, 30.0, 120.0, 24.0));
            enabled.setState(if subscription.enabled {
                NSControlStateValueOn
            } else {
                NSControlStateValueOff
            });
            for view in [
                &name_label as &NSView,
                &name,
                &url_label,
                &url,
                &format_label,
                &format,
                &auto_label,
                &auto,
                &enabled,
            ] {
                accessory.addSubview(view);
            }
            let alert = NSAlert::new(mtm);
            alert.setMessageText(&NSString::from_str("Edit subscription"));
            alert.setAccessoryView(Some(&accessory));
            alert.addButtonWithTitle(&NSString::from_str("Save"));
            alert.addButtonWithTitle(&NSString::from_str("Cancel"));
            if alert.runModal() != NSAlertFirstButtonReturn {
                return;
            }
            subscription.name = name.stringValue().to_string();
            subscription.url = url.stringValue().to_string();
            subscription.format = subscription_format_from_index(format.indexOfSelectedItem());
            if let Ok(minutes) = auto.stringValue().to_string().parse() {
                subscription.auto_update_minutes = minutes;
            }
            subscription.enabled = enabled.state() == NSControlStateValueOn;
            self.ivars()
                .subscription_selected
                .set(usize::try_from(index).unwrap_or(0));
            let _ = self
                .ivars()
                .handle
                .send(Command::SaveSubscription(Box::new(subscription)));
        }

        #[unsafe(method(removeSubscription:))]
        fn remove_subscription(&self, _sender: &AnyObject) {
            let index = self.ivars().subscription_list.indexOfSelectedItem();
            let id = usize::try_from(index)
                .ok()
                .and_then(|index| self.ivars().subscriptions.borrow().get(index).map(|s| s.id));
            if let Some(id) = id {
                self.ivars()
                    .subscription_selected
                    .set(usize::try_from(index).unwrap_or(0).saturating_sub(1));
                let _ = self.ivars().handle.send(Command::RemoveSubscription(id));
            }
        }

        #[unsafe(method(updateSubscription:))]
        fn update_subscription(&self, _sender: &AnyObject) {
            let index = self.ivars().subscription_list.indexOfSelectedItem();
            let id = usize::try_from(index)
                .ok()
                .and_then(|index| self.ivars().subscriptions.borrow().get(index).map(|s| s.id));
            if let Some(id) = id {
                self.ivars()
                    .subscription_selected
                    .set(usize::try_from(index).unwrap_or(0));
                let _ = self.ivars().handle.send(Command::UpdateSubscription(id));
            }
        }

        #[unsafe(method(backup:))]
        fn backup(&self, _sender: &AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let panel = NSSavePanel::savePanel(mtm);
            panel.setNameFieldStringValue(&NSString::from_str("ferrox-backup.json"));
            if panel.runModal() == NSModalResponseOK
                && let Some(url) = panel.URL()
                && let Some(path) = url.path()
            {
                let _ = self
                    .ivars()
                    .handle
                    .send(Command::Backup(path.to_string()));
            }
        }

        #[unsafe(method(restore:))]
        fn restore(&self, _sender: &AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let panel = NSOpenPanel::openPanel(mtm);
            panel.setCanChooseFiles(true);
            panel.setCanChooseDirectories(false);
            panel.setAllowsMultipleSelection(false);
            if panel.runModal() == NSModalResponseOK
                && let Some(url) = panel.URL()
                && let Some(path) = url.path()
            {
                let _ = self
                    .ivars()
                    .handle
                    .send(Command::Restore(path.to_string()));
            }
        }

        #[unsafe(method(exportProfiles:))]
        fn export_profiles(&self, _sender: &AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let panel = NSSavePanel::savePanel(mtm);
            panel.setNameFieldStringValue(&NSString::from_str("ferrox-profiles.json"));
            if panel.runModal() == NSModalResponseOK
                && let Some(url) = panel.URL()
                && let Some(path) = url.path()
            {
                let _ = self
                    .ivars()
                    .handle
                    .send(Command::ExportProfiles(path.to_string()));
            }
        }

        #[unsafe(method(openFile:))]
        fn open_file(&self, _sender: &AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let panel = NSOpenPanel::openPanel(mtm);
            panel.setCanChooseFiles(true);
            panel.setCanChooseDirectories(false);
            panel.setAllowsMultipleSelection(false);
            if panel.runModal() == NSModalResponseOK
                && let Some(url) = panel.URL()
                && let Some(path) = url.path()
            {
                let _ = self
                    .ivars()
                    .handle
                    .send(Command::ImportFile { path: path.to_string() });
            }
        }

        #[unsafe(method(rawConfig:))]
        fn raw_config(&self, _sender: &AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let accessory = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 360.0));
            let scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 360.0));
            scroll.setHasVerticalScroller(true);
            let text_view =
                NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 360.0));
            text_view.setEditable(true);
            text_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
            scroll.setDocumentView(Some(&text_view));
            accessory.addSubview(&scroll);
            let alert = NSAlert::new(mtm);
            alert.setMessageText(&NSString::from_str("Raw config"));
            alert.setInformativeText(&NSString::from_str(
                "Paste a JSON or YAML config, then validate it, import it as a profile, or connect through it.",
            ));
            alert.setAccessoryView(Some(&accessory));
            alert.addButtonWithTitle(&NSString::from_str("Validate"));
            alert.addButtonWithTitle(&NSString::from_str("Import"));
            alert.addButtonWithTitle(&NSString::from_str("Connect"));
            alert.addButtonWithTitle(&NSString::from_str("Cancel"));
            let response = alert.runModal();
            let text = text_view.string().to_string();
            if text.trim().is_empty() {
                return;
            }
            if response == NSAlertFirstButtonReturn {
                let format = if text.trim_start().starts_with(['{', '[']) {
                    "json"
                } else {
                    "yaml"
                };
                let _ = self.ivars().handle.send(Command::ValidateConfig {
                    text,
                    format: format.to_owned(),
                });
            } else if response == NSAlertSecondButtonReturn {
                let _ = self.ivars().handle.send(Command::ImportText {
                    text,
                    subscription: None,
                });
            } else if response == NSAlertThirdButtonReturn {
                let format = if text.trim_start().starts_with(['{', '[']) {
                    "json"
                } else {
                    "yaml"
                };
                let _ = self.ivars().handle.send(Command::ConnectRaw {
                    text,
                    format: format.to_owned(),
                });
            }
        }

        #[unsafe(method(addRoute:))]
        fn add_route(&self, _sender: &AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let accessory = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 420.0, 170.0));
            let kind_label = NSTextField::labelWithString(&NSString::from_str("Match"), mtm);
            kind_label.setFrame(rect(0.0, 138.0, 70.0, 18.0));
            let kind = NSPopUpButton::new(mtm);
            kind.setFrame(rect(80.0, 130.0, 320.0, 28.0));
            for label in [
                "Domain",
                "Domain suffix",
                "Domain keyword",
                "IP",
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
            ] {
                kind.addItemWithTitle(&NSString::from_str(label));
            }
            kind.selectItemAtIndex(route_kind_index(RouteKind::Domain));
            let value_label = NSTextField::labelWithString(&NSString::from_str("Value"), mtm);
            value_label.setFrame(rect(0.0, 100.0, 70.0, 18.0));
            let value = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
            value.setFrame(rect(80.0, 92.0, 320.0, 26.0));
            let action_label = NSTextField::labelWithString(&NSString::from_str("Action"), mtm);
            action_label.setFrame(rect(0.0, 62.0, 70.0, 18.0));
            let action = NSPopUpButton::new(mtm);
            action.setFrame(rect(80.0, 54.0, 160.0, 28.0));
            for label in ["Proxy", "Direct", "Block"] {
                action.addItemWithTitle(&NSString::from_str(label));
            }
            let note = NSTextField::labelWithString(
                &NSString::from_str("Rules apply in order and reload the engine."),
                mtm,
            );
            note.setFrame(rect(0.0, 18.0, 400.0, 18.0));
            note.setFont(Some(&NSFont::systemFontOfSize(11.0)));
            for view in [
                &kind_label as &NSView,
                &kind,
                &value_label,
                &value,
                &action_label,
                &action,
                &note,
            ] {
                accessory.addSubview(view);
            }
            let alert = NSAlert::new(mtm);
            alert.setMessageText(&NSString::from_str("Add routing rule"));
            alert.setAccessoryView(Some(&accessory));
            alert.addButtonWithTitle(&NSString::from_str("Add"));
            alert.addButtonWithTitle(&NSString::from_str("Cancel"));
            if alert.runModal() != NSAlertFirstButtonReturn {
                return;
            }
            let value = value.stringValue().to_string();
            if value.trim().is_empty() {
                return;
            }
            let rule = RoutingRule::new(
                route_kind_from_index(kind.indexOfSelectedItem()),
                value,
                route_action_from_index(action.indexOfSelectedItem()),
            );
            let mut rules = self.ivars().settings.borrow().routing.clone();
            rules.push(rule);
            self.ivars().routing_selected.set(rules.len().saturating_sub(1));
            self.send_routing(rules);
        }

        #[unsafe(method(addPreset:))]
        fn add_preset(&self, sender: &NSButton) {
            let (kind, value, action) = match sender.tag() {
                0 => (RouteKind::Geosite, "category-ads-all", RouteAction::Block),
                1 => (RouteKind::GeoIp, "private", RouteAction::Direct),
                _ => (RouteKind::Geosite, "cn", RouteAction::Direct),
            };
            let mut rules = self.ivars().settings.borrow().routing.clone();
            rules.push(RoutingRule::new(kind, value, action));
            self.ivars()
                .routing_selected
                .set(rules.len().saturating_sub(1));
            self.send_routing(rules);
        }

        #[unsafe(method(removeRoute:))]
        fn remove_route(&self, _sender: &AnyObject) {
            let Some(index) = self.selected_route() else {
                return;
            };
            let mut rules = self.ivars().settings.borrow().routing.clone();
            if index < rules.len() {
                rules.remove(index);
                self.send_routing(rules);
            }
        }

        #[unsafe(method(toggleRoute:))]
        fn toggle_route(&self, _sender: &AnyObject) {
            let Some(index) = self.selected_route() else {
                return;
            };
            let mut rules = self.ivars().settings.borrow().routing.clone();
            if let Some(rule) = rules.get_mut(index) {
                rule.enabled = !rule.enabled;
                self.send_routing(rules);
            }
        }

        #[unsafe(method(routeUp:))]
        fn route_up(&self, _sender: &AnyObject) {
            let Some(index) = self.selected_route() else {
                return;
            };
            let mut rules = self.ivars().settings.borrow().routing.clone();
            if index > 0 && index < rules.len() {
                rules.swap(index, index - 1);
                self.ivars().routing_selected.set(index - 1);
                self.send_routing(rules);
            }
        }

        #[unsafe(method(routeDown:))]
        fn route_down(&self, _sender: &AnyObject) {
            let Some(index) = self.selected_route() else {
                return;
            };
            let mut rules = self.ivars().settings.borrow().routing.clone();
            if index + 1 < rules.len() {
                rules.swap(index, index + 1);
                self.ivars().routing_selected.set(index + 1);
                self.send_routing(rules);
            }
        }

        #[unsafe(method(searchLogs:))]
        fn search_logs(&self, _sender: &NSSearchField) {
            let query = self.ivars().log_search.stringValue().to_string();
            self.ivars().log_filter.replace(query);
            self.render_logs();
        }

        #[unsafe(method(filterLogs:))]
        fn filter_logs(&self, sender: &NSPopUpButton) {
            let index = usize::try_from(sender.indexOfSelectedItem()).unwrap_or(0);
            self.ivars().log_level_filter.set(index);
            self.render_logs();
        }

        #[unsafe(method(clearLogs:))]
        fn clear_logs(&self, _sender: &AnyObject) {
            self.ivars().logs.borrow_mut().clear();
            self.ivars()
                .log_view
                .setString(&NSString::from_str(""));
            self.ivars()
                .home_activity
                .setString(&NSString::from_str(""));
            let _ = self.ivars().handle.send(Command::ClearLogs);
        }

        #[unsafe(method(copyLogs:))]
        fn copy_logs(&self, _sender: &AnyObject) {
            let text = self.ivars().logs.borrow().iter().cloned().collect::<Vec<_>>().join("\n");
            let pasteboard = NSPasteboard::generalPasteboard();
            pasteboard.clearContents();
            pasteboard.setString_forType(
                &NSString::from_str(&text),
                unsafe { NSPasteboardTypeString },
            );
        }

        #[unsafe(method(copyDiagnostics:))]
        fn copy_diagnostics(&self, _sender: &AnyObject) {
            let settings = self.ivars().settings.borrow();
            let mode = match settings.mode {
                ProxyMode::System => "system proxy",
                ProxyMode::Tun => "TUN",
                ProxyMode::Manual => "manual",
            };
            let on_off = |enabled: bool| if enabled { "on" } else { "off" };
            let status = match &*self.ivars().state.borrow() {
                ConnectionState::Failed(why) => format!("Failed: {why}"),
                other => other.label().to_owned(),
            };
            let text = format!(
                "ferrox diagnostics\nmode: {mode}\nsocks: {} ({})\nhttp: {} ({})\nmixed: {} ({})\nengine port: {}\nlane: {}\nstate: {status}\nengine: {}",
                settings.local_socks_port,
                on_off(settings.local_socks_enabled),
                settings.local_http_port,
                on_off(settings.local_http_enabled),
                settings.local_mixed_port,
                on_off(settings.local_mixed_enabled),
                settings.engine_socks_port,
                settings.lane.kind.label(),
                self.ivars().engine.stringValue(),
            );
            let pasteboard = NSPasteboard::generalPasteboard();
            pasteboard.clearContents();
            pasteboard.setString_forType(
                &NSString::from_str(&text),
                unsafe { NSPasteboardTypeString },
            );
        }
    }
);

impl Controller {
    #[allow(clippy::too_many_lines)]
    fn profile_dialog(&self, existing: Option<Profile>) {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let profile = existing.as_ref();
        let fields = profile
            .and_then(|profile| profile.link.as_deref())
            .and_then(|link| decompose(link).ok());
        let default_protocol = profile.map_or(Protocol::Vless, |profile| profile.protocol);
        let protocol = fields
            .as_ref()
            .map_or(default_protocol, |fields| fields.protocol);
        let sstp_form = if protocol == Protocol::Sstp {
            profile
                .and_then(|profile| profile.raw.as_deref())
                .and_then(ferrox_client::config::sstp_form_from_raw)
        } else {
            None
        };
        let slipstream_form = if protocol == Protocol::Slipstream {
            profile
                .and_then(|profile| profile.raw.as_deref())
                .and_then(ferrox_client::config::slipstream_form_from_raw)
        } else {
            None
        };
        let ikev2_form = if protocol == Protocol::Ikev2 {
            profile
                .and_then(|profile| profile.raw.as_deref())
                .and_then(ferrox_client::config::ikev2_form_from_raw)
        } else {
            None
        };
        let name_value = profile.map_or_else(String::new, |profile| profile.name.clone());
        let address_value = if let Some(form) = &sstp_form {
            form.server.clone()
        } else if let Some(form) = &ikev2_form {
            form.server.clone()
        } else if let Some(form) = &slipstream_form {
            form.domain.clone()
        } else {
            profile.map_or_else(String::new, |profile| {
                if profile.address.is_empty() {
                    fields
                        .as_ref()
                        .map_or_else(String::new, |fields| fields.host.clone())
                } else {
                    profile.address.clone()
                }
            })
        };
        let port_default = default_port(protocol);
        let port_value = if let Some(port) = sstp_form
            .as_ref()
            .map(|form| form.port)
            .or_else(|| ikev2_form.as_ref().map(|form| form.port))
            .or_else(|| slipstream_form.as_ref().map(|form| form.port))
        {
            port
        } else {
            profile.map_or(443, |profile| {
                if profile.port == 0 {
                    fields.as_ref().map_or(port_default, |fields| fields.port)
                } else {
                    profile.port
                }
            })
        };
        let userinfo_value = fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.userinfo.clone());
        let sni_value = fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("sni").to_owned());
        let transport_value = fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("type").to_owned());
        let path_value = fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("path").to_owned());
        let security_value = fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("security").to_owned());
        let private_key_path_value = fields.as_ref().map_or_else(String::new, |fields| {
            fields.param("private_key_path").to_owned()
        });
        let host_key_value = fields
            .as_ref()
            .map_or_else(String::new, |fields| fields.param("host_key").to_owned());
        let host_key_algorithms_value = fields.as_ref().map_or_else(String::new, |fields| {
            fields.param("host_key_algorithms").to_owned()
        });
        let client_version_value = fields.as_ref().map_or_else(String::new, |fields| {
            fields.param("client_version").to_owned()
        });
        // Tunnel protocols carry their settings as a raw outbound: prefill the generic fields from it so sni/transport/path/security show the values they will save back (server name / network / data ciphers / auth digest for OpenVPN).
        let (userinfo_value, sni_value, transport_value, path_value, security_value) =
            if protocol == Protocol::OpenVpn {
                match profile
                    .and_then(|profile| profile.raw.as_deref())
                    .and_then(ferrox_client::config::openvpn_form_from_raw)
                {
                    Some(form) => (
                        ferrox_client::config::join_user_pass(&form.username, &form.password),
                        form.server_name,
                        form.network,
                        form.data_ciphers,
                        form.auth,
                    ),
                    None => (
                        userinfo_value,
                        sni_value,
                        transport_value,
                        path_value,
                        security_value,
                    ),
                }
            } else if protocol == Protocol::OpenConnect {
                match profile
                    .and_then(|profile| profile.raw.as_deref())
                    .and_then(ferrox_client::config::openconnect_form_from_raw)
                {
                    Some(form) => (
                        ferrox_client::config::join_user_pass(&form.username, &form.password),
                        sni_value,
                        transport_value,
                        path_value,
                        security_value,
                    ),
                    None => (
                        userinfo_value,
                        sni_value,
                        transport_value,
                        path_value,
                        security_value,
                    ),
                }
            } else if protocol == Protocol::Sstp {
                match &sstp_form {
                    Some(form) => (
                        ferrox_client::config::join_user_pass(&form.username, &form.password),
                        form.server_name.clone(),
                        form.auth_methods.clone(),
                        form.identity.clone(),
                        security_value,
                    ),
                    None => (
                        userinfo_value,
                        sni_value,
                        transport_value,
                        path_value,
                        security_value,
                    ),
                }
            } else if protocol == Protocol::Ikev2 {
                match &ikev2_form {
                    Some(form) => (
                        ferrox_client::config::join_user_pass(&form.username, &form.password),
                        sni_value,
                        form.transport.clone(),
                        path_value,
                        security_value,
                    ),
                    None => (
                        userinfo_value,
                        sni_value,
                        transport_value,
                        path_value,
                        security_value,
                    ),
                }
            } else if protocol == Protocol::Slipstream {
                match &slipstream_form {
                    Some(form) => (
                        userinfo_value,
                        form.server_name.clone(),
                        form.resolvers.clone(),
                        form.encoding.clone(),
                        form.congestion.clone(),
                    ),
                    None => (
                        userinfo_value,
                        sni_value,
                        transport_value,
                        path_value,
                        security_value,
                    ),
                }
            } else {
                (
                    userinfo_value,
                    sni_value,
                    transport_value,
                    path_value,
                    security_value,
                )
            };
        let (
            ca_cert_value,
            auth_key_value,
            auth_key_path_value,
            auth_direction_value,
            auth_group_value,
            _cookie_value,
        ) = if protocol == Protocol::OpenVpn {
            match profile
                .and_then(|profile| profile.raw.as_deref())
                .and_then(ferrox_client::config::openvpn_form_from_raw)
            {
                Some(form) => (
                    form.ca_cert,
                    form.auth_key,
                    form.auth_key_path,
                    form.auth_direction,
                    String::new(),
                    String::new(),
                ),
                None => (
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ),
            }
        } else if protocol == Protocol::OpenConnect {
            match profile
                .and_then(|profile| profile.raw.as_deref())
                .and_then(ferrox_client::config::openconnect_form_from_raw)
            {
                Some(form) => (
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    form.auth_group,
                    form.cookie,
                ),
                None => (
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ),
            }
        } else if let Some(form) = &sstp_form {
            (
                form.ca_cert.clone(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            )
        } else if let Some(form) = &slipstream_form {
            (
                form.ca_cert.clone(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            )
        } else {
            (
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            )
        };

        let accessory = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 760.0));
        let name_label = NSTextField::labelWithString(&NSString::from_str("Name"), mtm);
        name_label.setFrame(rect(0.0, 304.0, 80.0, 18.0));
        let name = NSTextField::textFieldWithString(&NSString::from_str(&name_value), mtm);
        name.setFrame(rect(90.0, 298.0, 510.0, 26.0));
        let protocol_label = NSTextField::labelWithString(&NSString::from_str("Protocol"), mtm);
        protocol_label.setFrame(rect(0.0, 270.0, 80.0, 18.0));
        let protocol_box = NSPopUpButton::new(mtm);
        protocol_box.setFrame(rect(90.0, 262.0, 510.0, 26.0));
        for candidate in PROTOCOLS {
            protocol_box.addItemWithTitle(&NSString::from_str(candidate.label()));
        }
        protocol_box.selectItemAtIndex(protocol_index(protocol));
        let address_label = NSTextField::labelWithString(&NSString::from_str("Server"), mtm);
        address_label.setFrame(rect(0.0, 234.0, 80.0, 18.0));
        let address = NSTextField::textFieldWithString(&NSString::from_str(&address_value), mtm);
        address.setFrame(rect(90.0, 228.0, 300.0, 26.0));
        let port_label = NSTextField::labelWithString(&NSString::from_str("Port"), mtm);
        port_label.setFrame(rect(410.0, 234.0, 60.0, 18.0));
        let port =
            NSTextField::textFieldWithString(&NSString::from_str(&port_value.to_string()), mtm);
        port.setFrame(rect(470.0, 228.0, 130.0, 26.0));
        let userinfo_label = NSTextField::labelWithString(&NSString::from_str("Credential"), mtm);
        userinfo_label.setFrame(rect(0.0, 198.0, 80.0, 18.0));
        let userinfo =
            NSSecureTextField::initWithFrame(mtm.alloc(), rect(90.0, 192.0, 510.0, 26.0));
        userinfo.setStringValue(&NSString::from_str(&userinfo_value));
        userinfo.setPlaceholderString(Some(&NSString::from_str(
            "uuid, password, method:password or PSK",
        )));
        let sni_label = NSTextField::labelWithString(&NSString::from_str("SNI"), mtm);
        sni_label.setFrame(rect(0.0, 162.0, 80.0, 18.0));
        let sni = NSTextField::textFieldWithString(&NSString::from_str(&sni_value), mtm);
        sni.setFrame(rect(90.0, 156.0, 200.0, 26.0));
        let transport_label = NSTextField::labelWithString(&NSString::from_str("Transport"), mtm);
        transport_label.setFrame(rect(310.0, 162.0, 90.0, 18.0));
        let transport =
            NSTextField::textFieldWithString(&NSString::from_str(&transport_value), mtm);
        transport.setFrame(rect(400.0, 156.0, 200.0, 26.0));
        transport.setPlaceholderString(Some(&NSString::from_str("ws, grpc, http, h2, kcp, quic")));
        let path_label = NSTextField::labelWithString(&NSString::from_str("Path"), mtm);
        path_label.setFrame(rect(0.0, 126.0, 80.0, 18.0));
        let path = NSTextField::textFieldWithString(&NSString::from_str(&path_value), mtm);
        path.setFrame(rect(90.0, 120.0, 200.0, 26.0));
        path.setPlaceholderString(Some(&NSString::from_str("/ws")));
        let security_label = NSTextField::labelWithString(&NSString::from_str("Security"), mtm);
        security_label.setFrame(rect(310.0, 126.0, 90.0, 18.0));
        let security = NSTextField::textFieldWithString(&NSString::from_str(&security_value), mtm);
        security.setFrame(rect(400.0, 120.0, 200.0, 26.0));
        security.setPlaceholderString(Some(&NSString::from_str("tls, reality, none")));
        let ssh_label = NSTextField::labelWithString(&NSString::from_str("SSH private key"), mtm);
        ssh_label.setFrame(rect(0.0, 532.0, 160.0, 18.0));
        let private_key_scroll =
            NSScrollView::initWithFrame(mtm.alloc(), rect(90.0, 430.0, 510.0, 96.0));
        private_key_scroll.setHasVerticalScroller(true);
        let private_key_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 510.0, 96.0));
        private_key_view.setEditable(true);
        private_key_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
        if let Some(fields) = &fields {
            private_key_view.setString(&NSString::from_str(fields.param("private_key")));
        }
        private_key_scroll.setDocumentView(Some(&private_key_view));
        let private_key_path_label =
            NSTextField::labelWithString(&NSString::from_str("Key path"), mtm);
        private_key_path_label.setFrame(rect(0.0, 400.0, 80.0, 18.0));
        let private_key_path =
            NSTextField::textFieldWithString(&NSString::from_str(&private_key_path_value), mtm);
        private_key_path.setFrame(rect(90.0, 394.0, 490.0, 26.0));
        private_key_path.setPlaceholderString(Some(&NSString::from_str("/path/to/id_ed25519")));
        let host_key_label =
            NSTextField::labelWithString(&NSString::from_str("Pinned host key"), mtm);
        host_key_label.setFrame(rect(0.0, 366.0, 90.0, 18.0));
        let host_key = NSTextField::textFieldWithString(&NSString::from_str(&host_key_value), mtm);
        host_key.setFrame(rect(90.0, 360.0, 240.0, 26.0));
        host_key.setPlaceholderString(Some(&NSString::from_str("SHA256:...")));
        let host_key_algorithms_label =
            NSTextField::labelWithString(&NSString::from_str("Host key algorithms"), mtm);
        host_key_algorithms_label.setFrame(rect(340.0, 366.0, 140.0, 18.0));
        let host_key_algorithms =
            NSTextField::textFieldWithString(&NSString::from_str(&host_key_algorithms_value), mtm);
        host_key_algorithms.setFrame(rect(400.0, 360.0, 200.0, 26.0));
        let client_version_label =
            NSTextField::labelWithString(&NSString::from_str("Client version"), mtm);
        client_version_label.setFrame(rect(0.0, 332.0, 90.0, 18.0));
        let client_version =
            NSTextField::textFieldWithString(&NSString::from_str(&client_version_value), mtm);
        client_version.setFrame(rect(90.0, 326.0, 510.0, 26.0));
        let tunnel_label = NSTextField::labelWithString(
            &NSString::from_str("OpenVPN / OpenConnect / SSTP / SlipStream"),
            mtm,
        );
        tunnel_label.setFrame(rect(0.0, 734.0, 300.0, 18.0));
        tunnel_label.setFont(Some(&NSFont::boldSystemFontOfSize(13.0)));
        let ca_label =
            NSTextField::labelWithString(&NSString::from_str("CA certificate (PEM or path)"), mtm);
        ca_label.setFrame(rect(0.0, 712.0, 160.0, 18.0));
        let ca_scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(90.0, 614.0, 510.0, 96.0));
        ca_scroll.setHasVerticalScroller(true);
        let ca_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 510.0, 96.0));
        ca_view.setEditable(true);
        ca_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
        ca_view.setString(&NSString::from_str(&ca_cert_value));
        ca_scroll.setDocumentView(Some(&ca_view));
        let auth_key_path_label =
            NSTextField::labelWithString(&NSString::from_str("TLS-auth key path"), mtm);
        auth_key_path_label.setFrame(rect(0.0, 590.0, 120.0, 18.0));
        let auth_key_path =
            NSTextField::textFieldWithString(&NSString::from_str(&auth_key_path_value), mtm);
        auth_key_path.setFrame(rect(90.0, 584.0, 240.0, 26.0));
        auth_key_path.setPlaceholderString(Some(&NSString::from_str("/path/to/tls-auth.key")));
        let auth_direction_label =
            NSTextField::labelWithString(&NSString::from_str("TLS-auth direction"), mtm);
        auth_direction_label.setFrame(rect(340.0, 590.0, 130.0, 18.0));
        let auth_direction =
            NSTextField::textFieldWithString(&NSString::from_str(&auth_direction_value), mtm);
        auth_direction.setFrame(rect(400.0, 584.0, 200.0, 26.0));
        auth_direction.setPlaceholderString(Some(&NSString::from_str("client / server")));
        let auth_key_label =
            NSTextField::labelWithString(&NSString::from_str("TLS-auth key (inline)"), mtm);
        auth_key_label.setFrame(rect(0.0, 558.0, 180.0, 18.0));
        let auth_key = NSTextField::textFieldWithString(&NSString::from_str(&auth_key_value), mtm);
        auth_key.setFrame(rect(90.0, 552.0, 240.0, 26.0));
        let auth_group_label = NSTextField::labelWithString(&NSString::from_str("Auth group"), mtm);
        auth_group_label.setFrame(rect(340.0, 558.0, 100.0, 18.0));
        let auth_group =
            NSTextField::textFieldWithString(&NSString::from_str(&auth_group_value), mtm);
        auth_group.setFrame(rect(400.0, 552.0, 200.0, 26.0));
        let enabled = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Enabled"), None, None, mtm)
        };
        enabled.setButtonType(NSButtonType::Switch);
        enabled.setFrame(rect(90.0, 80.0, 120.0, 24.0));
        enabled.setState(if profile.is_some_and(|profile| profile.enabled) {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
        let hint = NSTextField::labelWithString(
            &NSString::from_str("Leave transport and security blank for a plain link."),
            mtm,
        );
        hint.setFrame(rect(0.0, 44.0, 510.0, 18.0));
        hint.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        hint.setTextColor(Some(&NSColor::secondaryLabelColor()));
        for view in [
            &name_label as &NSView,
            &name,
            &protocol_label,
            &protocol_box,
            &address_label,
            &address,
            &port_label,
            &port,
            &userinfo_label,
            &userinfo,
            &sni_label,
            &sni,
            &transport_label,
            &transport,
            &path_label,
            &path,
            &security_label,
            &security,
            &ssh_label,
            &private_key_scroll,
            &private_key_path_label,
            &private_key_path,
            &host_key_label,
            &host_key,
            &host_key_algorithms_label,
            &host_key_algorithms,
            &client_version_label,
            &client_version,
            &tunnel_label,
            &ca_label,
            &ca_scroll,
            &auth_key_path_label,
            &auth_key_path,
            &auth_direction_label,
            &auth_direction,
            &auth_key_label,
            &auth_key,
            &auth_group_label,
            &auth_group,
            &enabled,
            &hint,
        ] {
            accessory.addSubview(view);
        }
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&NSString::from_str(if existing.is_some() {
            "Edit profile"
        } else {
            "Add profile"
        }));
        alert.setInformativeText(&NSString::from_str(
            "The fields build the same share link a paste would import.",
        ));
        alert.addButtonWithTitle(&NSString::from_str("Save"));
        if existing.is_some() {
            alert.addButtonWithTitle(&NSString::from_str("Delete"));
        }
        alert.addButtonWithTitle(&NSString::from_str("Cancel"));
        alert.setAccessoryView(Some(&accessory));
        let response = alert.runModal();
        if response != NSAlertFirstButtonReturn {
            if existing.is_some() && response == NSAlertSecondButtonReturn {
                let Some(profile) = &existing else {
                    return;
                };
                let confirm = NSAlert::new(mtm);
                confirm.setMessageText(&NSString::from_str(&format!("Delete {}?", profile.name)));
                confirm.setInformativeText(&NSString::from_str("This cannot be undone."));
                confirm.addButtonWithTitle(&NSString::from_str("Delete"));
                confirm.addButtonWithTitle(&NSString::from_str("Cancel"));
                if confirm.runModal() == NSAlertFirstButtonReturn {
                    let _ = self.ivars().handle.send(Command::RemoveProfile(profile.id));
                }
            }
            return;
        }
        let new_name = name.stringValue().to_string();
        let new_enabled = enabled.state() == NSControlStateValueOn;
        let selected = protocol_at(protocol_box.indexOfSelectedItem());
        if matches!(
            selected,
            Protocol::OpenVpn
                | Protocol::OpenConnect
                | Protocol::Sstp
                | Protocol::Slipstream
                | Protocol::Ikev2
        ) {
            if address.stringValue().to_string().trim().is_empty() {
                show_warning(mtm, "a server address is required");
                return;
            }
            let (username, password) =
                ferrox_client::config::split_user_pass(&userinfo.stringValue().to_string());
            let updated_port = port.stringValue().to_string().parse().unwrap_or(0);
            let raw = if selected == Protocol::OpenVpn {
                let extra_servers = existing
                    .as_ref()
                    .and_then(|profile| profile.raw.as_deref())
                    .and_then(ferrox_client::config::openvpn_form_from_raw)
                    .map_or_else(Vec::new, |form| form.extra_servers);
                ferrox_client::config::openvpn_outbound_json(&ferrox_client::config::OpenVpnForm {
                    server: address.stringValue().to_string().trim().to_owned(),
                    port: updated_port,
                    network: transport
                        .stringValue()
                        .to_string()
                        .trim()
                        .to_ascii_lowercase(),
                    username,
                    password,
                    server_name: sni.stringValue().to_string().trim().to_owned(),
                    ca_cert: ca_view.string().to_string().trim().to_owned(),
                    auth_key: auth_key.stringValue().to_string().trim().to_owned(),
                    auth_key_path: auth_key_path.stringValue().to_string().trim().to_owned(),
                    auth_direction: auth_direction
                        .stringValue()
                        .to_string()
                        .trim()
                        .to_ascii_lowercase(),
                    data_ciphers: path.stringValue().to_string().trim().to_owned(),
                    auth: security.stringValue().to_string().trim().to_owned(),
                    extra_servers,
                    ..ferrox_client::config::OpenVpnForm::default()
                })
            } else if selected == Protocol::OpenConnect {
                let cookie = existing
                    .as_ref()
                    .and_then(|profile| profile.raw.as_deref())
                    .and_then(ferrox_client::config::openconnect_form_from_raw)
                    .map_or_else(String::new, |form| form.cookie);
                ferrox_client::config::openconnect_outbound_json(
                    &ferrox_client::config::OpenConnectForm {
                        server: address.stringValue().to_string().trim().to_owned(),
                        username,
                        password,
                        auth_group: auth_group.stringValue().to_string().trim().to_owned(),
                        cookie,
                    },
                )
            } else if selected == Protocol::Sstp {
                let current = ferrox_client::config::SstpForm {
                    server: address.stringValue().to_string().trim().to_owned(),
                    port: updated_port,
                    username: username.clone(),
                    password: password.clone(),
                    identity: path.stringValue().to_string().trim().to_owned(),
                    auth_methods: transport.stringValue().to_string().trim().to_owned(),
                    server_name: sni.stringValue().to_string().trim().to_owned(),
                    ca_cert: ca_view.string().to_string().trim().to_owned(),
                    ..sstp_form.clone().unwrap_or_default()
                };
                let Some(options) = sstp_options_dialog(mtm, Some(&current)) else {
                    return;
                };
                ferrox_client::config::sstp_outbound_json(&options)
            } else if selected == Protocol::Ikev2 {
                let current = ferrox_client::config::Ikev2Form {
                    server: address.stringValue().to_string().trim().to_owned(),
                    port: updated_port,
                    transport: transport.stringValue().to_string().trim().to_owned(),
                    username: username.clone(),
                    password: password.clone(),
                    ..ikev2_form.clone().unwrap_or_default()
                };
                let Some(options) = ikev2_options_dialog(mtm, Some(&current)) else {
                    return;
                };
                ferrox_client::config::ikev2_outbound_json(&options)
            } else {
                let Some(options) = slipstream_options_dialog(mtm, slipstream_form.as_ref()) else {
                    return;
                };
                ferrox_client::config::slipstream_outbound_json(
                    &ferrox_client::config::SlipstreamForm {
                        domain: address.stringValue().to_string().trim().to_owned(),
                        resolvers: transport.stringValue().to_string().trim().to_owned(),
                        port: updated_port,
                        encoding: path.stringValue().to_string().trim().to_owned(),
                        congestion: security.stringValue().to_string().trim().to_owned(),
                        server_name: sni.stringValue().to_string().trim().to_owned(),
                        ca_cert: ca_view.string().to_string().trim().to_owned(),
                        ..options
                    },
                )
            };
            let endpoint = if selected == Protocol::Slipstream {
                let resolvers = transport.stringValue().to_string();
                resolvers
                    .split(',')
                    .map(str::trim)
                    .find(|resolver| !resolver.is_empty())
                    .map_or_else(
                        || address.stringValue().to_string().trim().to_owned(),
                        ToOwned::to_owned,
                    )
            } else {
                address.stringValue().to_string().trim().to_owned()
            };
            let is_new = existing.is_none();
            let mut updated = existing.unwrap_or_else(|| Profile::new(new_name.clone(), selected));
            updated.name = new_name;
            updated.protocol = selected;
            updated.address.clear();
            updated.address.push_str(&endpoint);
            updated.port = updated_port;
            updated.link = None;
            updated.raw = Some(raw);
            updated.enabled = new_enabled;
            let command = if is_new {
                Command::AddProfile(Box::new(updated))
            } else {
                Command::UpdateProfile(Box::new(updated))
            };
            let _ = self.ivars().handle.send(command);
            return;
        }
        if let Some(profile) = &existing
            && profile.link.is_none()
            && profile.raw.is_some()
        {
            let mut updated = profile.clone();
            updated.name = new_name;
            updated.enabled = new_enabled;
            let _ = self
                .ivars()
                .handle
                .send(Command::UpdateProfile(Box::new(updated)));
            return;
        }
        let protocol = protocol_at(protocol_box.indexOfSelectedItem());
        if protocol == Protocol::Wireguard {
            show_warning(
                mtm,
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
        fields.host = address.stringValue().to_string();
        fields.port = port.stringValue().to_string().parse().unwrap_or(0);
        fields.userinfo = userinfo.stringValue().to_string();
        fields.set_param("sni", &sni.stringValue().to_string());
        fields.set_param("type", &transport.stringValue().to_string());
        fields.set_param("path", &path.stringValue().to_string());
        fields.set_param("security", &security.stringValue().to_string());
        if protocol == Protocol::Ssh {
            fields.set_param("private_key", &private_key_view.string().to_string());
            fields.set_param(
                "private_key_path",
                &private_key_path.stringValue().to_string(),
            );
            fields.set_param("host_key", &host_key.stringValue().to_string());
            fields.set_param(
                "host_key_algorithms",
                &host_key_algorithms.stringValue().to_string(),
            );
            fields.set_param("client_version", &client_version.stringValue().to_string());
        }
        let link = match compose(&fields) {
            Ok(link) => link,
            Err(error) => {
                show_warning(mtm, &error);
                return;
            }
        };
        let is_new = existing.is_none();
        let mut updated = existing.unwrap_or_else(|| Profile::new(fields.name.clone(), protocol));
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
        let _ = self.ivars().handle.send(command);
    }

    fn lane_from_controls(&self) -> LaneSettings {
        let controls = self.ivars();
        LaneSettings {
            kind: lane_kind_from_index(controls.lane_kind.indexOfSelectedItem()),
            region: controls.lane_region.stringValue().to_string(),
            city: controls.lane_city.stringValue().to_string(),
            carrier: lane_carrier_from_index(controls.lane_carrier.indexOfSelectedItem()),
            warp_mode: lane_warp_mode_from_index(controls.lane_warp_mode.indexOfSelectedItem()),
            chain_warp: controls.lane_chain.state() == NSControlStateValueOn,
            udp_via: lane_udp_from_index(controls.lane_udp.indexOfSelectedItem()),
            psiphon_protocol: controls.lane_psiphon.stringValue().to_string(),
            bind_interface: controls.lane_bind_interface.borrow().clone(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn new(
        mtm: MainThreadMarker,
        handle: ClientHandle,
        inbox: Arc<Mutex<VecDeque<Event>>>,
        wake: Arc<AtomicBool>,
        content: &NSView,
        window: &NSWindow,
    ) -> Retained<Self> {
        let status_item =
            NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        if let Some(button) = status_item.button(mtm) {
            if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str("shield.lefthalf.filled"),
                None,
            ) {
                image.setTemplate(true);
                button.setImage(Some(&image));
            } else {
                button.setTitle(&NSString::from_str("F"));
            }
        }

        let sidebar = NSVisualEffectView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 200.0, 680.0));
        sidebar.setMaterial(NSVisualEffectMaterial::Sidebar);
        sidebar.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
        sidebar.setState(NSVisualEffectState::Active);
        stretch_height(&sidebar);
        content.addSubview(&sidebar);

        let header =
            NSVisualEffectView::initWithFrame(mtm.alloc(), rect(200.0, 570.0, 920.0, 110.0));
        header.setMaterial(NSVisualEffectMaterial::HeaderView);
        header.setBlendingMode(NSVisualEffectBlendingMode::WithinWindow);
        header.setState(NSVisualEffectState::Active);
        stretch_width(&header);
        content.addSubview(&header);

        let status = NSTextField::labelWithString(&NSString::from_str("Home"), mtm);
        status.setFrame(rect(220.0, 628.0, 620.0, 26.0));
        status.setFont(Some(&NSFont::boldSystemFontOfSize(20.0)));
        stretch_width(&status);

        let connection = NSTextField::labelWithString(&NSString::from_str("Disconnected"), mtm);
        connection.setFrame(rect(220.0, 606.0, 620.0, 18.0));
        connection.setFont(Some(&NSFont::systemFontOfSize(12.0)));
        connection.setTextColor(Some(&NSColor::secondaryLabelColor()));
        stretch_width(&connection);

        let engine = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        engine.setFrame(rect(220.0, 588.0, 620.0, 16.0));
        engine.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        engine.setTextColor(Some(&NSColor::secondaryLabelColor()));
        stretch_width(&engine);

        let traffic = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        traffic.setFrame(rect(220.0, 570.0, 680.0, 16.0));
        traffic.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        traffic.setTextColor(Some(&NSColor::secondaryLabelColor()));
        stretch_width(&traffic);

        let connect = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Connect"), None, None, mtm)
        };
        connect.setFrame(rect(940.0, 618.0, 150.0, 36.0));
        style_primary(&connect, &NSColor::controlAccentColor());
        anchor_right(&connect);

        let brand = NSTextField::labelWithString(&NSString::from_str("Ferrox"), mtm);
        brand.setFrame(rect(18.0, 640.0, 170.0, 28.0));
        brand.setFont(Some(&NSFont::boldSystemFontOfSize(20.0)));
        let tagline = NSTextField::labelWithString(&NSString::from_str("fast · synchronous"), mtm);
        tagline.setFrame(rect(18.0, 622.0, 170.0, 16.0));
        tagline.setFont(Some(&NSFont::systemFontOfSize(11.0)));

        let mut nav = Vec::new();
        let mut nav_pages = Vec::new();
        let mut nav_headings = Vec::new();
        for (text, y) in [("CONNECTION", 552.0), ("LIBRARY", 378.0)] {
            let heading = NSTextField::labelWithString(&NSString::from_str(text), mtm);
            heading.setFrame(rect(18.0, y, 170.0, 16.0));
            heading.setFont(Some(&NSFont::boldSystemFontOfSize(10.0)));
            heading.setTextColor(Some(&NSColor::secondaryLabelColor()));
            nav_headings.push(heading);
        }
        for (title, symbol, page, y) in [
            ("Home", "house", 0, 518.0),
            ("Profiles", "square.stack.3d.up", 1, 480.0),
            ("Traffic", "arrow.up.arrow.down", 3, 442.0),
            ("Logs", "list.bullet.rectangle", 7, 404.0),
            ("Subscriptions", "arrow.triangle.2.circlepath", 2, 344.0),
            ("Routing", "arrow.triangle.branch", 4, 306.0),
            ("DNS", "globe", 5, 268.0),
            ("Settings", "gearshape", 6, 230.0),
        ] {
            let button = unsafe {
                NSButton::buttonWithTitle_target_action(&NSString::from_str(title), None, None, mtm)
            };
            button.setButtonType(NSButtonType::PushOnPushOff);
            button.setBordered(false);
            button.setWantsLayer(true);
            button.setFrame(rect(14.0, y, 172.0, 34.0));
            button.setFont(Some(&NSFont::systemFontOfSize(13.0)));
            button.setAlignment(NSTextAlignment::Left);
            button.setImagePosition(NSCellImagePosition::ImageLeading);
            button.setImageHugsTitle(true);
            button.setImageScaling(NSImageScaling::ScaleProportionallyDown);
            if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str(symbol),
                None,
            ) {
                image.setTemplate(true);
                image.setSize(NSSize::new(15.0, 15.0));
                button.setImage(Some(&image));
            }
            nav_pages.push(page);
            nav.push(button);
        }

        let footer = NSTextField::labelWithString(&NSString::from_str("ferrox-client 0.1"), mtm);
        footer.setFrame(rect(18.0, 20.0, 170.0, 18.0));
        footer.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        footer.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let status_dot = NSView::initWithFrame(mtm.alloc(), rect(18.0, 72.0, 9.0, 9.0));
        status_dot.setWantsLayer(true);
        if let Some(layer) = status_dot.layer() {
            layer.setCornerRadius(4.5);
            let cg = NSColor::secondaryLabelColor().CGColor();
            layer.setBackgroundColor(Some(&cg));
        }
        let sidebar_state = NSTextField::labelWithString(&NSString::from_str("Disconnected"), mtm);
        sidebar_state.setFrame(rect(34.0, 66.0, 156.0, 18.0));
        sidebar_state.setFont(Some(&NSFont::boldSystemFontOfSize(11.0)));
        sidebar_state.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let home_panel = NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));
        let profiles_panel = NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));
        let subscriptions_panel =
            NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));
        let traffic_panel = NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));
        let routing_panel = NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));
        let dns_panel = NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));
        let settings_panel = NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));
        let logs_panel = NSView::initWithFrame(mtm.alloc(), rect(200.0, 0.0, 920.0, 570.0));

        for panel in [
            &home_panel,
            &profiles_panel,
            &subscriptions_panel,
            &traffic_panel,
            &routing_panel,
            &dns_panel,
            &settings_panel,
            &logs_panel,
        ] {
            stretch_width(panel);
        }

        let home_top = card(mtm, rect(10.0, 260.0, 900.0, 250.0));
        let home_bottom = card(mtm, rect(10.0, 10.0, 900.0, 240.0));
        let profiles_card = card(mtm, rect(10.0, 10.0, 900.0, 270.0));
        let profiles_toolbar = card(mtm, rect(10.0, 300.0, 900.0, 260.0));
        let subscriptions_card = card(mtm, rect(10.0, 290.0, 900.0, 210.0));
        let routing_card = card(mtm, rect(10.0, 420.0, 900.0, 140.0));
        let traffic_stats_card = card(mtm, rect(10.0, 468.0, 900.0, 102.0));
        let traffic_card = card(mtm, rect(10.0, 10.0, 900.0, 448.0));
        let logs_card = card(mtm, rect(10.0, 10.0, 900.0, 490.0));
        let settings_appearance = card(mtm, rect(10.0, 470.0, 900.0, 90.0));
        let settings_engine = card(mtm, rect(10.0, 110.0, 900.0, 180.0));
        let settings_connection = card(mtm, rect(10.0, 310.0, 900.0, 150.0));
        let settings_startup = card(mtm, rect(10.0, 0.0, 900.0, 90.0));
        let dns_card = card(mtm, rect(10.0, 70.0, 900.0, 430.0));
        for card in [
            &home_top,
            &home_bottom,
            &profiles_card,
            &profiles_toolbar,
            &subscriptions_card,
            &routing_card,
            &traffic_stats_card,
            &traffic_card,
            &logs_card,
            &dns_card,
            &settings_appearance,
            &settings_engine,
            &settings_connection,
            &settings_startup,
        ] {
            stretch_width(card);
        }
        home_panel.addSubview(&home_top);
        home_panel.addSubview(&home_bottom);
        profiles_panel.addSubview(&profiles_card);
        profiles_panel.addSubview(&profiles_toolbar);
        subscriptions_panel.addSubview(&subscriptions_card);
        routing_panel.addSubview(&routing_card);
        traffic_panel.addSubview(&traffic_card);
        traffic_panel.addSubview(&traffic_stats_card);
        logs_panel.addSubview(&logs_card);
        dns_panel.addSubview(&dns_card);
        settings_panel.addSubview(&settings_appearance);
        settings_panel.addSubview(&settings_engine);
        settings_panel.addSubview(&settings_connection);
        settings_panel.addSubview(&settings_startup);

        let hint = NSTextField::labelWithString(
            &NSString::from_str("Paste a share link, subscription URL, or config document."),
            mtm,
        );
        hint.setFrame(rect(20.0, 525.0, 520.0, 18.0));
        hint.setFont(Some(&NSFont::systemFontOfSize(11.0)));

        let profile_count = NSTextField::labelWithString(&NSString::from_str("0 profiles"), mtm);
        profile_count.setFrame(rect(20.0, 548.0, 600.0, 18.0));
        profile_count.setFont(Some(&NSFont::boldSystemFontOfSize(13.0)));

        let popup_label =
            NSTextField::labelWithString(&NSString::from_str("SELECTED PROFILE"), mtm);
        popup_label.setFrame(rect(20.0, 495.0, 300.0, 16.0));
        popup_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));

        let popup = NSPopUpButton::new(mtm);
        popup.setFrame(rect(20.0, 462.0, 450.0, 30.0));
        stretch_width(&popup);

        let profile_search = NSSearchField::new(mtm);
        profile_search.setFrame(rect(550.0, 520.0, 360.0, 28.0));
        anchor_right(&profile_search);
        profile_search.setSendsSearchStringImmediately(true);
        profile_search.setPlaceholderString(Some(&NSString::from_str("Search profiles")));

        let lane_title = NSTextField::labelWithString(&NSString::from_str("CONNECTION LANE"), mtm);
        lane_title.setFrame(rect(20.0, 240.0, 300.0, 16.0));
        lane_title.setFont(Some(&NSFont::boldSystemFontOfSize(10.0)));
        lane_title.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let mut lane_labels = Vec::new();
        for (text, x, y, width) in [
            ("LANE", 20.0, 222.0, 180.0),
            ("REGION / COUNTRY", 210.0, 222.0, 150.0),
            ("AVAILABLE REGIONS", 370.0, 222.0, 190.0),
            ("CITY", 570.0, 222.0, 120.0),
            ("CARRIER", 700.0, 222.0, 80.0),
            ("WARP MODE", 200.0, 178.0, 140.0),
            ("UDP VIA", 350.0, 178.0, 160.0),
            ("FOXY EMAIL", 20.0, 124.0, 210.0),
            ("FOXY PASSWORD", 240.0, 124.0, 210.0),
        ] {
            let label = NSTextField::labelWithString(&NSString::from_str(text), mtm);
            label.setFrame(rect(x, y, width, 16.0));
            label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
            label.setTextColor(Some(&NSColor::secondaryLabelColor()));
            lane_labels.push(label);
        }

        let lane_kind = NSPopUpButton::new(mtm);
        lane_kind.setFrame(rect(20.0, 194.0, 180.0, 28.0));
        for label in [
            "Profiles",
            "Foxy",
            "VeePN",
            "Psiphon",
            "Psiphon CDN",
            "Opera",
            "WARP",
        ] {
            lane_kind.addItemWithTitle(&NSString::from_str(label));
        }

        let lane_region = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        lane_region.setFrame(rect(210.0, 194.0, 150.0, 28.0));
        lane_region.setPlaceholderString(Some(&NSString::from_str("region / country")));

        let lane_regions = NSPopUpButton::new(mtm);
        lane_regions.setFrame(rect(370.0, 194.0, 190.0, 28.0));

        let lane_city = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        lane_city.setFrame(rect(570.0, 194.0, 120.0, 28.0));
        lane_city.setPlaceholderString(Some(&NSString::from_str("city")));

        let lane_carrier = NSPopUpButton::new(mtm);
        lane_carrier.setFrame(rect(700.0, 194.0, 80.0, 28.0));
        for label in ["auto", "h2", "h1", "h3"] {
            lane_carrier.addItemWithTitle(&NSString::from_str(label));
        }

        let lane_chain = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Chain through WARP"),
                None,
                None,
                mtm,
            )
        };
        lane_chain.setButtonType(NSButtonType::Switch);
        lane_chain.setFrame(rect(20.0, 150.0, 170.0, 24.0));

        let lane_warp_mode = NSPopUpButton::new(mtm);
        lane_warp_mode.setFrame(rect(200.0, 150.0, 140.0, 28.0));
        for label in ["auto", "wireguard", "masque", "gool", "gool-classic", "mim"] {
            lane_warp_mode.addItemWithTitle(&NSString::from_str(label));
        }

        let lane_udp = NSPopUpButton::new(mtm);
        lane_udp.setFrame(rect(350.0, 150.0, 160.0, 28.0));
        for label in [
            "Lane default",
            "direct",
            "block",
            "warp",
            "psiphon",
            "psiphon-cdn",
        ] {
            lane_udp.addItemWithTitle(&NSString::from_str(label));
        }

        let lane_psiphon = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        lane_psiphon.setFrame(rect(660.0, 149.0, 210.0, 28.0));
        lane_psiphon.setPlaceholderString(Some(&NSString::from_str("psiphon protocol")));

        let lane_refresh = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Refresh regions"),
                None,
                None,
                mtm,
            )
        };
        lane_refresh.setFrame(rect(520.0, 149.0, 130.0, 30.0));

        let lane_apply = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Apply lane"),
                None,
                None,
                mtm,
            )
        };
        lane_apply.setFrame(rect(660.0, 149.0, 120.0, 30.0));
        style_primary(&lane_apply, &NSColor::controlAccentColor());

        let foxy_email = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        foxy_email.setFrame(rect(20.0, 96.0, 210.0, 28.0));
        foxy_email.setPlaceholderString(Some(&NSString::from_str("Foxy email")));

        let foxy_password =
            NSSecureTextField::initWithFrame(mtm.alloc(), rect(240.0, 96.0, 210.0, 28.0));
        foxy_password.setPlaceholderString(Some(&NSString::from_str("Foxy password")));

        let foxy_save = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Save account"),
                None,
                None,
                mtm,
            )
        };
        foxy_save.setFrame(rect(460.0, 95.0, 120.0, 30.0));

        let foxy_clipboard = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Use copied link"),
                None,
                None,
                mtm,
            )
        };
        foxy_clipboard.setFrame(rect(590.0, 95.0, 170.0, 30.0));
        foxy_clipboard.setToolTip(Some(&NSString::from_str(
            "Connect with a copied foxy:// link, Foxy JSON config, or FOXY_EMAIL/FOXY_PASS credentials.",
        )));

        let foxy_hint = NSTextField::labelWithString(
            &NSString::from_str("Save email+password, or paste one link/config into Import."),
            mtm,
        );
        foxy_hint.setFrame(rect(20.0, 66.0, 600.0, 18.0));
        foxy_hint.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        foxy_hint.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let favorite = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Favorite"),
                None,
                None,
                mtm,
            )
        };
        favorite.setButtonType(NSButtonType::Switch);
        favorite.setFrame(rect(20.0, 368.0, 140.0, 24.0));

        let test_profile = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Test"), None, None, mtm)
        };
        test_profile.setFrame(rect(490.0, 460.0, 60.0, 32.0));

        let test = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Test all"),
                None,
                None,
                mtm,
            )
        };
        test.setFrame(rect(556.0, 460.0, 84.0, 32.0));

        let copy_link = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Copy"), None, None, mtm)
        };
        copy_link.setFrame(rect(646.0, 460.0, 90.0, 32.0));

        let edit_profile = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Edit"), None, None, mtm)
        };
        edit_profile.setFrame(rect(700.0, 460.0, 70.0, 32.0));

        let add_profile = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Add"), None, None, mtm)
        };
        add_profile.setFrame(rect(390.0, 460.0, 90.0, 32.0));
        add_profile.setToolTip(Some(&NSString::from_str(
            "Type a profile without pasting a link",
        )));

        let delete_profile = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Delete"), None, None, mtm)
        };
        delete_profile.setFrame(rect(776.0, 460.0, 80.0, 32.0));

        let profile_details = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        profile_details.setFrame(rect(20.0, 398.0, 880.0, 14.0));
        stretch_width(&profile_details);
        profile_details.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        profile_details.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let import = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        import.setFrame(rect(20.0, 414.0, 420.0, 28.0));

        let paste_import = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Paste"), None, None, mtm)
        };
        paste_import.setFrame(rect(450.0, 412.0, 90.0, 32.0));

        let import_button = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Import"), None, None, mtm)
        };
        import_button.setFrame(rect(548.0, 412.0, 100.0, 32.0));

        let open_file = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Open file"),
                None,
                None,
                mtm,
            )
        };
        open_file.setFrame(rect(656.0, 412.0, 140.0, 32.0));

        let raw_config = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Raw config"),
                None,
                None,
                mtm,
            )
        };
        raw_config.setFrame(rect(180.0, 366.0, 160.0, 30.0));
        let show_qr = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("QR"), None, None, mtm)
        };
        show_qr.setFrame(rect(350.0, 366.0, 90.0, 30.0));
        let config_status = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        config_status.setFrame(rect(450.0, 372.0, 440.0, 18.0));
        stretch_width(&config_status);
        config_status.setFont(Some(&NSFont::systemFontOfSize(11.0)));

        let traffic_totals = NSTextField::labelWithString(
            &NSString::from_str("0 B uploaded   ·   0 B downloaded   ·   0 connections"),
            mtm,
        );
        traffic_totals.setFrame(rect(30.0, 536.0, 700.0, 26.0));
        stretch_width(&traffic_totals);
        traffic_totals.setFont(Some(&NSFont::boldSystemFontOfSize(14.0)));

        let reset_stats = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Reset"), None, None, mtm)
        };
        reset_stats.setFrame(rect(770.0, 534.0, 120.0, 30.0));
        let refresh_traffic = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Refresh"), None, None, mtm)
        };
        refresh_traffic.setFrame(rect(640.0, 534.0, 120.0, 30.0));

        let traffic_spark =
            NSTextField::labelWithString(&NSString::from_str("No traffic yet."), mtm);
        traffic_spark.setFrame(rect(30.0, 504.0, 860.0, 20.0));
        stretch_width(&traffic_spark);
        traffic_spark.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)));
        traffic_spark.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let traffic_scroll =
            NSScrollView::initWithFrame(mtm.alloc(), rect(20.0, 20.0, 880.0, 430.0));
        traffic_scroll.setHasVerticalScroller(true);
        let connections_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 880.0, 430.0));
        connections_view.setEditable(false);
        connections_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
        connections_view.setString(&NSString::from_str("Connect to start metering traffic."));
        traffic_scroll.setDocumentView(Some(&connections_view));
        fill(&traffic_scroll);
        fill(&connections_view);

        let routing_title = NSTextField::labelWithString(&NSString::from_str("ROUTING RULES"), mtm);
        routing_title.setFrame(rect(20.0, 540.0, 300.0, 18.0));
        routing_title.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let routing_popup = NSPopUpButton::new(mtm);
        routing_popup.setFrame(rect(20.0, 500.0, 880.0, 30.0));
        stretch_width(&routing_popup);
        let routing_summary = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        routing_summary.setFrame(rect(20.0, 470.0, 880.0, 20.0));
        stretch_width(&routing_summary);
        routing_summary.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let add_route = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Add"), None, None, mtm)
        };
        add_route.setFrame(rect(20.0, 430.0, 110.0, 32.0));
        let remove_route = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Remove"), None, None, mtm)
        };
        remove_route.setFrame(rect(140.0, 430.0, 120.0, 32.0));
        let toggle_route = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Toggle"), None, None, mtm)
        };
        toggle_route.setFrame(rect(270.0, 430.0, 120.0, 32.0));
        let route_up = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Up"), None, None, mtm)
        };
        route_up.setFrame(rect(400.0, 430.0, 90.0, 32.0));
        let route_down = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Down"), None, None, mtm)
        };
        route_down.setFrame(rect(500.0, 430.0, 90.0, 32.0));
        let mut route_presets = Vec::new();
        for (index, (title, tag)) in [("Block ads", 0_isize), ("Private", 1), ("CN direct", 2)]
            .into_iter()
            .enumerate()
        {
            let button = unsafe {
                NSButton::buttonWithTitle_target_action(&NSString::from_str(title), None, None, mtm)
            };
            let x = f64::from(u32::try_from(index).expect("a preset index fits u32"));
            button.setFrame(rect(610.0 + x * 96.0, 430.0, 92.0, 32.0));
            button.setTag(tag);
            route_presets.push(button);
        }

        let subscription_list = NSPopUpButton::new(mtm);
        subscription_list.setFrame(rect(20.0, 344.0, 520.0, 28.0));
        let edit_sub = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Edit"), None, None, mtm)
        };
        edit_sub.setFrame(rect(550.0, 342.0, 75.0, 30.0));
        let remove_sub = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Remove"), None, None, mtm)
        };
        remove_sub.setFrame(rect(635.0, 342.0, 80.0, 30.0));
        let update_sub = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Refresh"), None, None, mtm)
        };
        update_sub.setFrame(rect(725.0, 342.0, 75.0, 30.0));
        let toggle_sub = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Pause"), None, None, mtm)
        };
        toggle_sub.setFrame(rect(810.0, 342.0, 80.0, 30.0));
        anchor_right(&toggle_sub);

        let language_popup = NSPopUpButton::new(mtm);
        language_popup.setFrame(rect(20.0, 500.0, 140.0, 26.0));
        for language in Language::ALL {
            language_popup.addItemWithTitle(&NSString::from_str(language.label()));
        }
        let language_label = NSTextField::labelWithString(&NSString::from_str("LANGUAGE"), mtm);
        language_label.setFrame(rect(20.0, 528.0, 140.0, 16.0));
        language_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let theme_popup = NSPopUpButton::new(mtm);
        theme_popup.setFrame(rect(180.0, 500.0, 130.0, 26.0));
        for label in ["System", "Light", "Dark"] {
            theme_popup.addItemWithTitle(&NSString::from_str(label));
        }
        let theme_label = NSTextField::labelWithString(&NSString::from_str("THEME"), mtm);
        theme_label.setFrame(rect(180.0, 528.0, 130.0, 16.0));
        theme_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let mode_popup = NSPopUpButton::new(mtm);
        mode_popup.setFrame(rect(340.0, 500.0, 130.0, 26.0));
        for label in ["System", "TUN", "Manual"] {
            mode_popup.addItemWithTitle(&NSString::from_str(label));
        }
        let mode_label = NSTextField::labelWithString(&NSString::from_str("MODE"), mtm);
        mode_label.setFrame(rect(340.0, 528.0, 130.0, 16.0));
        mode_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let allow_lan = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Allow LAN"),
                None,
                None,
                mtm,
            )
        };
        allow_lan.setButtonType(NSButtonType::Switch);
        allow_lan.setFrame(rect(660.0, 500.0, 140.0, 24.0));
        let proxy_username = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        proxy_username.setFrame(rect(660.0, 474.0, 110.0, 24.0));
        proxy_username.setPlaceholderString(Some(&NSString::from_str("LAN user")));
        let proxy_password =
            NSSecureTextField::initWithFrame(mtm.alloc(), rect(780.0, 474.0, 110.0, 24.0));
        proxy_password.setPlaceholderString(Some(&NSString::from_str("LAN password")));
        let log_level_label = NSTextField::labelWithString(&NSString::from_str("LOG LEVEL"), mtm);
        log_level_label.setFrame(rect(500.0, 528.0, 140.0, 16.0));
        log_level_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let log_level_popup = NSPopUpButton::new(mtm);
        log_level_popup.setFrame(rect(500.0, 500.0, 130.0, 26.0));
        for level in ["error", "warn", "info", "debug", "trace"] {
            log_level_popup.addItemWithTitle(&NSString::from_str(level));
        }

        let backup = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Backup"), None, None, mtm)
        };
        backup.setFrame(rect(600.0, 24.0, 80.0, 28.0));
        let restore = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Restore"), None, None, mtm)
        };
        restore.setFrame(rect(690.0, 24.0, 85.0, 28.0));
        let export = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Export"), None, None, mtm)
        };
        export.setFrame(rect(785.0, 24.0, 80.0, 28.0));

        let log_search = NSSearchField::new(mtm);
        log_search.setFrame(rect(20.0, 530.0, 280.0, 28.0));
        log_search.setSendsSearchStringImmediately(true);
        let log_filter_level = NSPopUpButton::new(mtm);
        log_filter_level.setFrame(rect(510.0, 528.0, 120.0, 30.0));
        for level in ["All", "Trace", "Debug", "Info", "Warn", "Error"] {
            log_filter_level.addItemWithTitle(&NSString::from_str(level));
        }
        log_filter_level.selectItemAtIndex(0);
        let clear_logs = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Clear"), None, None, mtm)
        };
        clear_logs.setFrame(rect(310.0, 528.0, 90.0, 30.0));
        let copy_logs = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Copy"), None, None, mtm)
        };
        copy_logs.setFrame(rect(410.0, 528.0, 90.0, 30.0));
        let logs_scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(20.0, 20.0, 880.0, 470.0));
        logs_scroll.setHasVerticalScroller(true);
        let log_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 880.0, 470.0));
        log_view.setEditable(false);
        log_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
        log_view.setString(&NSString::from_str("No logs yet."));
        logs_scroll.setDocumentView(Some(&log_view));
        fill(&logs_scroll);
        fill(&log_view);

        let proxy = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("System proxy"),
                None,
                None,
                mtm,
            )
        };
        proxy.setButtonType(NSButtonType::Switch);
        proxy.setFrame(rect(20.0, 430.0, 180.0, 24.0));

        let tun = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("TUN mode"),
                None,
                None,
                mtm,
            )
        };
        tun.setButtonType(NSButtonType::Switch);
        tun.setFrame(rect(210.0, 430.0, 140.0, 24.0));

        let tun_exclude = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        tun_exclude.setFrame(rect(20.0, 322.0, 620.0, 26.0));
        tun_exclude.setPlaceholderString(Some(&NSString::from_str(
            "TUN bypass CIDR — 192.168.0.0/16, 10.0.0.0/8",
        )));

        let tun_mtu = NSTextField::textFieldWithString(&NSString::from_str("0"), mtm);
        tun_mtu.setFrame(rect(660.0, 322.0, 120.0, 26.0));
        tun_mtu.setPlaceholderString(Some(&NSString::from_str("TUN MTU (0 = auto)")));
        let tun_stack = NSPopUpButton::new(mtm);
        tun_stack.setFrame(rect(790.0, 322.0, 100.0, 28.0));
        for label in ["gvisor", "mixed", "system"] {
            tun_stack.addItemWithTitle(&NSString::from_str(label));
        }

        let socks_label = NSTextField::labelWithString(&NSString::from_str("SOCKS PORT"), mtm);
        socks_label.setFrame(rect(20.0, 400.0, 140.0, 16.0));
        socks_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let socks_port = NSTextField::textFieldWithString(&NSString::from_str("10808"), mtm);
        socks_port.setFrame(rect(20.0, 372.0, 140.0, 26.0));

        let http_label = NSTextField::labelWithString(&NSString::from_str("HTTP PORT"), mtm);
        http_label.setFrame(rect(180.0, 400.0, 140.0, 16.0));
        http_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let http_port = NSTextField::textFieldWithString(&NSString::from_str("8080"), mtm);
        http_port.setFrame(rect(180.0, 372.0, 140.0, 26.0));

        let mixed_label = NSTextField::labelWithString(&NSString::from_str("MIXED PORT"), mtm);
        mixed_label.setFrame(rect(340.0, 400.0, 140.0, 16.0));
        mixed_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let mixed_port = NSTextField::textFieldWithString(&NSString::from_str("10809"), mtm);
        mixed_port.setFrame(rect(340.0, 372.0, 140.0, 26.0));

        let enabled_button = |title: &str, frame: NSRect| {
            let button = unsafe {
                NSButton::buttonWithTitle_target_action(&NSString::from_str(title), None, None, mtm)
            };
            button.setButtonType(NSButtonType::Switch);
            button.setState(NSControlStateValueOn);
            button.setFrame(frame);
            button
        };
        let socks_enabled = enabled_button("Enabled", rect(20.0, 344.0, 140.0, 22.0));
        let http_enabled = enabled_button("Enabled", rect(180.0, 344.0, 140.0, 22.0));
        let mixed_enabled = enabled_button("Enabled", rect(340.0, 344.0, 140.0, 22.0));

        let latency_label = NSTextField::labelWithString(&NSString::from_str("LATENCY URL"), mtm);
        latency_label.setFrame(rect(500.0, 400.0, 240.0, 16.0));
        latency_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let latency_url = NSTextField::textFieldWithString(
            &NSString::from_str("http://www.gstatic.com/generate_204"),
            mtm,
        );
        latency_url.setFrame(rect(500.0, 372.0, 240.0, 26.0));

        let save_settings = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Save"), None, None, mtm)
        };
        save_settings.setFrame(rect(760.0, 372.0, 120.0, 28.0));

        let dns_title = NSTextField::labelWithString(&NSString::from_str("Resolver"), mtm);
        dns_title.setFrame(rect(20.0, 540.0, 400.0, 24.0));
        dns_title.setFont(Some(&NSFont::boldSystemFontOfSize(18.0)));
        let dns_subtitle = NSTextField::labelWithString(
            &NSString::from_str("How the local front resolves names before dialing."),
            mtm,
        );
        dns_subtitle.setFrame(rect(20.0, 518.0, 600.0, 18.0));
        dns_subtitle.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        dns_subtitle.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let dns_summary = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        dns_summary.setFrame(rect(30.0, 472.0, 850.0, 18.0));
        stretch_width(&dns_summary);
        dns_summary.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        dns_summary.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let plain_caption = NSTextField::labelWithString(
            &NSString::from_str("PLAIN SERVERS (COMMA SEPARATED)"),
            mtm,
        );
        plain_caption.setFrame(rect(30.0, 430.0, 500.0, 16.0));
        plain_caption.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let plain_field =
            NSTextField::textFieldWithString(&NSString::from_str("1.1.1.1, 8.8.8.8"), mtm);
        plain_field.setFrame(rect(30.0, 400.0, 500.0, 28.0));
        plain_field.setPlaceholderString(Some(&NSString::from_str("1.1.1.1, 8.8.8.8")));

        let https_caption =
            NSTextField::labelWithString(&NSString::from_str("DNS OVER HTTPS"), mtm);
        https_caption.setFrame(rect(30.0, 360.0, 500.0, 16.0));
        https_caption.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let https_field = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        https_field.setFrame(rect(30.0, 330.0, 500.0, 28.0));
        https_field.setPlaceholderString(Some(&NSString::from_str(
            "https://cloudflare-dns.com/dns-query",
        )));

        let tls_caption = NSTextField::labelWithString(&NSString::from_str("DNS OVER TLS"), mtm);
        tls_caption.setFrame(rect(30.0, 290.0, 500.0, 16.0));
        tls_caption.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let tls_field = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        tls_field.setFrame(rect(30.0, 260.0, 500.0, 28.0));
        tls_field.setPlaceholderString(Some(&NSString::from_str("tls://1.1.1.1")));

        let dns_fake = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Fake DNS"),
                None,
                None,
                mtm,
            )
        };
        dns_fake.setButtonType(NSButtonType::Switch);
        dns_fake.setFrame(rect(30.0, 212.0, 130.0, 24.0));
        let dns_cache = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Cache responses"),
                None,
                None,
                mtm,
            )
        };
        dns_cache.setButtonType(NSButtonType::Switch);
        dns_cache.setFrame(rect(170.0, 212.0, 160.0, 24.0));
        let dns_split = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Split DNS"),
                None,
                None,
                mtm,
            )
        };
        dns_split.setButtonType(NSButtonType::Switch);
        dns_split.setFrame(rect(340.0, 212.0, 140.0, 24.0));
        let dns_tun_hijack = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("TUN DNS hijack"),
                None,
                None,
                mtm,
            )
        };
        dns_tun_hijack.setButtonType(NSButtonType::Switch);
        dns_tun_hijack.setFrame(rect(580.0, 336.0, 200.0, 24.0));
        let hijack_caption =
            NSTextField::labelWithString(&NSString::from_str("TUN HIJACK ADDRESS"), mtm);
        hijack_caption.setFrame(rect(580.0, 308.0, 300.0, 16.0));
        hijack_caption.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let dns_tun_hijack_address =
            NSTextField::textFieldWithString(&NSString::from_str("1.1.1.1"), mtm);
        dns_tun_hijack_address.setFrame(rect(580.0, 276.0, 300.0, 28.0));
        dns_tun_hijack_address.setPlaceholderString(Some(&NSString::from_str("1.1.1.1")));
        let dns_strategy_caption =
            NSTextField::labelWithString(&NSString::from_str("QUERY STRATEGY"), mtm);
        dns_strategy_caption.setFrame(rect(580.0, 400.0, 300.0, 16.0));
        dns_strategy_caption.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let dns_strategy = NSPopUpButton::new(mtm);
        dns_strategy.setFrame(rect(580.0, 368.0, 300.0, 26.0));
        for label in ["IPv4 + IPv6", "IPv4 only", "IPv6 only", "System resolver"] {
            dns_strategy.addItemWithTitle(&NSString::from_str(label));
        }
        let dns_parallel = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Parallel queries"),
                None,
                None,
                mtm,
            )
        };
        dns_parallel.setButtonType(NSButtonType::Switch);
        dns_parallel.setFrame(rect(580.0, 244.0, 140.0, 24.0));
        let dns_disable_fallback = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Disable fallback"),
                None,
                None,
                mtm,
            )
        };
        dns_disable_fallback.setButtonType(NSButtonType::Switch);
        dns_disable_fallback.setFrame(rect(720.0, 244.0, 180.0, 24.0));
        let dns_serve_stale = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Serve stale cache"),
                None,
                None,
                mtm,
            )
        };
        dns_serve_stale.setButtonType(NSButtonType::Switch);
        dns_serve_stale.setFrame(rect(580.0, 216.0, 150.0, 24.0));
        let dns_sys_hosts = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Use system hosts"),
                None,
                None,
                mtm,
            )
        };
        dns_sys_hosts.setButtonType(NSButtonType::Switch);
        dns_sys_hosts.setFrame(rect(720.0, 216.0, 180.0, 24.0));
        let dns_hosts_caption = NSTextField::labelWithString(
            &NSString::from_str("HOST OVERRIDES (COMMA SEPARATED: ADDRESS NAME...)"),
            mtm,
        );
        dns_hosts_caption.setFrame(rect(30.0, 150.0, 400.0, 16.0));
        dns_hosts_caption.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let dns_hosts = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        dns_hosts.setFrame(rect(30.0, 120.0, 400.0, 26.0));
        dns_hosts.setPlaceholderString(Some(&NSString::from_str(
            "10.0.0.5 nas.local, 10.0.0.6 router.local",
        )));
        let dns_hint = NSTextField::labelWithString(
            &NSString::from_str(
                "Fake DNS keeps answers synthetic; the cache keeps repeated lookups hot.",
            ),
            mtm,
        );
        dns_hint.setFrame(rect(30.0, 178.0, 500.0, 18.0));
        dns_hint.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        dns_hint.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let preset_title = NSTextField::labelWithString(&NSString::from_str("PRESETS"), mtm);
        preset_title.setFrame(rect(580.0, 430.0, 280.0, 16.0));
        preset_title.setFont(Some(&NSFont::boldSystemFontOfSize(10.0)));
        preset_title.setTextColor(Some(&NSColor::secondaryLabelColor()));
        let preset_note = NSTextField::labelWithString(
            &NSString::from_str("A preset fills the plain and DoH fields."),
            mtm,
        );
        preset_note.setFrame(rect(580.0, 180.0, 300.0, 18.0));
        preset_note.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        preset_note.setTextColor(Some(&NSColor::secondaryLabelColor()));
        let preset_priority = NSTextField::labelWithString(
            &NSString::from_str("DoH and DoT take priority when both are set."),
            mtm,
        );
        preset_priority.setFrame(rect(580.0, 156.0, 300.0, 18.0));
        preset_priority.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        preset_priority.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let dns_presets: Vec<Retained<NSButton>> = ["Cloudflare", "Google", "Quad9", "Clear"]
            .into_iter()
            .enumerate()
            .map(|(index, title)| {
                let button = unsafe {
                    NSButton::buttonWithTitle_target_action(
                        &NSString::from_str(title),
                        None,
                        None,
                        mtm,
                    )
                };
                #[allow(clippy::cast_precision_loss)]
                button.setFrame(rect(430.0 + 84.0 * index as f64, 102.0, 76.0, 28.0));
                button
            })
            .collect();

        let autostart = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Autostart"),
                None,
                None,
                mtm,
            )
        };
        autostart.setButtonType(NSButtonType::Switch);
        autostart.setFrame(rect(20.0, 66.0, 140.0, 24.0));
        let start_minimized = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Start minimized"),
                None,
                None,
                mtm,
            )
        };
        start_minimized.setButtonType(NSButtonType::Switch);
        start_minimized.setFrame(rect(170.0, 66.0, 140.0, 24.0));
        let auto_connect = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Connect on launch"),
                None,
                None,
                mtm,
            )
        };
        auto_connect.setButtonType(NSButtonType::Switch);
        auto_connect.setFrame(rect(320.0, 66.0, 160.0, 24.0));
        let auto_reconnect = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Reconnect automatically"),
                None,
                None,
                mtm,
            )
        };
        auto_reconnect.setButtonType(NSButtonType::Switch);
        auto_reconnect.setFrame(rect(490.0, 66.0, 190.0, 24.0));
        let auto_update_label =
            NSTextField::labelWithString(&NSString::from_str("AUTO UPDATE (MIN)"), mtm);
        auto_update_label.setFrame(rect(20.0, 52.0, 120.0, 16.0));
        auto_update_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let auto_update = NSTextField::textFieldWithString(&NSString::from_str("0"), mtm);
        auto_update.setFrame(rect(20.0, 24.0, 80.0, 26.0));
        let update_label =
            NSTextField::labelWithString(&NSString::from_str("UPDATE MANIFEST URL"), mtm);
        update_label.setFrame(rect(150.0, 52.0, 310.0, 16.0));
        update_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let update_url = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        update_url.setFrame(rect(150.0, 24.0, 310.0, 26.0));
        stretch_width(&update_url);
        let check_update = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Check updates"),
                None,
                None,
                mtm,
            )
        };
        check_update.setFrame(rect(470.0, 24.0, 120.0, 28.0));
        anchor_right(&check_update);

        let save_dns = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Save DNS"),
                None,
                None,
                mtm,
            )
        };
        save_dns.setFrame(rect(760.0, 532.0, 130.0, 30.0));
        anchor_right(&save_dns);
        style_primary(&save_dns, &NSColor::controlAccentColor());

        let engine_title = NSTextField::labelWithString(&NSString::from_str("Runtime"), mtm);
        engine_title.setFrame(rect(30.0, 258.0, 300.0, 20.0));
        engine_title.setFont(Some(&NSFont::boldSystemFontOfSize(14.0)));
        let engine_path_label =
            NSTextField::labelWithString(&NSString::from_str("ENGINE PATH"), mtm);
        engine_path_label.setFrame(rect(30.0, 226.0, 300.0, 16.0));
        engine_path_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let engine_path = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        engine_path.setFrame(rect(30.0, 198.0, 400.0, 26.0));
        engine_path.setPlaceholderString(Some(&NSString::from_str("ferrox-app")));
        let singbox_label = NSTextField::labelWithString(&NSString::from_str("SING-BOX PATH"), mtm);
        singbox_label.setFrame(rect(450.0, 226.0, 300.0, 16.0));
        singbox_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let singbox_path = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        singbox_path.setFrame(rect(450.0, 198.0, 440.0, 26.0));
        singbox_path.setPlaceholderString(Some(&NSString::from_str("sing-box")));
        let engine_port_label =
            NSTextField::labelWithString(&NSString::from_str("ENGINE PORT (0 = AUTO)"), mtm);
        engine_port_label.setFrame(rect(30.0, 158.0, 300.0, 16.0));
        engine_port_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        let engine_port = NSTextField::textFieldWithString(&NSString::from_str("0"), mtm);
        engine_port.setFrame(rect(30.0, 130.0, 140.0, 26.0));
        let engine_note = NSTextField::labelWithString(
            &NSString::from_str("Leave the paths blank to use the bundled engine."),
            mtm,
        );
        engine_note.setFrame(rect(190.0, 136.0, 600.0, 18.0));
        engine_note.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        engine_note.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let home_status = NSTextField::labelWithString(&NSString::from_str("NOT PROTECTED"), mtm);
        home_status.setFrame(rect(20.0, 488.0, 880.0, 16.0));
        stretch_width(&home_status);
        home_status.setFont(Some(&NSFont::boldSystemFontOfSize(10.0)));
        home_status.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let home_exit = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        home_exit.setFrame(rect(600.0, 486.0, 280.0, 18.0));
        home_exit.setFont(Some(&NSFont::boldSystemFontOfSize(10.0)));
        home_exit.setTextColor(Some(&NSColor::secondaryLabelColor()));
        home_exit.setAlignment(NSTextAlignment::Right);
        anchor_right(&home_exit);

        let home_profile =
            NSTextField::labelWithString(&NSString::from_str("No profile selected"), mtm);
        home_profile.setFrame(rect(20.0, 452.0, 880.0, 32.0));
        stretch_width(&home_profile);
        home_profile.setFont(Some(&NSFont::boldSystemFontOfSize(26.0)));

        let home_endpoint = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        home_endpoint.setFrame(rect(20.0, 426.0, 880.0, 20.0));
        stretch_width(&home_endpoint);
        home_endpoint.setFont(Some(&NSFont::systemFontOfSize(12.0)));
        home_endpoint.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let home_diagnostics = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        home_diagnostics.setFrame(rect(20.0, 330.0, 640.0, 14.0));
        home_diagnostics.setFont(Some(&NSFont::systemFontOfSize(10.0)));
        home_diagnostics.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let copy_diagnostics = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Copy diagnostics"),
                None,
                None,
                mtm,
            )
        };
        copy_diagnostics.setFrame(rect(670.0, 324.0, 130.0, 24.0));

        let home_rates =
            NSTextField::labelWithString(&NSString::from_str("↑ 0 B/s   ↓ 0 B/s"), mtm);
        home_rates.setFrame(rect(20.0, 394.0, 880.0, 22.0));
        stretch_width(&home_rates);
        home_rates.setFont(Some(&NSFont::systemFontOfSize(13.0)));

        let home_uptime = NSTextField::labelWithString(&NSString::from_str("Uptime 0s"), mtm);
        home_uptime.setFrame(rect(20.0, 370.0, 880.0, 18.0));
        stretch_width(&home_uptime);
        home_uptime.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        home_uptime.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let home_log = NSTextField::labelWithString(&NSString::from_str("No activity yet."), mtm);
        home_log.setFrame(rect(20.0, 348.0, 880.0, 18.0));
        stretch_width(&home_log);
        home_log.setFont(Some(&NSFont::systemFontOfSize(11.0)));
        home_log.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let home_activity_title =
            NSTextField::labelWithString(&NSString::from_str("RECENT ACTIVITY"), mtm);
        home_activity_title.setFrame(rect(20.0, 222.0, 300.0, 16.0));
        home_activity_title.setFont(Some(&NSFont::boldSystemFontOfSize(10.0)));
        home_activity_title.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let home_activity_scroll =
            NSScrollView::initWithFrame(mtm.alloc(), rect(20.0, 30.0, 880.0, 184.0));
        home_activity_scroll.setHasVerticalScroller(true);
        home_activity_scroll.setDrawsBackground(false);
        let home_activity = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 880.0, 184.0));
        home_activity.setEditable(false);
        home_activity.setDrawsBackground(false);
        home_activity.setString(&NSString::from_str(
            "No activity yet. Client events will appear here.",
        ));
        home_activity.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
        home_activity.setTextContainerInset(NSSize::new(8.0, 8.0));
        home_activity_scroll.setDocumentView(Some(&home_activity));
        fill(&home_activity_scroll);

        let home_connect = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Connect"), None, None, mtm)
        };
        home_connect.setFrame(rect(20.0, 288.0, 150.0, 40.0));
        style_primary(&home_connect, &NSColor::controlAccentColor());

        let home_test = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Test all"),
                None,
                None,
                mtm,
            )
        };
        home_test.setFrame(rect(182.0, 288.0, 120.0, 40.0));

        let home_import = unsafe {
            NSButton::buttonWithTitle_target_action(&NSString::from_str("Import"), None, None, mtm)
        };
        home_import.setFrame(rect(770.0, 288.0, 120.0, 40.0));
        anchor_right(&home_import);

        let quick_lanes: Vec<Retained<NSButton>> = [
            ("WARP", 300.0, 62.0),
            ("Opera", 368.0, 60.0),
            ("Psiphon", 434.0, 72.0),
            ("Psiphon CDN", 512.0, 92.0),
            ("VeePN", 610.0, 62.0),
            ("Foxy", 678.0, 62.0),
        ]
        .into_iter()
        .map(|(title, x, width)| {
            let button = unsafe {
                NSButton::buttonWithTitle_target_action(&NSString::from_str(title), None, None, mtm)
            };
            button.setFrame(rect(x, 288.0, width, 40.0));
            button
        })
        .collect();

        let home_proxy = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("System proxy"),
                None,
                None,
                mtm,
            )
        };
        home_proxy.setButtonType(NSButtonType::Switch);
        home_proxy.setFrame(rect(520.0, 218.0, 170.0, 24.0));
        let home_tun = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("TUN mode"),
                None,
                None,
                mtm,
            )
        };
        home_tun.setButtonType(NSButtonType::Switch);
        home_tun.setFrame(rect(700.0, 218.0, 140.0, 24.0));

        let home_check_exit = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Check exit"),
                None,
                None,
                mtm,
            )
        };
        home_check_exit.setFrame(rect(360.0, 218.0, 140.0, 24.0));

        let subscription_label =
            NSTextField::labelWithString(&NSString::from_str("ADD SUBSCRIPTION URL"), mtm);
        subscription_label.setFrame(rect(20.0, 476.0, 300.0, 16.0));
        subscription_label.setFont(Some(&NSFont::systemFontOfSize(11.0)));

        let subscription = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
        subscription.setFrame(rect(20.0, 440.0, 620.0, 30.0));

        let subscription_count = NSTextField::labelWithString(&NSString::from_str(""), mtm);
        subscription_count.setFrame(rect(20.0, 414.0, 880.0, 18.0));
        stretch_width(&subscription_count);
        subscription_count.setFont(Some(&NSFont::systemFontOfSize(11.0)));

        let subscription_button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Subscribe"),
                None,
                None,
                mtm,
            )
        };
        subscription_button.setFrame(rect(650.0, 438.0, 230.0, 34.0));
        stretch_width(&subscription_button);
        let update_subs = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str("Update all"),
                None,
                None,
                mtm,
            )
        };
        update_subs.setFrame(rect(20.0, 380.0, 160.0, 30.0));

        for view in [
            &*brand as &NSView,
            &*tagline,
            &*footer,
            &*status_dot,
            &*sidebar_state,
            &*status,
            &*connection,
            &*engine,
            &*traffic,
            &*connect,
        ] {
            content.addSubview(view);
        }
        for heading in &nav_headings {
            content.addSubview(heading);
        }
        for button in &nav {
            content.addSubview(button);
        }

        home_panel.addSubview(&home_status);
        home_panel.addSubview(&home_exit);
        home_panel.addSubview(&home_profile);
        home_panel.addSubview(&home_endpoint);
        home_panel.addSubview(&home_diagnostics);
        home_panel.addSubview(&copy_diagnostics);
        home_panel.addSubview(&home_rates);
        home_panel.addSubview(&home_uptime);
        home_panel.addSubview(&home_log);
        home_panel.addSubview(&home_activity_title);
        home_panel.addSubview(&home_activity_scroll);
        home_panel.addSubview(&home_connect);
        home_panel.addSubview(&home_test);
        home_panel.addSubview(&home_check_exit);
        home_panel.addSubview(&home_import);
        home_panel.addSubview(&home_proxy);
        home_panel.addSubview(&home_tun);
        for button in &quick_lanes {
            home_panel.addSubview(button);
        }

        profiles_panel.addSubview(&profile_count);
        profiles_panel.addSubview(&hint);
        profiles_panel.addSubview(&popup_label);
        profiles_panel.addSubview(&popup);
        profiles_panel.addSubview(&profile_search);
        profiles_panel.addSubview(&favorite);
        profiles_panel.addSubview(&test_profile);
        profiles_panel.addSubview(&test);
        profiles_panel.addSubview(&copy_link);
        profiles_panel.addSubview(&add_profile);
        profiles_panel.addSubview(&edit_profile);
        profiles_panel.addSubview(&delete_profile);
        profiles_panel.addSubview(&profile_details);
        profiles_panel.addSubview(&import);
        profiles_panel.addSubview(&paste_import);
        profiles_panel.addSubview(&import_button);
        profiles_panel.addSubview(&open_file);
        profiles_panel.addSubview(&raw_config);
        profiles_panel.addSubview(&show_qr);
        profiles_panel.addSubview(&config_status);
        profiles_panel.addSubview(&lane_title);
        profiles_panel.addSubview(&lane_kind);
        profiles_panel.addSubview(&lane_region);
        profiles_panel.addSubview(&lane_regions);
        profiles_panel.addSubview(&lane_city);
        profiles_panel.addSubview(&lane_carrier);
        profiles_panel.addSubview(&lane_chain);
        profiles_panel.addSubview(&lane_warp_mode);
        profiles_panel.addSubview(&lane_udp);
        profiles_panel.addSubview(&lane_psiphon);
        profiles_panel.addSubview(&lane_refresh);
        profiles_panel.addSubview(&lane_apply);
        profiles_panel.addSubview(&foxy_email);
        profiles_panel.addSubview(&foxy_password);
        profiles_panel.addSubview(&foxy_save);
        profiles_panel.addSubview(&foxy_clipboard);
        profiles_panel.addSubview(&foxy_hint);
        for label in &lane_labels {
            profiles_panel.addSubview(label);
        }
        subscriptions_panel.addSubview(&subscription_label);
        subscriptions_panel.addSubview(&subscription);
        subscriptions_panel.addSubview(&subscription_button);
        subscriptions_panel.addSubview(&update_subs);
        subscriptions_panel.addSubview(&subscription_count);
        subscriptions_panel.addSubview(&subscription_list);
        subscriptions_panel.addSubview(&edit_sub);
        subscriptions_panel.addSubview(&remove_sub);
        subscriptions_panel.addSubview(&update_sub);
        subscriptions_panel.addSubview(&toggle_sub);

        traffic_panel.addSubview(&traffic_totals);
        traffic_panel.addSubview(&reset_stats);
        traffic_panel.addSubview(&refresh_traffic);
        traffic_panel.addSubview(&traffic_spark);
        traffic_panel.addSubview(&traffic_scroll);

        routing_panel.addSubview(&routing_title);
        routing_panel.addSubview(&routing_popup);
        routing_panel.addSubview(&routing_summary);
        routing_panel.addSubview(&add_route);
        routing_panel.addSubview(&remove_route);
        routing_panel.addSubview(&toggle_route);
        routing_panel.addSubview(&route_up);
        routing_panel.addSubview(&route_down);
        for button in &route_presets {
            routing_panel.addSubview(button);
        }

        logs_panel.addSubview(&log_search);
        logs_panel.addSubview(&log_filter_level);
        logs_panel.addSubview(&clear_logs);
        logs_panel.addSubview(&copy_logs);
        logs_panel.addSubview(&logs_scroll);

        settings_panel.addSubview(&proxy);
        settings_panel.addSubview(&tun);
        settings_panel.addSubview(&tun_exclude);
        settings_panel.addSubview(&tun_mtu);
        settings_panel.addSubview(&tun_stack);
        settings_panel.addSubview(&socks_label);
        settings_panel.addSubview(&socks_port);
        settings_panel.addSubview(&http_label);
        settings_panel.addSubview(&http_port);
        settings_panel.addSubview(&mixed_label);
        settings_panel.addSubview(&mixed_port);
        settings_panel.addSubview(&socks_enabled);
        settings_panel.addSubview(&http_enabled);
        settings_panel.addSubview(&mixed_enabled);
        settings_panel.addSubview(&latency_label);
        settings_panel.addSubview(&latency_url);
        settings_panel.addSubview(&save_settings);
        settings_panel.addSubview(&engine_title);
        settings_panel.addSubview(&engine_path_label);
        settings_panel.addSubview(&engine_path);
        settings_panel.addSubview(&singbox_label);
        settings_panel.addSubview(&singbox_path);
        settings_panel.addSubview(&engine_port_label);
        settings_panel.addSubview(&engine_port);
        settings_panel.addSubview(&engine_note);
        settings_panel.addSubview(&autostart);
        settings_panel.addSubview(&start_minimized);
        settings_panel.addSubview(&auto_connect);
        settings_panel.addSubview(&auto_reconnect);
        settings_panel.addSubview(&auto_update_label);
        settings_panel.addSubview(&auto_update);
        settings_panel.addSubview(&update_label);
        settings_panel.addSubview(&update_url);
        settings_panel.addSubview(&check_update);
        settings_panel.addSubview(&language_label);
        settings_panel.addSubview(&language_popup);
        settings_panel.addSubview(&theme_label);
        settings_panel.addSubview(&theme_popup);
        settings_panel.addSubview(&mode_label);
        settings_panel.addSubview(&mode_popup);
        settings_panel.addSubview(&allow_lan);
        settings_panel.addSubview(&proxy_username);
        settings_panel.addSubview(&proxy_password);
        settings_panel.addSubview(&log_level_label);
        settings_panel.addSubview(&log_level_popup);
        settings_panel.addSubview(&backup);
        settings_panel.addSubview(&restore);
        settings_panel.addSubview(&export);

        dns_panel.addSubview(&dns_title);
        dns_panel.addSubview(&dns_subtitle);
        dns_panel.addSubview(&dns_summary);
        dns_panel.addSubview(&plain_caption);
        dns_panel.addSubview(&plain_field);
        dns_panel.addSubview(&https_caption);
        dns_panel.addSubview(&https_field);
        dns_panel.addSubview(&tls_caption);
        dns_panel.addSubview(&tls_field);
        dns_panel.addSubview(&dns_fake);
        dns_panel.addSubview(&dns_cache);
        dns_panel.addSubview(&dns_split);
        dns_panel.addSubview(&dns_tun_hijack);
        dns_panel.addSubview(&hijack_caption);
        dns_panel.addSubview(&dns_tun_hijack_address);
        dns_panel.addSubview(&dns_strategy_caption);
        dns_panel.addSubview(&dns_strategy);
        dns_panel.addSubview(&dns_parallel);
        dns_panel.addSubview(&dns_disable_fallback);
        dns_panel.addSubview(&dns_serve_stale);
        dns_panel.addSubview(&dns_sys_hosts);
        dns_panel.addSubview(&dns_hosts_caption);
        dns_panel.addSubview(&dns_hosts);
        dns_panel.addSubview(&dns_hint);
        dns_panel.addSubview(&preset_title);
        dns_panel.addSubview(&preset_note);
        dns_panel.addSubview(&preset_priority);
        dns_panel.addSubview(&save_dns);
        for button in &dns_presets {
            dns_panel.addSubview(button);
        }

        for panel in [
            &home_panel,
            &profiles_panel,
            &subscriptions_panel,
            &traffic_panel,
            &routing_panel,
            &dns_panel,
            &settings_panel,
            &logs_panel,
        ] {
            content.addSubview(panel);
        }
        profiles_panel.setHidden(true);
        subscriptions_panel.setHidden(true);
        traffic_panel.setHidden(true);
        routing_panel.setHidden(true);
        dns_panel.setHidden(true);
        logs_panel.setHidden(true);
        settings_panel.setHidden(true);

        let ivars = ControllerIvars {
            window: window.into(),
            status_item,
            startup: Cell::new(true),
            handle,
            inbox,
            wake,
            profiles: RefCell::new(Vec::new()),
            subscriptions: RefCell::new(Vec::new()),
            settings: RefCell::new(Settings::default()),
            language: RefCell::new(Language::English),
            state: RefCell::new(ConnectionState::Disconnected),
            logs: RefCell::new(VecDeque::new()),
            log_dirty: Cell::new(false),
            log_filter: RefCell::new(String::new()),
            status,
            status_dot,
            sidebar_state,
            connection,
            engine,
            stats: traffic,
            traffic_totals,
            reset_stats,
            refresh_traffic,
            traffic_spark,
            down_history: RefCell::new(VecDeque::with_capacity(72)),
            up_history: RefCell::new(VecDeque::with_capacity(72)),
            home_status,
            home_profile,
            home_endpoint,
            home_diagnostics,
            home_rates,
            home_uptime,
            home_log,
            home_exit,
            home_activity,
            home_connect,
            home_test,
            home_check_exit,
            home_import,
            home_proxy,
            home_tun,
            quick_lanes,
            profile_count,
            subscription,
            socks_port,
            http_port,
            mixed_port,
            socks_enabled,
            http_enabled,
            mixed_enabled,
            tun_exclude,
            tun_mtu,
            tun_stack,
            latency_url,
            dns_servers: plain_field,
            dns_doh: https_field,
            dns_dot: tls_field,
            dns_fake,
            dns_cache,
            dns_split,
            dns_tun_hijack,
            dns_tun_hijack_address,
            dns_strategy,
            dns_parallel,
            dns_disable_fallback,
            dns_serve_stale,
            dns_sys_hosts,
            dns_hosts,
            dns_summary,
            dns_presets,
            route_presets,
            engine_port,
            engine_path,
            singbox_path,
            autostart,
            start_minimized,
            auto_connect,
            auto_reconnect,
            auto_update,
            update_url,
            check_update,
            save_dns,
            save_settings,
            log_view,
            log_search,
            log_filter_level,
            log_level_filter: Cell::new(0),
            active_panel: Cell::new(0),
            clear_logs,
            copy_logs,
            copy_diagnostics,
            subscription_count,
            subscription_list,
            subscription_selected: Cell::new(0),
            edit_sub,
            remove_sub,
            update_sub,
            toggle_sub,
            language_popup,
            theme_popup,
            mode_popup,
            allow_lan,
            proxy_username,
            proxy_password,
            log_level_popup,
            backup,
            restore,
            export,
            open_file,
            raw_config,
            show_qr,
            config_status,
            routing_popup,
            routing_summary,
            routing_selected: Cell::new(0),
            add_route,
            remove_route,
            toggle_route,
            route_up,
            route_down,
            connections_view,
            connect,
            popup,
            profile_search,
            lane_kind,
            lane_region,
            lane_city,
            lane_regions,
            lane_carrier,
            lane_warp_mode,
            lane_chain,
            lane_udp,
            lane_psiphon,
            lane_bind_interface: RefCell::new(String::new()),
            lane_refresh,
            lane_apply,
            foxy_email,
            foxy_password,
            foxy_save,
            foxy_clipboard,
            favorite,
            profile_filter: RefCell::new(String::new()),
            visible_profiles: RefCell::new(Vec::new()),
            copy_link,
            add_profile,
            edit_profile,
            delete_profile,
            profile_details,
            test_profile,
            import,
            paste_import,
            subscription_button,
            update_subs,
            proxy,
            tun,
            panels: vec![
                home_panel,
                profiles_panel,
                subscriptions_panel,
                traffic_panel,
                routing_panel,
                dns_panel,
                settings_panel,
                logs_panel,
            ],
            nav,
            nav_pages,
        };
        let this = Self::alloc(mtm).set_ivars(ivars);
        let controller: Retained<Self> = unsafe { msg_send![super(this), init] };
        controller.wire_targets(&test, &import_button);
        controller.rebuild_subscriptions();
        controller.rebuild_routing();
        controller.show_panel(0);
        controller
    }

    #[allow(clippy::too_many_lines)]
    fn wire_targets(&self, test: &NSButton, import: &NSButton) {
        let target = self.as_ref();
        unsafe {
            self.ivars().connect.setTarget(Some(target));
            self.ivars().connect.setAction(Some(sel!(connect:)));
            self.ivars().home_connect.setTarget(Some(target));
            self.ivars().home_connect.setAction(Some(sel!(connect:)));
            self.ivars().home_test.setTarget(Some(target));
            self.ivars().home_test.setAction(Some(sel!(test:)));
            self.ivars().home_check_exit.setTarget(Some(target));
            self.ivars()
                .home_check_exit
                .setAction(Some(sel!(checkExit:)));
            self.ivars().home_import.setTarget(Some(target));
            self.ivars().home_import.setAction(Some(sel!(openFile:)));
            self.ivars().home_proxy.setTarget(Some(target));
            self.ivars().home_proxy.setAction(Some(sel!(toggleProxy:)));
            self.ivars().home_tun.setTarget(Some(target));
            self.ivars().home_tun.setAction(Some(sel!(toggleTun:)));
            for button in &self.ivars().quick_lanes {
                button.setTarget(Some(target));
                button.setAction(Some(sel!(quickLane:)));
            }
            self.ivars().refresh_traffic.setTarget(Some(target));
            self.ivars()
                .refresh_traffic
                .setAction(Some(sel!(refreshStats:)));
            self.ivars().toggle_sub.setTarget(Some(target));
            self.ivars()
                .toggle_sub
                .setAction(Some(sel!(toggleSubscription:)));
            for button in &self.ivars().dns_presets {
                button.setTarget(Some(target));
                button.setAction(Some(sel!(dnsPreset:)));
            }
            for button in &self.ivars().route_presets {
                button.setTarget(Some(target));
                button.setAction(Some(sel!(addPreset:)));
            }
            self.ivars().subscription_button.setTarget(Some(target));
            self.ivars()
                .subscription_button
                .setAction(Some(sel!(addSubscription:)));
            self.ivars().update_subs.setTarget(Some(target));
            self.ivars()
                .update_subs
                .setAction(Some(sel!(updateSubscriptions:)));
            self.ivars().edit_sub.setTarget(Some(target));
            self.ivars()
                .edit_sub
                .setAction(Some(sel!(editSubscription:)));
            self.ivars().remove_sub.setTarget(Some(target));
            self.ivars()
                .remove_sub
                .setAction(Some(sel!(removeSubscription:)));
            self.ivars().update_sub.setTarget(Some(target));
            self.ivars()
                .update_sub
                .setAction(Some(sel!(updateSubscription:)));
            self.ivars().backup.setTarget(Some(target));
            self.ivars().backup.setAction(Some(sel!(backup:)));
            self.ivars().restore.setTarget(Some(target));
            self.ivars().restore.setAction(Some(sel!(restore:)));
            self.ivars().export.setTarget(Some(target));
            self.ivars().export.setAction(Some(sel!(exportProfiles:)));
            self.ivars().open_file.setTarget(Some(target));
            self.ivars().open_file.setAction(Some(sel!(openFile:)));
            self.ivars().raw_config.setTarget(Some(target));
            self.ivars().raw_config.setAction(Some(sel!(rawConfig:)));
            self.ivars().show_qr.setTarget(Some(target));
            self.ivars().show_qr.setAction(Some(sel!(showQr:)));
            let routing_buttons = [
                (&self.ivars().add_route, sel!(addRoute:)),
                (&self.ivars().remove_route, sel!(removeRoute:)),
                (&self.ivars().toggle_route, sel!(toggleRoute:)),
                (&self.ivars().route_up, sel!(routeUp:)),
                (&self.ivars().route_down, sel!(routeDown:)),
            ];
            for (control, action) in routing_buttons {
                control.setTarget(Some(target));
                control.setAction(Some(action));
            }
            self.ivars().save_settings.setTarget(Some(target));
            self.ivars()
                .save_settings
                .setAction(Some(sel!(saveSettings:)));
            self.ivars().save_dns.setTarget(Some(target));
            self.ivars().save_dns.setAction(Some(sel!(saveDns:)));
            self.ivars().lane_refresh.setTarget(Some(target));
            self.ivars()
                .lane_refresh
                .setAction(Some(sel!(fetchLaneRegions:)));
            self.ivars().lane_apply.setTarget(Some(target));
            self.ivars().lane_apply.setAction(Some(sel!(applyLane:)));
            self.ivars().foxy_save.setTarget(Some(target));
            self.ivars()
                .foxy_save
                .setAction(Some(sel!(saveFoxyAccount:)));
            self.ivars().foxy_clipboard.setTarget(Some(target));
            self.ivars()
                .foxy_clipboard
                .setAction(Some(sel!(useFoxyClipboard:)));
            self.ivars().lane_regions.setTarget(Some(target));
            self.ivars()
                .lane_regions
                .setAction(Some(sel!(selectLaneRegion:)));
            self.ivars().lane_kind.setTarget(Some(target));
            self.ivars()
                .lane_kind
                .setAction(Some(sel!(fetchLaneRegions:)));
            self.ivars().language_popup.setTarget(Some(target));
            self.ivars()
                .language_popup
                .setAction(Some(sel!(languageChanged:)));
            self.ivars().theme_popup.setTarget(Some(target));
            self.ivars()
                .theme_popup
                .setAction(Some(sel!(themeChanged:)));
            self.ivars().mode_popup.setTarget(Some(target));
            self.ivars().mode_popup.setAction(Some(sel!(modeChanged:)));
            for button in &self.ivars().dns_presets {
                button.setTarget(Some(target));
                button.setAction(Some(sel!(dnsPreset:)));
            }
            self.ivars().delete_profile.setTarget(Some(target));
            self.ivars()
                .delete_profile
                .setAction(Some(sel!(removeProfile:)));
            self.ivars().check_update.setTarget(Some(target));
            self.ivars()
                .check_update
                .setAction(Some(sel!(checkUpdate:)));
            test.setTarget(Some(target));
            test.setAction(Some(sel!(test:)));
            self.ivars().test_profile.setTarget(Some(target));
            self.ivars()
                .test_profile
                .setAction(Some(sel!(testProfile:)));
            import.setTarget(Some(target));
            import.setAction(Some(sel!(import:)));
            self.ivars().paste_import.setTarget(Some(target));
            self.ivars()
                .paste_import
                .setAction(Some(sel!(pasteImport:)));
            self.ivars().popup.setTarget(Some(target));
            self.ivars().popup.setAction(Some(sel!(selectProfile:)));
            self.ivars().profile_search.setTarget(Some(target));
            self.ivars()
                .profile_search
                .setAction(Some(sel!(searchProfiles:)));
            self.ivars().favorite.setTarget(Some(target));
            self.ivars().favorite.setAction(Some(sel!(toggleFavorite:)));
            self.ivars().reset_stats.setTarget(Some(target));
            self.ivars().reset_stats.setAction(Some(sel!(resetStats:)));
            self.ivars().copy_link.setTarget(Some(target));
            self.ivars().copy_link.setAction(Some(sel!(copyLink:)));
            self.ivars().add_profile.setTarget(Some(target));
            self.ivars().add_profile.setAction(Some(sel!(addProfile:)));
            self.ivars().edit_profile.setTarget(Some(target));
            self.ivars()
                .edit_profile
                .setAction(Some(sel!(editProfile:)));
            self.ivars().proxy.setTarget(Some(target));
            self.ivars().proxy.setAction(Some(sel!(toggleProxy:)));
            self.ivars().tun.setTarget(Some(target));
            self.ivars().tun.setAction(Some(sel!(toggleTun:)));
            self.ivars().log_search.setTarget(Some(target));
            self.ivars().log_search.setAction(Some(sel!(searchLogs:)));
            self.ivars().log_filter_level.setTarget(Some(target));
            self.ivars()
                .log_filter_level
                .setAction(Some(sel!(filterLogs:)));
            self.ivars().clear_logs.setTarget(Some(target));
            self.ivars().clear_logs.setAction(Some(sel!(clearLogs:)));
            self.ivars().copy_logs.setTarget(Some(target));
            self.ivars().copy_logs.setAction(Some(sel!(copyLogs:)));
            self.ivars().copy_diagnostics.setTarget(Some(target));
            self.ivars()
                .copy_diagnostics
                .setAction(Some(sel!(copyDiagnostics:)));
            let actions = [
                sel!(showHome:),
                sel!(showProfiles:),
                sel!(showTraffic:),
                sel!(showLogs:),
                sel!(showSubscriptions:),
                sel!(showRouting:),
                sel!(showDns:),
                sel!(showSettings:),
            ];
            for (button, action) in self.ivars().nav.iter().zip(actions) {
                button.setTarget(Some(target));
                button.setAction(Some(action));
            }
            for (button, tip) in self.ivars().nav.iter().zip([
                "Connection status and live throughput",
                "Manage profiles and connection lanes",
                "Per-connection traffic and totals",
                "Search and filter connection logs",
                "Fetch and refresh profile subscriptions",
                "Rules that decide what bypasses the proxy",
                "Resolver, DoH, DoT, and cache settings",
                "Connection, runtime, lane, and startup settings",
            ]) {
                button.setToolTip(Some(&NSString::from_str(tip)));
            }
            for (button, tip) in [
                (
                    &self.ivars().connect,
                    "Connect or disconnect the selected profile",
                ),
                (
                    &self.ivars().proxy,
                    "Toggle the system proxy without a profile",
                ),
                (&self.ivars().tun, "Toggle TUN mode"),
                (
                    &self.ivars().home_proxy,
                    "Enable the system proxy from the home screen",
                ),
                (&self.ivars().home_tun, "Enable TUN mode from home"),
                (&self.ivars().home_import, "Import a profile or config file"),
                (
                    &self.ivars().refresh_traffic,
                    "Refresh the traffic snapshot",
                ),
                (&self.ivars().reset_stats, "Reset traffic totals"),
                (&self.ivars().toggle_sub, "Pause or resume the subscription"),
                (
                    &self.ivars().copy_link,
                    "Copy the selected profile share link",
                ),
                (
                    &self.ivars().show_qr,
                    "Show the selected profile as a QR code",
                ),
                (
                    &self.ivars().test_profile,
                    "Measure latency for the selected profile",
                ),
                (&self.ivars().favorite, "Pin the selected profile"),
                (
                    &self.ivars().edit_profile,
                    "Edit or delete the selected profile",
                ),
                (&self.ivars().paste_import, "Import from the clipboard"),
                (
                    &self.ivars().subscription_button,
                    "Add the pasted subscription URL",
                ),
                (&self.ivars().update_subs, "Refresh every subscription"),
                (
                    &self.ivars().lane_refresh,
                    "Reload regions from the lane service",
                ),
                (&self.ivars().lane_apply, "Apply the lane settings"),
                (
                    &self.ivars().save_settings,
                    "Save connection and startup settings",
                ),
                (&self.ivars().save_dns, "Save DNS servers and toggles"),
                (&self.ivars().backup, "Write a settings backup"),
                (&self.ivars().restore, "Restore a settings backup"),
                (&self.ivars().export, "Export profiles"),
                (&self.ivars().clear_logs, "Clear the log buffer"),
                (&self.ivars().copy_logs, "Copy the visible log lines"),
                (
                    &self.ivars().add_route,
                    "Add the rule from the fields above",
                ),
                (&self.ivars().remove_route, "Remove the selected rule"),
                (
                    &self.ivars().toggle_route,
                    "Enable or disable the selected rule",
                ),
                (&self.ivars().edit_sub, "Edit the selected subscription"),
                (&self.ivars().remove_sub, "Remove the selected subscription"),
                (
                    &self.ivars().update_sub,
                    "Refresh the selected subscription",
                ),
            ] {
                button.setToolTip(Some(&NSString::from_str(tip)));
            }
        }
    }

    fn show_panel(&self, index: usize) {
        self.ivars().active_panel.set(index);
        let _ = self
            .ivars()
            .handle
            .send(Command::SetStatsDetail(index == 3));
        if index == 0 {
            let _ = self.ivars().handle.send(Command::RefreshStats);
        }
        if index == 7 {
            self.render_logs();
        }
        for (position, panel) in self.ivars().panels.iter().enumerate() {
            panel.setHidden(position != index);
        }
        let titles = [
            "Home",
            "Profiles",
            "Subscriptions",
            "Traffic",
            "Routing",
            "DNS",
            "Settings",
            "Logs",
        ];
        if let Some(title) = titles.get(index) {
            self.ivars()
                .status
                .setStringValue(&NSString::from_str(title));
        }
        for (position, button) in self.ivars().nav.iter().enumerate() {
            let active = self.ivars().nav_pages.get(position) == Some(&index);
            button.setState(if active {
                NSControlStateValueOn
            } else {
                NSControlStateValueOff
            });
            let tint = NSColor::labelColor();
            button.setContentTintColor(Some(&tint));
            let font = if active {
                NSFont::boldSystemFontOfSize(13.0)
            } else {
                NSFont::systemFontOfSize(13.0)
            };
            button.setFont(Some(&font));
            if let Some(layer) = button.layer() {
                layer.setCornerRadius(8.0);
                if active {
                    let color = NSColor::controlAccentColor().colorWithAlphaComponent(0.12);
                    let cg = color.CGColor();
                    layer.setBackgroundColor(Some(&cg));
                } else {
                    layer.setBackgroundColor(None);
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply(&self, event: Event) {
        match event {
            Event::Profiles(profiles) => {
                self.ivars().profiles.replace(profiles);
                self.rebuild_popup();
                self.update_home_profile();
            }
            Event::Settings(settings) => {
                self.ivars().settings.replace(*settings);
                let settings = self.ivars().settings.borrow();
                self.ivars().language.replace(settings.language);
                let language = settings.language;
                let keys = [
                    "home",
                    "profiles",
                    "subscriptions",
                    "traffic",
                    "routing",
                    "dns",
                    "settings",
                    "logs",
                ];
                for (button, page) in self.ivars().nav.iter().zip(self.ivars().nav_pages.iter()) {
                    if let Some(key) = keys.get(*page) {
                        button.setTitle(&NSString::from_str(ferrox_client::i18n::t(language, key)));
                    }
                }
                self.ivars()
                    .proxy
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language,
                        "system_proxy",
                    )));
                self.ivars()
                    .tun
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language, "tun_mode",
                    )));
                self.ivars()
                    .allow_lan
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language,
                        "allow_lan",
                    )));
                self.ivars()
                    .save_settings
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language, "save",
                    )));
                self.ivars()
                    .backup
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language, "backup",
                    )));
                self.ivars()
                    .restore
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language, "restore",
                    )));
                self.ivars()
                    .export
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language, "export",
                    )));
                self.ivars()
                    .check_update
                    .setTitle(&NSString::from_str(ferrox_client::i18n::t(
                        language,
                        "update_check",
                    )));
                self.ivars().proxy.setState(if settings.system_proxy {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars().tun.setState(if settings.tun {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars().home_proxy.setState(if settings.system_proxy {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars().home_tun.setState(if settings.tun {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars()
                    .socks_port
                    .setStringValue(&NSString::from_str(&settings.local_socks_port.to_string()));
                self.ivars()
                    .http_port
                    .setStringValue(&NSString::from_str(&settings.local_http_port.to_string()));
                self.ivars()
                    .mixed_port
                    .setStringValue(&NSString::from_str(&settings.local_mixed_port.to_string()));
                self.ivars()
                    .socks_enabled
                    .setState(if settings.local_socks_enabled {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .http_enabled
                    .setState(if settings.local_http_enabled {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .mixed_enabled
                    .setState(if settings.local_mixed_enabled {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .latency_url
                    .setStringValue(&NSString::from_str(&settings.latency_url));
                self.ivars()
                    .tun_exclude
                    .setStringValue(&NSString::from_str(&settings.tun_exclude.join(", ")));
                self.ivars()
                    .tun_mtu
                    .setStringValue(&NSString::from_str(&settings.tun_mtu.to_string()));
                self.ivars()
                    .tun_stack
                    .selectItemAtIndex(tun_stack_index(&settings.tun_stack));
                self.ivars()
                    .dns_servers
                    .setStringValue(&NSString::from_str(&settings.dns.servers.join(", ")));
                self.ivars()
                    .dns_doh
                    .setStringValue(&NSString::from_str(&settings.dns.doh_servers.join(", ")));
                self.ivars()
                    .dns_dot
                    .setStringValue(&NSString::from_str(&settings.dns.dot_servers.join(", ")));
                self.ivars().dns_fake.setState(if settings.dns.fake_dns {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars().dns_cache.setState(if settings.dns.cache {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars().dns_split.setState(if settings.dns.split {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars()
                    .dns_tun_hijack
                    .setState(if settings.dns.tun_dns_hijack {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .dns_tun_hijack_address
                    .setStringValue(&NSString::from_str(&settings.dns.tun_dns_hijack_address));
                self.ivars()
                    .dns_strategy
                    .selectItemAtIndex(dns_strategy_index(&settings.dns.strategy));
                self.ivars()
                    .dns_parallel
                    .setState(if settings.dns.parallel_query {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .dns_disable_fallback
                    .setState(if settings.dns.disable_fallback {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .dns_serve_stale
                    .setState(if settings.dns.serve_stale {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .dns_sys_hosts
                    .setState(if settings.dns.use_system_hosts {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .dns_hosts
                    .setStringValue(&NSString::from_str(&settings.dns.hosts.join(", ")));
                self.ivars()
                    .dns_tun_hijack_address
                    .setEnabled(settings.dns.tun_dns_hijack);
                self.ivars()
                    .dns_summary
                    .setStringValue(&NSString::from_str(&format!(
                        "{} plain · {} DoH · {} DoT · fake DNS {} · cache {} · split {}",
                        settings.dns.servers.len(),
                        settings.dns.doh_servers.len(),
                        settings.dns.dot_servers.len(),
                        if settings.dns.fake_dns { "on" } else { "off" },
                        if settings.dns.cache { "on" } else { "off" },
                        if settings.dns.split { "on" } else { "off" },
                    )));
                self.ivars()
                    .engine_port
                    .setStringValue(&NSString::from_str(&settings.engine_socks_port.to_string()));
                self.ivars().engine_path.setStringValue(&NSString::from_str(
                    settings.engine_path.as_deref().unwrap_or(""),
                ));
                self.ivars()
                    .singbox_path
                    .setStringValue(&NSString::from_str(
                        settings.singbox_path.as_deref().unwrap_or(""),
                    ));
                self.ivars().autostart.setState(if settings.autostart {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars()
                    .start_minimized
                    .setState(if settings.start_minimized {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .auto_connect
                    .setState(if settings.auto_connect {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .auto_reconnect
                    .setState(if settings.auto_reconnect {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars().auto_update.setStringValue(&NSString::from_str(
                    &settings.auto_update_minutes.to_string(),
                ));
                self.ivars()
                    .update_url
                    .setStringValue(&NSString::from_str(&settings.update_url));
                self.ivars()
                    .lane_kind
                    .selectItemAtIndex(lane_kind_index(settings.lane.kind));
                self.ivars()
                    .lane_region
                    .setStringValue(&NSString::from_str(&settings.lane.region));
                self.ivars()
                    .lane_city
                    .setStringValue(&NSString::from_str(&settings.lane.city));
                self.ivars()
                    .lane_carrier
                    .selectItemAtIndex(lane_carrier_index(&settings.lane.carrier));
                self.ivars()
                    .lane_warp_mode
                    .selectItemAtIndex(lane_warp_mode_index(&settings.lane.warp_mode));
                self.ivars()
                    .lane_chain
                    .setState(if settings.lane.chain_warp {
                        NSControlStateValueOn
                    } else {
                        NSControlStateValueOff
                    });
                self.ivars()
                    .lane_udp
                    .selectItemAtIndex(lane_udp_index(&settings.lane.udp_via));
                self.ivars()
                    .lane_psiphon
                    .setStringValue(&NSString::from_str(&settings.lane.psiphon_protocol));
                *self.ivars().lane_bind_interface.borrow_mut() =
                    settings.lane.bind_interface.clone();
                self.ivars()
                    .language_popup
                    .selectItemAtIndex(language_index(settings.language));
                self.ivars()
                    .theme_popup
                    .selectItemAtIndex(theme_index(settings.theme));
                self.ivars()
                    .mode_popup
                    .selectItemAtIndex(mode_index(settings.mode));
                self.ivars().allow_lan.setState(if settings.allow_lan {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                self.ivars()
                    .proxy_username
                    .setStringValue(&NSString::from_str(&settings.proxy_username));
                self.ivars()
                    .proxy_password
                    .setStringValue(&NSString::from_str(&settings.proxy_password));
                self.ivars()
                    .log_level_popup
                    .selectItemAtIndex(log_level_index(settings.log_level));
                apply_theme(settings.theme);
                self.rebuild_popup();
                self.rebuild_routing();
                self.update_home_profile();
                if self.ivars().startup.replace(false) && settings.start_minimized {
                    self.ivars().window.orderOut(None);
                }
            }
            Event::State(state) => {
                self.ivars().state.replace(state.clone());
                let language = *self.ivars().language.borrow();
                let (label, action) = match &state {
                    ConnectionState::Disconnected => (
                        ferrox_client::i18n::t(language, "disconnected").to_owned(),
                        ferrox_client::i18n::t(language, "connect"),
                    ),
                    ConnectionState::Connecting => (
                        ferrox_client::i18n::t(language, "connecting").to_owned(),
                        ferrox_client::i18n::t(language, "disconnect"),
                    ),
                    ConnectionState::Connected => (
                        ferrox_client::i18n::t(language, "connected").to_owned(),
                        ferrox_client::i18n::t(language, "disconnect"),
                    ),
                    ConnectionState::Disconnecting => (
                        ferrox_client::i18n::t(language, "disconnecting").to_owned(),
                        ferrox_client::i18n::t(language, "disconnect"),
                    ),
                    ConnectionState::Failed(message) => (
                        format!("{}: {message}", ferrox_client::i18n::t(language, "failed")),
                        ferrox_client::i18n::t(language, "connect"),
                    ),
                };
                let tint = match &state {
                    ConnectionState::Disconnected => NSColor::secondaryLabelColor(),
                    _ => NSColor::labelColor(),
                };
                self.ivars()
                    .connection
                    .setStringValue(&NSString::from_str(&label));
                self.ivars().connection.setTextColor(Some(&tint));
                self.ivars()
                    .sidebar_state
                    .setStringValue(&NSString::from_str(&label));
                self.ivars().sidebar_state.setTextColor(Some(&tint));
                let dot = match &state {
                    ConnectionState::Connected => NSColor::systemGreenColor(),
                    ConnectionState::Failed(_) => NSColor::systemRedColor(),
                    ConnectionState::Connecting | ConnectionState::Disconnecting => {
                        NSColor::systemOrangeColor()
                    }
                    ConnectionState::Disconnected => NSColor::secondaryLabelColor(),
                };
                if let Some(layer) = self.ivars().status_dot.layer() {
                    let cg = dot.CGColor();
                    layer.setBackgroundColor(Some(&cg));
                }
                self.ivars()
                    .home_status
                    .setStringValue(&NSString::from_str(&label.to_uppercase()));
                self.ivars().home_status.setTextColor(Some(&tint));
                self.ivars().connect.setTitle(&NSString::from_str(action));
                self.ivars()
                    .home_connect
                    .setTitle(&NSString::from_str(action));
                let bezel = if matches!(&state, ConnectionState::Connected) {
                    NSColor::systemRedColor()
                } else {
                    NSColor::controlAccentColor()
                };
                style_primary(&self.ivars().connect, &bezel);
                style_primary(&self.ivars().home_connect, &bezel);
                if matches!(&state, ConnectionState::Disconnected) {
                    self.ivars().engine.setStringValue(&NSString::from_str(""));
                    self.ivars()
                        .home_uptime
                        .setStringValue(&NSString::from_str("Uptime 0s"));
                }
            }
            Event::Stats(snapshot) => {
                let header = format!(
                    "↑ {}   ↓ {}      {} active / {} total",
                    format_speed(snapshot.up_speed),
                    format_speed(snapshot.down_speed),
                    snapshot.active_connections,
                    snapshot.total_connections,
                );
                self.ivars()
                    .stats
                    .setStringValue(&NSString::from_str(&header));
                if self.ivars().active_panel.get() == 0 {
                    let home = format!(
                        "↑ {}   ↓ {}      {} active / {} total",
                        format_speed(snapshot.up_speed),
                        format_speed(snapshot.down_speed),
                        snapshot.active_connections,
                        snapshot.total_connections,
                    );
                    self.ivars()
                        .home_rates
                        .setStringValue(&NSString::from_str(&home));
                    let uptime = if snapshot.started_ms == 0 {
                        "Uptime 0s".to_owned()
                    } else {
                        format!(
                            "Uptime {}",
                            format_duration(now_ms().saturating_sub(snapshot.started_ms))
                        )
                    };
                    self.ivars()
                        .home_uptime
                        .setStringValue(&NSString::from_str(&uptime));
                }
                if self.ivars().active_panel.get() == 3 {
                    let spark = {
                        let mut down = self.ivars().down_history.borrow_mut();
                        if down.len() == 72 {
                            down.pop_front();
                        }
                        down.push_back(snapshot.down_speed);
                        let mut up = self.ivars().up_history.borrow_mut();
                        if up.len() == 72 {
                            up.pop_front();
                        }
                        up.push_back(snapshot.up_speed);
                        format!("{}\n{}", sparkline("UP  ", &up), sparkline("DOWN", &down))
                    };
                    let totals = format!(
                        "{} uploaded   ·   {} downloaded   ·   {} connections",
                        format_bytes(snapshot.up_bytes),
                        format_bytes(snapshot.down_bytes),
                        snapshot.total_connections,
                    );
                    self.ivars()
                        .traffic_totals
                        .setStringValue(&NSString::from_str(&totals));
                    self.ivars()
                        .traffic_spark
                        .setStringValue(&NSString::from_str(&spark));
                    let mut text = String::new();
                    for connection in snapshot.connections.iter().take(200) {
                        let _ = writeln!(
                            text,
                            "{:<52} {:>8}  ↑ {:>10}  ↓ {:>10}",
                            connection.target,
                            format_duration(now_ms().saturating_sub(connection.started_ms)),
                            format_bytes(connection.up_bytes),
                            format_bytes(connection.down_bytes),
                        );
                    }
                    if text.is_empty() {
                        text.push_str(
                            if self.ivars().state.borrow().is_busy()
                                || *self.ivars().state.borrow() == ConnectionState::Connected
                            {
                                "No active connections yet."
                            } else {
                                "Connect to start metering traffic."
                            },
                        );
                    }
                    self.ivars()
                        .connections_view
                        .setString(&NSString::from_str(&text));
                }
            }
            Event::Log(entry) => self.push_log(format_log(&entry)),
            Event::Logs(entries) => {
                self.ivars().logs.borrow_mut().clear();
                for entry in entries {
                    self.push_log(format_log(&entry));
                }
            }
            Event::LogsCleared => {
                self.ivars().logs.borrow_mut().clear();
                self.ivars()
                    .home_activity
                    .setString(&NSString::from_str(""));
                self.render_logs();
            }
            Event::Toast { level, message } => {
                let prefix = match level {
                    ToastLevel::Info => "info",
                    ToastLevel::Success => "ok",
                    ToastLevel::Warning => "warn",
                    ToastLevel::Error => "error",
                };
                if matches!(level, ToastLevel::Warning | ToastLevel::Error) {
                    self.ivars()
                        .home_diagnostics
                        .setStringValue(&NSString::from_str(&message));
                }
                self.push_log(format!("{prefix}: {message}"));
            }
            Event::Diagnostics(text) => {
                self.ivars()
                    .home_diagnostics
                    .setStringValue(&NSString::from_str(&text));
            }
            Event::FoxyAccount { email } => {
                self.ivars()
                    .foxy_email
                    .setStringValue(&NSString::from_str(&email));
            }
            Event::LaneRegions { kind: _, regions } => {
                self.ivars().lane_regions.removeAllItems();
                self.ivars()
                    .lane_regions
                    .addItemWithTitle(&NSString::from_str("Automatic"));
                for region in &regions {
                    let title = if region.name.is_empty() || region.name == region.code {
                        region.code.clone()
                    } else {
                        format!("{} — {}", region.code, region.name)
                    };
                    self.ivars()
                        .lane_regions
                        .addItemWithTitle(&NSString::from_str(&title));
                }
            }
            Event::Update {
                current,
                latest,
                url,
            } => {
                if let Some(mtm) = MainThreadMarker::new() {
                    let alert = NSAlert::new(mtm);
                    if latest == current || latest.is_empty() {
                        alert.setMessageText(&NSString::from_str("Ferrox is up to date"));
                        alert.setInformativeText(&NSString::from_str(&format!(
                            "Version {current}."
                        )));
                    } else {
                        alert.setMessageText(&NSString::from_str("Update available"));
                        alert.setInformativeText(&NSString::from_str(&format!(
                            "Current {current}, latest {latest}.\n{url}"
                        )));
                    }
                    alert.addButtonWithTitle(&NSString::from_str("OK"));
                    alert.runModal();
                }
            }
            Event::Error(message) => {
                self.ivars()
                    .home_diagnostics
                    .setStringValue(&NSString::from_str(&format!("last error: {message}")));
                self.push_log(format!("error: {message}"));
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
                self.ivars()
                    .engine
                    .setStringValue(&NSString::from_str(&format!(
                        "engine pid {pid} · socks {} · http {} · mixed {}",
                        listener(socks_port),
                        listener(http_port),
                        listener(mixed_port)
                    )));
                self.push_log(format!(
                    "engine ready: pid {pid}, socks {}, http {}, mixed {}",
                    listener(socks_port),
                    listener(http_port),
                    listener(mixed_port)
                ));
            }
            Event::ConfigValid { ok, message } => {
                self.ivars()
                    .config_status
                    .setStringValue(&NSString::from_str(&format!(
                        "config {}: {message}",
                        if ok { "valid" } else { "invalid" }
                    )));
                self.push_log(format!(
                    "config {}: {message}",
                    if ok { "valid" } else { "invalid" }
                ));
            }
            Event::Ready => {
                let _ = self.ivars().handle.send(Command::RefreshStats);
            }
            Event::Subscriptions(list) => {
                self.ivars().subscriptions.replace(list);
                self.rebuild_subscriptions();
            }
            Event::ToolOutput { title, text } => {
                let pasteboard = NSPasteboard::generalPasteboard();
                pasteboard.clearContents();
                pasteboard.setString_forType(&NSString::from_str(&text), unsafe {
                    NSPasteboardTypeString
                });
                self.push_log(format!("tools: {title} copied"));
            }
            Event::ExitInfo {
                ip,
                country,
                warp,
                latency_ms,
            } => {
                self.push_log(format!(
                    "exit {ip}{}{} · {latency_ms} ms",
                    if country.is_empty() {
                        String::new()
                    } else {
                        format!(" · {country}")
                    },
                    if warp { " · WARP" } else { "" }
                ));
                self.ivars()
                    .home_exit
                    .setStringValue(&NSString::from_str(&format!(
                        "Exit {ip}{}{} · {latency_ms} ms",
                        if country.is_empty() {
                            String::new()
                        } else {
                            format!(" · {country}")
                        },
                        if warp { " · WARP" } else { "" }
                    )));
            }
            Event::Shutdown => {}
        }
        self.refresh_enablement();
    }

    fn refresh_enablement(&self) {
        let has_profile = self.selected_profile().is_some();
        for button in [
            &self.ivars().copy_link,
            &self.ivars().edit_profile,
            &self.ivars().delete_profile,
            &self.ivars().test_profile,
            &self.ivars().show_qr,
            &self.ivars().favorite,
        ] {
            button.setEnabled(has_profile);
        }
        let busy_or_connected = {
            let state = self.ivars().state.borrow();
            state.is_connected() || state.is_busy()
        };
        let can_connect =
            busy_or_connected || has_profile || !self.ivars().settings.borrow().lane.kind.is_off();
        self.ivars().connect.setEnabled(can_connect);
        self.ivars().home_connect.setEnabled(can_connect);
    }

    fn push_log(&self, line: String) {
        let mut logs = self.ivars().logs.borrow_mut();
        if logs.len() == LOG_LINES {
            logs.pop_front();
        }
        logs.push_back(line);
        drop(logs);
        self.ivars().log_dirty.set(true);
    }

    fn flush_logs(&self) {
        let latest = self
            .ivars()
            .logs
            .borrow()
            .back()
            .cloned()
            .unwrap_or_else(|| "No activity yet.".to_owned());
        self.ivars()
            .home_log
            .setStringValue(&NSString::from_str(&latest));
        let tail = self
            .ivars()
            .logs
            .borrow()
            .iter()
            .rev()
            .take(8)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        self.ivars()
            .home_activity
            .setString(&NSString::from_str(&tail));
        if self.ivars().active_panel.get() == 7 {
            self.render_logs();
        }
    }

    fn render_logs(&self) {
        let query = self.ivars().log_filter.borrow().to_lowercase();
        let min_rank = match self.ivars().log_level_filter.get() {
            0 | 1 => 0,
            index => index - 1,
        };
        let text = self
            .ivars()
            .logs
            .borrow()
            .iter()
            .filter(|line| {
                (query.is_empty() || line.to_lowercase().contains(&query))
                    && log_rank(line) >= min_rank
            })
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        let shown = if text.is_empty() {
            "No logs yet."
        } else {
            &text
        };
        self.ivars().log_view.setString(&NSString::from_str(shown));
    }

    fn update_home_profile(&self) {
        let profiles = self.ivars().profiles.borrow();
        let settings = self.ivars().settings.borrow();
        let mode = match settings.mode {
            ProxyMode::System => "system proxy",
            ProxyMode::Tun => "TUN",
            ProxyMode::Manual => "manual listeners",
        };
        let engine = if settings.engine_socks_port == 0 {
            "auto".to_owned()
        } else {
            settings.engine_socks_port.to_string()
        };
        let lane = if settings.lane.kind.is_off() {
            "no lane"
        } else {
            settings.lane.kind.label()
        };
        let diagnostics = format!(
            "{mode} · socks {} · http {} · mixed {} · engine {engine} · {lane}",
            settings.local_socks_port, settings.local_http_port, settings.local_mixed_port,
        );
        self.ivars()
            .home_diagnostics
            .setStringValue(&NSString::from_str(&diagnostics));
        if !settings.lane.kind.is_off() {
            let name = settings.lane.kind.label().to_owned();
            let endpoint = if settings.lane.chain_warp {
                format!("{mode} · Chained through WARP")
            } else {
                format!("{mode} · Direct lane")
            };
            drop(settings);
            drop(profiles);
            self.ivars()
                .home_profile
                .setStringValue(&NSString::from_str(&name));
            self.ivars()
                .home_endpoint
                .setStringValue(&NSString::from_str(&endpoint));
            return;
        }
        let selected = settings
            .selected_profile
            .and_then(|id| profiles.iter().find(|profile| profile.id == id))
            .or_else(|| profiles.first());
        let (name, endpoint) = selected.map_or_else(
            || {
                (
                    "No profile selected".to_owned(),
                    "Import a profile to begin.".to_owned(),
                )
            },
            |profile| {
                (
                    profile.name.clone(),
                    format!("{mode} · {}", profile.endpoint()),
                )
            },
        );
        drop(settings);
        drop(profiles);
        self.ivars()
            .home_profile
            .setStringValue(&NSString::from_str(&name));
        self.ivars()
            .home_endpoint
            .setStringValue(&NSString::from_str(&endpoint));
    }

    fn selected_route(&self) -> Option<usize> {
        let index = self.ivars().routing_popup.indexOfSelectedItem();
        let index = usize::try_from(index).ok()?;
        self.ivars().routing_selected.set(index);
        Some(index)
    }

    fn send_routing(&self, rules: Vec<RoutingRule>) {
        let _ = self.ivars().handle.send(Command::SetRouting(rules));
    }

    fn rebuild_subscriptions(&self) {
        let subscriptions = self.ivars().subscriptions.borrow();
        let popup = &self.ivars().subscription_list;
        popup.removeAllItems();
        for subscription in subscriptions.iter() {
            popup.addItemWithTitle(&NSString::from_str(&format!(
                "{}  ·  {}  ·  {} profiles  ·  {}  ·  {}m  ·  {}",
                subscription.name,
                subscription_format_label(subscription.format),
                subscription.profile_count,
                if subscription.enabled {
                    "Active"
                } else {
                    "Paused"
                },
                subscription.auto_update_minutes,
                subscription.url,
            )));
        }
        let selected = self
            .ivars()
            .subscription_selected
            .get()
            .min(subscriptions.len().saturating_sub(1));
        if subscriptions.is_empty() {
            popup.addItemWithTitle(&NSString::from_str("No subscriptions"));
        } else {
            popup.selectItemAtIndex(isize::try_from(selected).unwrap_or(0));
        }
        let enabled = subscriptions.iter().filter(|item| item.enabled).count();
        self.ivars()
            .subscription_count
            .setStringValue(&NSString::from_str(&format!(
                "{} subscription(s) · {} active · {} paused",
                subscriptions.len(),
                enabled,
                subscriptions.len().saturating_sub(enabled),
            )));
        let selected_enabled = subscriptions.get(selected).is_none_or(|item| item.enabled);
        self.ivars()
            .toggle_sub
            .setTitle(&NSString::from_str(if selected_enabled {
                "Pause"
            } else {
                "Resume"
            }));
    }

    fn rebuild_routing(&self) {
        let rules = self.ivars().settings.borrow().routing.clone();
        let popup = &self.ivars().routing_popup;
        popup.removeAllItems();
        for rule in &rules {
            popup.addItemWithTitle(&NSString::from_str(&format!(
                "{} {} → {}{}",
                route_kind_label(rule.kind),
                rule.value,
                route_action_label(rule.action),
                if rule.enabled { "" } else { " (off)" }
            )));
        }
        if rules.is_empty() {
            popup.addItemWithTitle(&NSString::from_str("No routing rules"));
        } else {
            let selected = self
                .ivars()
                .routing_selected
                .get()
                .min(rules.len().saturating_sub(1));
            popup.selectItemAtIndex(isize::try_from(selected).unwrap_or(0));
        }
        self.ivars()
            .routing_summary
            .setStringValue(&NSString::from_str(&format!(
                "{} rule(s) · {} enabled",
                rules.len(),
                rules.iter().filter(|rule| rule.enabled).count()
            )));
    }

    fn rebuild_popup(&self) {
        let profiles = self.ivars().profiles.borrow();
        let settings = self.ivars().settings.borrow();
        let query = self.ivars().profile_filter.borrow().to_lowercase();
        let visible: Vec<&Profile> = profiles
            .iter()
            .filter(|profile| {
                query.is_empty()
                    || profile.name.to_lowercase().contains(&query)
                    || profile.endpoint().to_lowercase().contains(&query)
                    || profile.protocol.label().to_lowercase().contains(&query)
            })
            .collect();
        *self.ivars().visible_profiles.borrow_mut() =
            visible.iter().map(|profile| profile.id).collect();
        let popup = &self.ivars().popup;
        popup.removeAllItems();
        for profile in &visible {
            let name = if profile.favorite {
                format!("★ {}", profile.name)
            } else {
                profile.name.clone()
            };
            let title = match profile.latency_ms {
                Some(ms) => format!("{name}  ·  {}", format_latency(Some(ms))),
                None => name,
            };
            popup.addItemWithTitle(&NSString::from_str(&title));
        }
        let selected = settings
            .selected_profile
            .and_then(|id| visible.iter().position(|profile| profile.id == id));
        if let Some(index) = selected {
            popup.selectItemAtIndex(isize::try_from(index).unwrap_or(0));
        } else if !visible.is_empty() {
            popup.selectItemAtIndex(0);
        }
        let favorite = selected
            .and_then(|index| visible.get(index))
            .is_some_and(|profile| profile.favorite);
        self.ivars().favorite.setState(if favorite {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
        let favorites = visible.iter().filter(|profile| profile.favorite).count();
        self.ivars()
            .profile_count
            .setStringValue(&NSString::from_str(&format!(
                "{} profile(s) · {} favorite(s) · {} shown",
                profiles.len(),
                favorites,
                visible.len(),
            )));
        let effective = selected.or(if visible.is_empty() { None } else { Some(0) });
        let details = effective.and_then(|index| visible.get(index)).map_or_else(
            || "No profile selected".to_owned(),
            |profile| {
                format!(
                    "{} · {} · {} · {}",
                    profile.endpoint(),
                    profile.protocol.label(),
                    format_latency(profile.latency_ms),
                    if profile.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    },
                )
            },
        );
        self.ivars()
            .profile_details
            .setStringValue(&NSString::from_str(&details));
    }

    fn selected_profile(&self) -> Option<Profile> {
        let index = usize::try_from(self.ivars().popup.indexOfSelectedItem()).ok()?;
        let id = *self.ivars().visible_profiles.borrow().get(index)?;
        self.ivars()
            .profiles
            .borrow()
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
    }
}

fn apply_theme(theme: Theme) {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let appearance = match theme {
        Theme::System => None,
        Theme::Light => NSAppearance::appearanceNamed(unsafe { NSAppearanceNameAqua }),
        Theme::Dark => NSAppearance::appearanceNamed(unsafe { NSAppearanceNameDarkAqua }),
    };
    NSApplication::sharedApplication(mtm).setAppearance(appearance.as_deref());
}

fn lane_kind_index(kind: LaneKind) -> isize {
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

fn lane_kind_from_index(index: isize) -> LaneKind {
    LaneKind::ALL
        .get(usize::try_from(index).unwrap_or(0))
        .copied()
        .unwrap_or_default()
}

fn lane_carrier_index(carrier: &str) -> isize {
    match carrier {
        "h2" => 1,
        "h1" => 2,
        "h3" => 3,
        _ => 0,
    }
}

fn lane_carrier_from_index(index: isize) -> String {
    ["auto", "h2", "h1", "h3"]
        .get(usize::try_from(index).unwrap_or(0).min(3))
        .unwrap_or(&"auto")
        .to_string()
}

fn lane_warp_mode_index(mode: &str) -> isize {
    match mode {
        "wireguard" => 1,
        "masque" => 2,
        "gool" => 3,
        "gool-classic" => 4,
        "mim" => 5,
        _ => 0,
    }
}

fn lane_warp_mode_from_index(index: isize) -> String {
    ["auto", "wireguard", "masque", "gool", "gool-classic", "mim"]
        .get(usize::try_from(index).unwrap_or(0).min(5))
        .unwrap_or(&"auto")
        .to_string()
}

fn lane_udp_index(via: &str) -> isize {
    match via {
        "direct" => 1,
        "block" => 2,
        "warp" => 3,
        "psiphon" => 4,
        "psiphon-cdn" => 5,
        _ => 0,
    }
}

fn lane_udp_from_index(index: isize) -> String {
    ["", "direct", "block", "warp", "psiphon", "psiphon-cdn"]
        .get(usize::try_from(index).unwrap_or(0).min(5))
        .unwrap_or(&"")
        .to_string()
}

fn language_index(language: Language) -> isize {
    Language::ALL
        .iter()
        .position(|candidate| *candidate == language)
        .map_or(0, |index| isize::try_from(index).unwrap_or(0))
}

fn dns_strategy_from_index(index: isize) -> &'static str {
    match index {
        1 => "UseIPv4",
        2 => "UseIPv6",
        3 => "UseSystem",
        _ => "UseIP",
    }
}

fn dns_strategy_index(value: &str) -> isize {
    match value {
        "UseIPv4" => 1,
        "UseIPv6" => 2,
        "UseSystem" => 3,
        _ => 0,
    }
}

fn tun_stack_from_index(index: isize) -> &'static str {
    match index {
        1 => "mixed",
        2 => "system",
        _ => "gvisor",
    }
}

fn tun_stack_index(value: &str) -> isize {
    match value {
        "mixed" => 1,
        "system" => 2,
        _ => 0,
    }
}

fn language_from_index(index: isize) -> Language {
    usize::try_from(index)
        .ok()
        .and_then(|index| Language::ALL.get(index).copied())
        .unwrap_or_default()
}

fn subscription_format_label(format: SubscriptionFormat) -> &'static str {
    match format {
        SubscriptionFormat::V2ray => "v2rayN",
        SubscriptionFormat::Clash => "Clash",
        SubscriptionFormat::SingBox => "sing-box",
        SubscriptionFormat::Xray => "xray",
    }
}

fn subscription_format_index(format: SubscriptionFormat) -> isize {
    match format {
        SubscriptionFormat::V2ray => 0,
        SubscriptionFormat::Clash => 1,
        SubscriptionFormat::SingBox => 2,
        SubscriptionFormat::Xray => 3,
    }
}

fn subscription_format_from_index(index: isize) -> SubscriptionFormat {
    match index {
        1 => SubscriptionFormat::Clash,
        2 => SubscriptionFormat::SingBox,
        3 => SubscriptionFormat::Xray,
        _ => SubscriptionFormat::V2ray,
    }
}

fn log_level_index(level: LogLevel) -> isize {
    match level {
        LogLevel::Error => 0,
        LogLevel::Warn => 1,
        LogLevel::Info => 2,
        LogLevel::Debug => 3,
        LogLevel::Trace => 4,
    }
}

fn log_level_from_index(index: isize) -> LogLevel {
    match index {
        0 => LogLevel::Error,
        1 => LogLevel::Warn,
        3 => LogLevel::Debug,
        4 => LogLevel::Trace,
        _ => LogLevel::Info,
    }
}

fn theme_index(theme: Theme) -> isize {
    match theme {
        Theme::System => 0,
        Theme::Light => 1,
        Theme::Dark => 2,
    }
}

fn theme_from_index(index: isize) -> Theme {
    match index {
        1 => Theme::Light,
        2 => Theme::Dark,
        _ => Theme::System,
    }
}

fn mode_index(mode: ProxyMode) -> isize {
    match mode {
        ProxyMode::System => 0,
        ProxyMode::Tun => 1,
        ProxyMode::Manual => 2,
    }
}

fn mode_from_index(index: isize) -> ProxyMode {
    match index {
        1 => ProxyMode::Tun,
        2 => ProxyMode::Manual,
        _ => ProxyMode::System,
    }
}

fn route_kind_label(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::Domain => "domain",
        RouteKind::DomainSuffix => "suffix",
        RouteKind::DomainKeyword => "keyword",
        RouteKind::DomainRegex => "regex",
        RouteKind::Ip => "ip",
        RouteKind::GeoIp => "geoip",
        RouteKind::Geosite => "geosite",
        RouteKind::Port => "port",
        RouteKind::Process => "process",
        RouteKind::Network => "network",
        RouteKind::SourceIp => "source ip",
        RouteKind::SourcePort => "source port",
        RouteKind::InboundTag => "inbound tag",
        RouteKind::Protocol => "protocol",
        RouteKind::User => "user",
    }
}

fn route_kind_index(kind: RouteKind) -> isize {
    match kind {
        RouteKind::Domain => 0,
        RouteKind::DomainSuffix => 1,
        RouteKind::DomainKeyword => 2,
        RouteKind::Ip => 3,
        RouteKind::GeoIp => 4,
        RouteKind::Geosite => 5,
        RouteKind::Port => 6,
        RouteKind::Process => 7,
        RouteKind::Network => 8,
        RouteKind::DomainRegex => 9,
        RouteKind::SourceIp => 10,
        RouteKind::SourcePort => 11,
        RouteKind::InboundTag => 12,
        RouteKind::Protocol => 13,
        RouteKind::User => 14,
    }
}

fn route_kind_from_index(index: isize) -> RouteKind {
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

fn protocol_index(protocol: Protocol) -> isize {
    PROTOCOLS
        .iter()
        .position(|candidate| *candidate == protocol)
        .map_or(0, |index| isize::try_from(index).unwrap_or(0))
}

fn protocol_at(index: isize) -> Protocol {
    usize::try_from(index)
        .ok()
        .and_then(|index| PROTOCOLS.get(index).copied())
        .unwrap_or(Protocol::Vless)
}

fn show_warning(mtm: MainThreadMarker, message: &str) {
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(message));
    alert.addButtonWithTitle(&NSString::from_str("OK"));
    alert.runModal();
}

fn option_checkbox(
    mtm: MainThreadMarker,
    title: &str,
    x: f64,
    y: f64,
    width: f64,
    on: bool,
) -> Retained<NSButton> {
    let checkbox = unsafe {
        NSButton::buttonWithTitle_target_action(&NSString::from_str(title), None, None, mtm)
    };
    checkbox.setButtonType(NSButtonType::Switch);
    checkbox.setFrame(rect(x, y, width, 24.0));
    checkbox.setState(if on {
        NSControlStateValueOn
    } else {
        NSControlStateValueOff
    });
    checkbox
}

#[allow(clippy::too_many_lines)]
fn sstp_options_dialog(
    mtm: MainThreadMarker,
    existing: Option<&ferrox_client::config::SstpForm>,
) -> Option<ferrox_client::config::SstpForm> {
    let defaults = existing.cloned().unwrap_or_default();
    let accessory = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 520.0));
    let ca_label = NSTextField::labelWithString(&NSString::from_str("CA certificate"), mtm);
    ca_label.setFrame(rect(0.0, 498.0, 140.0, 18.0));
    let ca_scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(0.0, 426.0, 600.0, 64.0));
    ca_scroll.setHasVerticalScroller(true);
    let ca_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 64.0));
    ca_view.setEditable(true);
    ca_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
    ca_view.setString(&NSString::from_str(&defaults.ca_cert));
    ca_scroll.setDocumentView(Some(&ca_view));
    let client_cert_label =
        NSTextField::labelWithString(&NSString::from_str("Client certificate"), mtm);
    client_cert_label.setFrame(rect(0.0, 398.0, 160.0, 18.0));
    let client_cert_scroll =
        NSScrollView::initWithFrame(mtm.alloc(), rect(0.0, 342.0, 600.0, 48.0));
    client_cert_scroll.setHasVerticalScroller(true);
    let client_cert_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 48.0));
    client_cert_view.setEditable(true);
    client_cert_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
    client_cert_view.setString(&NSString::from_str(&defaults.client_cert));
    client_cert_scroll.setDocumentView(Some(&client_cert_view));
    let client_key_label = NSTextField::labelWithString(&NSString::from_str("Client key"), mtm);
    client_key_label.setFrame(rect(0.0, 318.0, 160.0, 18.0));
    let client_key_scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(0.0, 262.0, 600.0, 48.0));
    client_key_scroll.setHasVerticalScroller(true);
    let client_key_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 48.0));
    client_key_view.setEditable(true);
    client_key_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
    client_key_view.setString(&NSString::from_str(&defaults.client_key));
    client_key_scroll.setDocumentView(Some(&client_key_view));
    let cert_pins_label =
        NSTextField::labelWithString(&NSString::from_str("Certificate SHA-256 pins"), mtm);
    cert_pins_label.setFrame(rect(0.0, 230.0, 160.0, 18.0));
    let cert_pins = NSTextField::textFieldWithString(&NSString::from_str(&defaults.cert_pins), mtm);
    cert_pins.setFrame(rect(170.0, 224.0, 430.0, 26.0));
    let spki_pins_label =
        NSTextField::labelWithString(&NSString::from_str("SPKI SHA-256 pins"), mtm);
    spki_pins_label.setFrame(rect(0.0, 194.0, 160.0, 18.0));
    let spki_pins = NSTextField::textFieldWithString(&NSString::from_str(&defaults.spki_pins), mtm);
    spki_pins.setFrame(rect(170.0, 188.0, 430.0, 26.0));
    let mtu_label = NSTextField::labelWithString(&NSString::from_str("MTU"), mtm);
    mtu_label.setFrame(rect(0.0, 152.0, 60.0, 18.0));
    let mtu = NSTextField::textFieldWithString(&NSString::from_str(&defaults.mtu.to_string()), mtm);
    mtu.setFrame(rect(70.0, 146.0, 110.0, 26.0));
    let alpn_label = NSTextField::labelWithString(&NSString::from_str("ALPN"), mtm);
    alpn_label.setFrame(rect(220.0, 152.0, 60.0, 18.0));
    let alpn = NSTextField::textFieldWithString(&NSString::from_str(&defaults.alpn), mtm);
    alpn.setFrame(rect(290.0, 146.0, 310.0, 26.0));
    let mppe = option_checkbox(mtm, "MPPE", 0.0, 88.0, 140.0, defaults.mppe);
    let insecure = option_checkbox(
        mtm,
        "Allow insecure TLS",
        150.0,
        88.0,
        190.0,
        defaults.insecure,
    );
    let disable_sni = option_checkbox(mtm, "Disable SNI", 350.0, 88.0, 150.0, defaults.disable_sni);
    for view in [
        &ca_label as &NSView,
        &ca_scroll,
        &client_cert_label,
        &client_cert_scroll,
        &client_key_label,
        &client_key_scroll,
        &cert_pins_label,
        &cert_pins,
        &spki_pins_label,
        &spki_pins,
        &mtu_label,
        &mtu,
        &alpn_label,
        &alpn,
        &mppe,
        &insecure,
        &disable_sni,
    ] {
        accessory.addSubview(view);
    }
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("SSTP client options"));
    alert.setAccessoryView(Some(&accessory));
    alert.addButtonWithTitle(&NSString::from_str("Save"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return None;
    }
    Some(ferrox_client::config::SstpForm {
        mtu: mtu.stringValue().to_string().parse().unwrap_or(0),
        mppe: mppe.state() == NSControlStateValueOn,
        insecure: insecure.state() == NSControlStateValueOn,
        disable_sni: disable_sni.state() == NSControlStateValueOn,
        ca_cert: ca_view.string().to_string().trim().to_owned(),
        client_cert: client_cert_view.string().to_string().trim().to_owned(),
        client_key: client_key_view.string().to_string().trim().to_owned(),
        cert_pins: cert_pins.stringValue().to_string().trim().to_owned(),
        spki_pins: spki_pins.stringValue().to_string().trim().to_owned(),
        alpn: alpn.stringValue().to_string().trim().to_owned(),
        ..defaults
    })
}

#[allow(clippy::too_many_lines)]
fn ikev2_options_dialog(
    mtm: MainThreadMarker,
    existing: Option<&ferrox_client::config::Ikev2Form>,
) -> Option<ferrox_client::config::Ikev2Form> {
    let defaults = existing.cloned().unwrap_or_default();
    let accessory = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 490.0));
    let psk_label = NSTextField::labelWithString(
        &NSString::from_str("Pre-shared key (or use username:password above for EAP-MSCHAPv2)"),
        mtm,
    );
    psk_label.setFrame(rect(0.0, 462.0, 600.0, 18.0));
    let psk = NSTextField::textFieldWithString(&NSString::from_str(&defaults.pre_shared_key), mtm);
    psk.setFrame(rect(0.0, 430.0, 600.0, 26.0));
    let local_label = NSTextField::labelWithString(&NSString::from_str("Local ID"), mtm);
    local_label.setFrame(rect(0.0, 396.0, 90.0, 18.0));
    let local_id = NSTextField::textFieldWithString(&NSString::from_str(&defaults.local_id), mtm);
    local_id.setFrame(rect(100.0, 390.0, 500.0, 26.0));
    let remote_label = NSTextField::labelWithString(&NSString::from_str("Remote ID"), mtm);
    remote_label.setFrame(rect(0.0, 358.0, 90.0, 18.0));
    let remote_id = NSTextField::textFieldWithString(&NSString::from_str(&defaults.remote_id), mtm);
    remote_id.setFrame(rect(100.0, 352.0, 500.0, 26.0));
    let ca_label = NSTextField::labelWithString(&NSString::from_str("Server CA certificate"), mtm);
    ca_label.setFrame(rect(0.0, 320.0, 180.0, 18.0));
    let ca_scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(0.0, 244.0, 600.0, 68.0));
    ca_scroll.setHasVerticalScroller(true);
    let ca_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 68.0));
    ca_view.setEditable(true);
    ca_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
    ca_view.setString(&NSString::from_str(&defaults.ca_cert));
    ca_scroll.setDocumentView(Some(&ca_view));
    let cert_label = NSTextField::labelWithString(&NSString::from_str("Client certificate"), mtm);
    cert_label.setFrame(rect(0.0, 216.0, 160.0, 18.0));
    let cert_scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(0.0, 150.0, 600.0, 60.0));
    cert_scroll.setHasVerticalScroller(true);
    let cert_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 60.0));
    cert_view.setEditable(true);
    cert_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
    cert_view.setString(&NSString::from_str(&defaults.client_cert));
    cert_scroll.setDocumentView(Some(&cert_view));
    let key_label = NSTextField::labelWithString(&NSString::from_str("Client private key"), mtm);
    key_label.setFrame(rect(0.0, 122.0, 160.0, 18.0));
    let key_scroll = NSScrollView::initWithFrame(mtm.alloc(), rect(0.0, 56.0, 600.0, 60.0));
    key_scroll.setHasVerticalScroller(true);
    let key_view = NSTextView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 60.0));
    key_view.setEditable(true);
    key_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
    key_view.setString(&NSString::from_str(&defaults.client_key));
    key_scroll.setDocumentView(Some(&key_view));
    for view in [
        &psk_label as &NSView,
        &psk,
        &local_label,
        &local_id,
        &remote_label,
        &remote_id,
        &ca_label,
        &ca_scroll,
        &cert_label,
        &cert_scroll,
        &key_label,
        &key_scroll,
    ] {
        accessory.addSubview(view);
    }
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("IKEv2 client options"));
    alert.setInformativeText(&NSString::from_str(
        "Use one credential: a PSK, username:password for EAP-MSCHAPv2, or a client certificate and key.",
    ));
    alert.setAccessoryView(Some(&accessory));
    alert.addButtonWithTitle(&NSString::from_str("Save"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return None;
    }
    let form = ferrox_client::config::Ikev2Form {
        pre_shared_key: psk.stringValue().to_string().trim().to_owned(),
        local_id: local_id.stringValue().to_string().trim().to_owned(),
        remote_id: remote_id.stringValue().to_string().trim().to_owned(),
        ca_cert: ca_view.string().to_string().trim().to_owned(),
        client_cert: cert_view.string().to_string().trim().to_owned(),
        client_key: key_view.string().to_string().trim().to_owned(),
        ..defaults
    };
    let has_user = !form.username.is_empty() || !form.password.is_empty();
    let has_cert = !form.client_cert.is_empty() || !form.client_key.is_empty();
    if !form.pre_shared_key.is_empty() && (has_user || has_cert) {
        show_warning(
            mtm,
            "IKEv2 uses one credential: a PSK, username:password (EAP), or a client certificate and key",
        );
        return None;
    }
    if form.pre_shared_key.is_empty()
        && !((!form.username.is_empty() && !form.password.is_empty())
            || (!form.client_cert.is_empty() && !form.client_key.is_empty()))
    {
        show_warning(
            mtm,
            "IKEv2 needs a PSK, username:password (EAP-MSCHAPv2), or a client certificate and key",
        );
        return None;
    }
    if has_cert && (form.client_cert.is_empty() || form.client_key.is_empty()) {
        show_warning(
            mtm,
            "IKEv2 client certificate authentication needs both the certificate and the key",
        );
        return None;
    }
    if !form.pre_shared_key.is_empty() {
        return Some(ferrox_client::config::Ikev2Form {
            username: String::new(),
            password: String::new(),
            ..form
        });
    }
    Some(form)
}

fn slipstream_options_dialog(
    mtm: MainThreadMarker,
    existing: Option<&ferrox_client::config::SlipstreamForm>,
) -> Option<ferrox_client::config::SlipstreamForm> {
    let defaults = existing
        .cloned()
        .unwrap_or_else(|| ferrox_client::config::SlipstreamForm {
            multipath: true,
            zero_rtt: true,
            per_stream_destinations: true,
            ..ferrox_client::config::SlipstreamForm::default()
        });
    let accessory = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 600.0, 230.0));
    let source_label = NSTextField::labelWithString(&NSString::from_str("Source port"), mtm);
    source_label.setFrame(rect(0.0, 194.0, 90.0, 18.0));
    let source_port = NSTextField::textFieldWithString(
        &NSString::from_str(&defaults.source_port.to_string()),
        mtm,
    );
    source_port.setFrame(rect(100.0, 188.0, 120.0, 26.0));
    let multipath = option_checkbox(mtm, "Multipath", 0.0, 142.0, 160.0, defaults.multipath);
    let zero_rtt = option_checkbox(mtm, "0-RTT", 180.0, 142.0, 140.0, defaults.zero_rtt);
    let per_stream = option_checkbox(
        mtm,
        "Per-stream destinations",
        340.0,
        142.0,
        230.0,
        defaults.per_stream_destinations,
    );
    let batch = option_checkbox(mtm, "Batch responses", 0.0, 100.0, 200.0, defaults.batch);
    let tcp_batch = option_checkbox(
        mtm,
        "Adaptive TCP batch",
        220.0,
        100.0,
        220.0,
        defaults.tcp_batch,
    );
    for view in [
        &source_label as &NSView,
        &source_port,
        &multipath,
        &zero_rtt,
        &per_stream,
        &batch,
        &tcp_batch,
    ] {
        accessory.addSubview(view);
    }
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("SlipStream options"));
    alert.setAccessoryView(Some(&accessory));
    alert.addButtonWithTitle(&NSString::from_str("Save"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return None;
    }
    Some(ferrox_client::config::SlipstreamForm {
        source_port: source_port.stringValue().to_string().parse().unwrap_or(0),
        multipath: multipath.state() == NSControlStateValueOn,
        zero_rtt: zero_rtt.state() == NSControlStateValueOn,
        per_stream_destinations: per_stream.state() == NSControlStateValueOn,
        batch: batch.state() == NSControlStateValueOn,
        tcp_batch: tcp_batch.state() == NSControlStateValueOn,
        ..defaults
    })
}

fn route_action_label(action: RouteAction) -> &'static str {
    match action {
        RouteAction::Proxy => "proxy",
        RouteAction::Direct => "direct",
        RouteAction::Block => "block",
    }
}

fn route_action_from_index(index: isize) -> RouteAction {
    match index {
        1 => RouteAction::Direct,
        2 => RouteAction::Block,
        _ => RouteAction::Proxy,
    }
}

fn format_log(entry: &LogEntry) -> String {
    format!(
        "[{}] {}: {}",
        entry.level.label(),
        entry.source,
        entry.message
    )
}

fn sparkline(label: &str, values: &VecDeque<u64>) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let peak = values.iter().copied().max().unwrap_or(0).max(1);
    let mut line = String::with_capacity(values.len() + label.len() + 1);
    line.push_str(label);
    line.push(' ');
    for value in values {
        let index = usize::try_from(value * 7 / peak).unwrap_or(0).min(7);
        line.push(BARS[index]);
    }
    line
}

fn log_rank(line: &str) -> usize {
    if line.starts_with("[error]") {
        4
    } else if line.starts_with("[warn]") {
        3
    } else if line.starts_with("[info]") {
        2
    } else {
        usize::from(line.starts_with("[debug]"))
    }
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

fn split_list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

enum FoxyPrompt {
    Account(FoxyAccount),
    Text(String),
}

fn prompt_foxy_account() -> Option<FoxyPrompt> {
    let mtm = MainThreadMarker::new()?;
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("Use Foxy"));
    alert.setInformativeText(&NSString::from_str(
        "Enter the account once, or paste a foxy:// link / Foxy config. The client saves it privately and connects immediately.",
    ));
    let view = NSView::initWithFrame(mtm.alloc(), rect(0.0, 0.0, 360.0, 96.0));
    let email = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
    email.setFrame(rect(0.0, 66.0, 360.0, 26.0));
    email.setPlaceholderString(Some(&NSString::from_str("you@example.com")));
    let password = NSSecureTextField::initWithFrame(mtm.alloc(), rect(0.0, 32.0, 360.0, 26.0));
    password.setPlaceholderString(Some(&NSString::from_str("password")));
    let text = NSTextField::textFieldWithString(&NSString::from_str(""), mtm);
    text.setFrame(rect(0.0, 0.0, 360.0, 26.0));
    text.setPlaceholderString(Some(&NSString::from_str(
        "link or config (optional; wins over the fields)",
    )));
    view.addSubview(&email);
    view.addSubview(&password);
    view.addSubview(&text);
    alert.setAccessoryView(Some(&view));
    alert.addButtonWithTitle(&NSString::from_str("Connect"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    if alert.runModal() != NSAlertFirstButtonReturn {
        return None;
    }
    let text = text.stringValue().to_string();
    if !text.trim().is_empty() {
        return Some(FoxyPrompt::Text(text));
    }
    let email = email.stringValue().to_string();
    let password = password.stringValue().to_string();
    if email.trim().is_empty() || password.is_empty() {
        return None;
    }
    Some(FoxyPrompt::Account(FoxyAccount { email, password }))
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(width, height))
}

fn stretch_width(view: &NSView) {
    view.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
}

fn stretch_height(view: &NSView) {
    view.setAutoresizingMask(NSAutoresizingMaskOptions::ViewHeightSizable);
}

fn anchor_right(view: &NSView) {
    view.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinXMargin);
}

fn fill(view: &NSView) {
    view.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
}

fn card(mtm: MainThreadMarker, frame: NSRect) -> Retained<NSBox> {
    let card = NSBox::initWithFrame(mtm.alloc(), frame);
    card.setBoxType(NSBoxType::Custom);
    card.setTitlePosition(NSTitlePosition::NoTitle);
    card.setBorderWidth(1.0);
    card.setCornerRadius(16.0);
    card.setFillColor(&NSColor::controlBackgroundColor());
    card.setBorderColor(&NSColor::separatorColor());
    card
}

fn style_primary(button: &NSButton, color: &NSColor) {
    button.setBordered(false);
    button.setWantsLayer(true);
    button.setFont(Some(&NSFont::boldSystemFontOfSize(13.0)));
    button.setContentTintColor(Some(&NSColor::whiteColor()));
    if let Some(layer) = button.layer() {
        let cg = color.CGColor();
        layer.setBackgroundColor(Some(&cg));
        layer.setCornerRadius(8.0);
    }
}

fn install_tray(controller: &Controller, mtm: MainThreadMarker) {
    let menu = NSMenu::new(mtm);
    let entries = [
        (
            "Show Ferrox",
            sel!(showWindow:),
            "0",
            NSEventModifierFlags::Command,
        ),
        (
            "Connect / Disconnect",
            sel!(connect:),
            "d",
            NSEventModifierFlags::Command | NSEventModifierFlags::Shift,
        ),
    ];
    for (title, action, key, flags) in entries {
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str(title),
                Some(action),
                &NSString::from_str(key),
            )
        };
        unsafe { item.setTarget(Some(controller)) };
        item.setKeyEquivalentModifierMask(flags);
        menu.addItem(&item);
    }
    menu.addItem(&NSMenuItem::separatorItem(mtm));
    let quit = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            mtm.alloc(),
            &NSString::from_str("Quit Ferrox"),
            Some(sel!(terminate:)),
            &NSString::from_str("q"),
        )
    };
    menu.addItem(&quit);
    controller.ivars().status_item.setMenu(Some(&menu));
}

fn install_menu(app: &NSApplication, controller: &Controller, mtm: MainThreadMarker) {
    let main = NSMenu::new(mtm);
    let app_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            mtm.alloc(),
            &NSString::from_str("Ferrox"),
            None,
            &NSString::from_str(""),
        )
    };
    let app_menu = NSMenu::new(mtm);
    app_item.setSubmenu(Some(&app_menu));
    main.addItem(&app_item);

    let about = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            mtm.alloc(),
            &NSString::from_str("About Ferrox"),
            Some(sel!(orderFrontStandardAboutPanel:)),
            &NSString::from_str(""),
        )
    };
    app_menu.addItem(&about);
    app_menu.addItem(&NSMenuItem::separatorItem(mtm));
    let quit = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            mtm.alloc(),
            &NSString::from_str("Quit Ferrox"),
            Some(sel!(terminate:)),
            &NSString::from_str("q"),
        )
    };
    app_menu.addItem(&quit);

    let view_item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            mtm.alloc(),
            &NSString::from_str("View"),
            None,
            &NSString::from_str(""),
        )
    };
    let view_menu = NSMenu::new(mtm);
    view_item.setSubmenu(Some(&view_menu));
    main.addItem(&view_item);

    for (title, action, key, flags) in page_menu_entries() {
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str(title),
                Some(action),
                &NSString::from_str(key),
            )
        };
        unsafe { item.setTarget(Some(controller)) };
        item.setKeyEquivalentModifierMask(flags);
        view_menu.addItem(&item);
    }
    app.setMainMenu(Some(&main));
}

type MenuEntry = (
    &'static str,
    objc2::runtime::Sel,
    &'static str,
    NSEventModifierFlags,
);

fn page_menu_entries() -> Vec<MenuEntry> {
    vec![
        (
            "Show Ferrox",
            sel!(showWindow:),
            "0",
            NSEventModifierFlags::Command,
        ),
        (
            "Connect / Disconnect",
            sel!(connect:),
            "d",
            NSEventModifierFlags::Command | NSEventModifierFlags::Shift,
        ),
        ("Home", sel!(showHome:), "1", NSEventModifierFlags::Command),
        (
            "Profiles",
            sel!(showProfiles:),
            "2",
            NSEventModifierFlags::Command,
        ),
        (
            "Subscriptions",
            sel!(showSubscriptions:),
            "3",
            NSEventModifierFlags::Command,
        ),
        (
            "Traffic",
            sel!(showTraffic:),
            "4",
            NSEventModifierFlags::Command,
        ),
        (
            "Routing",
            sel!(showRouting:),
            "5",
            NSEventModifierFlags::Command,
        ),
        ("DNS", sel!(showDns:), "6", NSEventModifierFlags::Command),
        (
            "Settings",
            sel!(showSettings:),
            "7",
            NSEventModifierFlags::Command,
        ),
        ("Logs", sel!(showLogs:), "8", NSEventModifierFlags::Command),
    ]
}

struct LauncherIvars {
    client: RefCell<Option<ferrox_client::Client>>,
    inbox: Arc<Mutex<VecDeque<Event>>>,
    window: Retained<NSWindow>,
    content: Retained<NSView>,
    loading: Retained<NSTextField>,
    controller: RefCell<Option<Retained<Controller>>>,
    worker: RefCell<Option<JoinHandle<()>>>,
}

define_class!(
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = LauncherIvars]
    struct Launcher;

    unsafe impl NSObjectProtocol for Launcher {}

    impl Launcher {
        #[unsafe(method(build:))]
        fn build(&self, _sender: *mut AnyObject) {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let client_started = Instant::now();
            let mut client = match ferrox_client::Client::start() {
                Ok(client) => client,
                Err(error) => {
                    let message = format!("Cannot start the service: {error}");
                    self.ivars()
                        .loading
                        .setStringValue(&NSString::from_str(&message));
                    return;
                }
            };
            let events = client.take_events();
            let handle = client.handle().clone();
            self.ivars().client.replace(Some(client));
            eprintln!(
                "ferrox-gui-native client in {} ms",
                client_started.elapsed().as_millis()
            );
            let Some(events) = events else {
                let message = "The service has no event stream";
                self.ivars()
                    .loading
                    .setStringValue(&NSString::from_str(message));
                return;
            };
            let controller_started = Instant::now();
            let wake = Arc::new(AtomicBool::new(false));
            let controller = Controller::new(
                mtm,
                handle,
                Arc::clone(&self.ivars().inbox),
                Arc::clone(&wake),
                &self.ivars().content,
                &self.ivars().window,
            );
            eprintln!(
                "ferrox-gui-native controller in {} ms",
                controller_started.elapsed().as_millis()
            );
            let app = NSApplication::sharedApplication(mtm);
            install_menu(&app, &controller, mtm);
            install_tray(&controller, mtm);
            let target = MainThreadTarget(Retained::as_ptr(&controller) as usize);
            self.ivars().controller.replace(Some(controller));
            let inbox = Arc::clone(&self.ivars().inbox);
            match std::thread::Builder::new()
                .name("ferrox-native-events".to_owned())
                .spawn(move || {
                    while let Ok(event) = events.recv() {
                        inbox.lock().unwrap().push_back(event);
                        if !wake.swap(true, Ordering::AcqRel) {
                            unsafe {
                                let controller = &*(target.0 as *const NSObject);
                                controller.performSelectorOnMainThread_withObject_waitUntilDone(
                                    sel!(tick:),
                                    None,
                                    false,
                                );
                            }
                        }
                    }
                }) {
                Ok(worker) => {
                    self.ivars().worker.replace(Some(worker));
                }
                Err(error) => eprintln!("cannot start the event thread: {error}"),
            }
            self.ivars().loading.removeFromSuperview();
            self.ivars().window.makeKeyAndOrderFront(None);
        }
    }
);

impl Launcher {
    fn new(
        mtm: MainThreadMarker,
        inbox: Arc<Mutex<VecDeque<Event>>>,
        window: Retained<NSWindow>,
        content: Retained<NSView>,
        loading: Retained<NSTextField>,
    ) -> Retained<Self> {
        let ivars = LauncherIvars {
            client: RefCell::new(None),
            inbox,
            window,
            content,
            loading,
            controller: RefCell::new(None),
            worker: RefCell::new(None),
        };
        let this = Self::alloc(mtm).set_ivars(ivars);
        let launcher: Retained<Self> = unsafe { msg_send![super(this), init] };
        launcher
    }
}

pub fn run() {
    let Some(mtm) = MainThreadMarker::new() else {
        eprintln!("the native frontend must start on the main thread");
        return;
    };
    let started = Instant::now();
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
    let geometry = ferrox_client::storage::Store::load().map_or_else(
        |_| ferrox_client::model::WindowState::default(),
        |store| store.settings.window,
    );
    let width = if geometry.width >= 480.0 {
        f64::from(geometry.width)
    } else {
        1120.0
    };
    let height = if geometry.height >= 360.0 {
        f64::from(geometry.height)
    } else {
        680.0
    };

    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            rect(100.0, 100.0, width, height),
            NSWindowStyleMask::Titled
                | NSWindowStyleMask::Closable
                | NSWindowStyleMask::Miniaturizable
                | NSWindowStyleMask::Resizable,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    window.setContentMinSize(NSSize::new(1120.0, 680.0));
    window.setContentMaxSize(NSSize::new(1600.0, 1200.0));
    window.setTitle(&NSString::from_str("Ferrox VPN"));
    let Some(content) = window.contentView() else {
        eprintln!("the window has no content view");
        return;
    };
    let loading = NSTextField::labelWithString(&NSString::from_str("Loading…"), mtm);
    loading.setFrame(rect(0.0, 320.0, 1000.0, 24.0));
    loading.setAlignment(NSTextAlignment::Center);
    loading.setFont(Some(&NSFont::systemFontOfSize(14.0)));
    loading.setTextColor(Some(&NSColor::secondaryLabelColor()));
    content.addSubview(&loading);

    let inbox = Arc::new(Mutex::new(VecDeque::new()));
    let launcher = Launcher::new(mtm, inbox, window.clone(), content.clone(), loading);
    let _timer = unsafe {
        NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
            0.05,
            &launcher,
            sel!(build:),
            None,
            false,
        )
    };

    if geometry.maximized {
        window.zoom(None);
    }
    window.center();
    window.makeKeyAndOrderFront(None);
    app.activate();
    eprintln!("ferrox-gui-native ready");
    eprintln!(
        "ferrox-gui-native ready in {} ms",
        started.elapsed().as_millis()
    );
    app.run();
    if let Some(client) = launcher.ivars().client.borrow_mut().take() {
        let size = window
            .contentView()
            .map_or(NSSize::new(width, height), |view| view.frame().size);
        client.handle().post(Command::SetWindow {
            width: size.width as f32,
            height: size.height as f32,
            maximized: window.isZoomed(),
        });
        client.shutdown();
    }
    if let Some(worker) = launcher.ivars().worker.borrow_mut().take() {
        let _ = worker.join();
    }
}
