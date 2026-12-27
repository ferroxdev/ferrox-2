use std::any::Any;
use std::sync::Arc;
use std::time::Instant;

use super::types::RttEstimator;

#[derive(Clone, Copy, Debug, Default)]
pub struct ControllerMetrics {
    pub congestion_window: u64,
    pub ssthresh: Option<u64>,
    pub pacing_rate: Option<u64>,
    pub bandwidth_estimate: Option<u64>,
}

pub trait Controller: Send + Sync {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {}
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
    ) {
    }
    fn on_end_acks(
        &mut self,
        _now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
    }
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _is_ecn: bool,
        _lost_bytes: u64,
    );
    fn on_spurious_congestion_event(&mut self) {}
    fn on_mtu_update(&mut self, _new_mtu: u16);
    fn window(&self) -> u64;
    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
            bandwidth_estimate: None,
        }
    }
    fn clone_box(&self) -> Box<dyn Controller>;
    fn initial_window(&self) -> u64;
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

pub trait ControllerFactory: Send + Sync {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

const INITIAL_WINDOW: u64 = 10 * 1200;
const MINIMUM_WINDOW: u64 = 2 * 1200;

#[derive(Clone)]
struct BasicController {
    window: u64,
    initial_window: u64,
    ssthresh: Option<u64>,
    mtu: u16,
    congestion_events: u64,
}

impl BasicController {
    fn new(_now: Instant, mtu: u16) -> Self {
        let window = INITIAL_WINDOW.max(u64::from(mtu) * 10);
        Self {
            window,
            initial_window: window,
            ssthresh: None,
            mtu,
            congestion_events: 0,
        }
    }

    fn multiply(&mut self, factor_num: u64, factor_den: u64) {
        let floor = MINIMUM_WINDOW.max(u64::from(self.mtu) * 2);
        let reduced = (self.window.saturating_mul(factor_num) / factor_den).max(floor);
        self.window = reduced;
        self.ssthresh = Some(reduced);
    }
}

impl Controller for BasicController {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
    ) {
        if self.ssthresh.is_none_or(|ssthresh| self.window < ssthresh) {
            self.window = self.window.saturating_add(bytes.min(u64::from(self.mtu)));
        } else {
            let increment = (u64::from(self.mtu) * bytes) / self.window.max(1);
            self.window = self.window.saturating_add(increment.max(1));
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        _is_ecn: bool,
        _lost_bytes: u64,
    ) {
        self.congestion_events += 1;
        if is_persistent_congestion {
            self.ssthresh = Some(u64::from(self.mtu) * 2);
            self.window = u64::from(self.mtu) * 2;
        } else {
            self.multiply(1, 2);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn initial_window(&self) -> u64 {
        self.initial_window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window,
            ssthresh: self.ssthresh,
            pacing_rate: None,
            bandwidth_estimate: None,
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CubicConfig;

impl ControllerFactory for CubicConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BasicController::new(now, current_mtu))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NewRenoConfig;

impl ControllerFactory for NewRenoConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BasicController::new(now, current_mtu))
    }
}
