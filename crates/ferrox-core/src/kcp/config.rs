use super::hop::HopSpec;
use super::mask::Mask;
use super::noise::NoiseStage;
use super::segment::DATA_SEGMENT_OVERHEAD;
use std::sync::Arc;

/// The sessions one listener admits before it drops a new conversation.
pub const DEFAULT_MAX_SESSIONS: usize = 256;

#[derive(Debug, Clone)]
pub struct Config {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub cwnd_multiplier: u32,
    pub max_sending_window: u32,
    /// The mkcp legacy mask stacked under the framing, empty for raw KCP.
    pub mask: Mask,
    /// The finalmask noise wrappers above the byte masks, outermost first.
    pub noise: Option<Arc<NoiseStage>>,
    /// The source-address allow/deny lists applied to received datagrams.
    pub filters: Vec<crate::finalmask::SourceFilter>,
    /// The `udphop` schedule a client dial moves its socket and/or destination
    /// on, or `None` for one fixed flow.
    pub hop: Option<HopSpec>,
    /// The `xicmp` carrier a dial or listener rides instead of a UDP socket.
    pub icmp: Option<Arc<crate::kcp::icmp::IcmpConfig>>,
    /// The `xdns` tunnel a dial or listener rides instead of a UDP socket.
    pub xdns: Option<Arc<super::xdns::XdnsConfig>>,
    /// The sessions one listener admits before it drops a new conversation.
    pub max_sessions: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti: 50,
            uplink_capacity: 5,
            downlink_capacity: 20,
            cwnd_multiplier: 1,
            max_sending_window: 2 * 1024 * 1024,
            mask: Mask::default(),
            noise: None,
            filters: Vec::new(),
            hop: None,
            icmp: None,
            xdns: None,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

impl PartialEq for Config {
    fn eq(&self, other: &Self) -> bool {
        self.mtu == other.mtu
            && self.tti == other.tti
            && self.uplink_capacity == other.uplink_capacity
            && self.downlink_capacity == other.downlink_capacity
            && self.cwnd_multiplier == other.cwnd_multiplier
            && self.max_sending_window == other.max_sending_window
            && self.mask == other.mask
            && self.filters == other.filters
            && self.hop == other.hop
            && self.max_sessions == other.max_sessions
            && match (&self.icmp, &other.icmp) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
            && match (&self.xdns, &other.xdns) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
            && match (&self.noise, &other.noise) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl Eq for Config {}

impl Config {
    /// Refuse an MTU that cannot carry one ACK number with the configured mask,
    /// one whose masked datagram exceeds the mask encoder's buffer, or one above
    /// the IPv4 UDP payload limit.
    ///
    /// # Errors
    ///
    /// The MTU is below the mask overhead plus one ACK, a masked MTU exceeds the
    /// encoder's 4096-byte buffer, or the MTU is above the family's UDP payload limit.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_for(false)
    }

    /// Validate against the payload limit of the socket's address family.
    ///
    /// # Errors
    ///
    /// Same as [`Config::validate`], with the IPv6 UDP payload limit when `ipv6` is true.
    pub fn validate_for(&self, ipv6: bool) -> Result<(), &'static str> {
        self.validate_shape()?;
        let limit = if ipv6 { 65_527 } else { 65_507 };
        if self.mtu > limit {
            return Err("kcp mtu exceeds the datagram limit");
        }
        Ok(())
    }

    /// Validate the parts that do not depend on the socket's address family.
    ///
    /// # Errors
    ///
    /// The MTU is below the mask overhead plus one ACK, or a masked MTU exceeds
    /// the mask encoder's 4096-byte buffer.
    pub fn validate_shape(&self) -> Result<(), &'static str> {
        let minimum = 21u32.saturating_add(self.mask_overhead());
        if self.mtu < minimum {
            return Err("kcp mtu cannot carry one ack");
        }
        if !self.mask.is_empty() && self.mtu > 4096 {
            return Err("kcp masked mtu exceeds the mask buffer");
        }
        Ok(())
    }

    #[must_use]
    pub fn sending_in_flight_size(&self) -> u32 {
        let size = self.uplink_capacity.wrapping_mul(1024 * 1024)
            / self.mtu.max(1)
            / (1000 / self.tti.max(1)).max(1);
        size.max(8)
    }

    #[must_use]
    pub fn sending_buffer_size(&self) -> u32 {
        self.max_sending_window / self.mtu.max(1)
    }

    #[must_use]
    pub fn receiving_in_flight_size(&self) -> u32 {
        let size = self.downlink_capacity.wrapping_mul(1024 * 1024)
            / self.mtu.max(1)
            / (1000 / self.tti.max(1)).max(1);
        size.max(8)
    }

    fn mask_overhead(&self) -> u32 {
        u32::try_from(self.mask.overhead()).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn payload_size(&self) -> u32 {
        self.mtu
            .saturating_sub(DATA_SEGMENT_OVERHEAD.saturating_add(self.mask_overhead()))
    }

    #[must_use]
    pub fn ack_limit(&self) -> usize {
        (self
            .mtu
            .saturating_sub(17u32.saturating_add(self.mask_overhead()))
            / 4) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upstream_defaults_are_these() {
        let c = Config::default();
        assert_eq!(c.mtu, 1350);
        assert_eq!(c.tti, 50);
        assert_eq!(c.uplink_capacity, 5);
        assert_eq!(c.downlink_capacity, 20);
        assert_eq!(c.cwnd_multiplier, 1);
        assert_eq!(c.max_sending_window, 2 * 1024 * 1024);
        assert_eq!(c.max_sessions, DEFAULT_MAX_SESSIONS);
    }

    #[test]
    fn derived_sizes_match_the_formula() {
        let c = Config::default();
        assert_eq!(c.sending_in_flight_size(), 194);
        assert_eq!(c.sending_buffer_size(), 1553);
        assert_eq!(c.receiving_in_flight_size(), 776);
        assert_eq!(c.payload_size(), 1350 - 18);
        assert_eq!(c.ack_limit(), ((1350 - 17) / 4) as usize);
    }

    #[test]
    fn the_mask_overhead_is_inside_the_mtu() {
        let mask = Mask::from_spec(&[super::super::mask::Spec::Aes {
            password: "mask".to_owned(),
        }])
        .expect("mask builds");
        let c = Config {
            mask: mask.clone(),
            ..Config::default()
        };
        assert_eq!(c.payload_size(), 1350 - 18 - mask.overhead() as u32);
        assert!(c.payload_size() + 18 + mask.overhead() as u32 <= c.mtu);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn the_mtu_must_carry_one_ack_and_fit_the_datagram_limit() {
        assert!(Config::default().validate().is_ok());
        assert!(
            Config {
                mtu: 20,
                ..Config::default()
            }
            .validate()
            .is_err(),
            "an unmasked MTU below 21 cannot carry a one-number ACK"
        );
        assert!(
            Config {
                mtu: 21,
                ..Config::default()
            }
            .validate()
            .is_ok(),
            "21 remains valid for an unmasked session"
        );
        let mask = Mask::from_spec(&[super::super::mask::Spec::Aes {
            password: "mask".to_owned(),
        }])
        .expect("mask builds");
        let minimum = 21 + u32::try_from(mask.overhead()).expect("overhead fits");
        assert!(
            Config {
                mtu: minimum - 1,
                mask: mask.clone(),
                ..Config::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                mtu: minimum,
                mask,
                ..Config::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            Config {
                mtu: 65_507,
                ..Config::default()
            }
            .validate()
            .is_ok(),
            "the largest IPv4 UDP payload fits"
        );
        assert!(
            Config {
                mtu: 65_508,
                ..Config::default()
            }
            .validate()
            .is_err(),
            "one byte past the IPv4 UDP payload is refused"
        );
        assert!(
            Config {
                mtu: 65_527,
                ..Config::default()
            }
            .validate_for(true)
            .is_ok(),
            "the largest IPv6 UDP payload fits"
        );
        assert!(
            Config {
                mtu: 65_528,
                ..Config::default()
            }
            .validate_for(true)
            .is_err(),
            "one byte past the IPv6 UDP payload is refused"
        );
        let mask = Mask::from_spec(&[super::super::mask::Spec::Aes {
            password: "mask".to_owned(),
        }])
        .expect("mask builds");
        assert!(
            Config {
                mtu: 4096,
                mask: mask.clone(),
                ..Config::default()
            }
            .validate_shape()
            .is_ok(),
            "a masked MTU at the encoder buffer fits"
        );
        assert!(
            Config {
                mtu: 4097,
                mask,
                ..Config::default()
            }
            .validate_shape()
            .is_err(),
            "a masked MTU past the encoder buffer is refused"
        );
    }

    #[test]
    fn no_derived_size_panics_and_the_floors_hold() {
        for mtu in [0, 1, 10, 17, 18, 21, 1350, u32::MAX] {
            for tti in [0, 1, 10, 1000, u32::MAX] {
                let c = Config {
                    mtu,
                    tti,
                    ..Config::default()
                };
                assert!(c.sending_in_flight_size() >= 8);
                assert!(c.receiving_in_flight_size() >= 8);
                assert!(c.payload_size() <= mtu);
                let _ = c.ack_limit();
            }
        }
    }

    #[test]
    fn capacities_at_and_above_the_wrapping_point_match_the_reference() {
        let c = Config {
            uplink_capacity: 4096,
            downlink_capacity: 4096,
            ..Config::default()
        };
        assert_eq!(c.sending_in_flight_size(), 8);
        assert_eq!(c.receiving_in_flight_size(), 8);

        let c = Config {
            uplink_capacity: 4097,
            downlink_capacity: 4097,
            ..Config::default()
        };
        assert_eq!(c.sending_in_flight_size(), 38);
        assert_eq!(c.receiving_in_flight_size(), 38);
    }

    #[test]
    fn the_reference_bounds_leave_the_formula_alone() {
        // Miri interprets every pair, so it walks the boundaries where the floor binds; the dense sweep runs natively.
        let mtus: Vec<u32> = if cfg!(miri) {
            vec![
                21, 22, 23, 24, 25, 100, 1349, 1350, 1351, 4096, 6553, 6554, 32768, 32769, 65534,
                65535,
            ]
        } else {
            (21..=u16::MAX as u32).collect()
        };
        for mtu in mtus {
            for tti in 10..=1000 {
                let c = Config {
                    mtu,
                    tti,
                    ..Config::default()
                };
                let reference = c.uplink_capacity * 1024 * 1024 / mtu / (1000 / tti);
                assert_eq!(c.sending_in_flight_size(), reference.max(8));
                assert_eq!(c.payload_size(), mtu - 18);
                assert_eq!(c.ack_limit(), ((mtu - 17) / 4) as usize);
            }
        }
    }
}
