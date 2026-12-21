mod config;
mod connection;
mod hop;
mod icmp;
mod listener;
mod mask;
mod noise;
mod roundtrip;
mod segment;
mod window;
mod worker;
mod xdns;

#[cfg(test)]
mod oracle;

pub use config::Config;
pub use connection::{ConnError, ConnMetadata, Connection, State};
pub use hop::{BindHook, Hop, HopSpec, IpPrefix};
pub use icmp::{Client as IcmpClient, IcmpConfig, Server as IcmpServer};
pub use listener::{Listener, dial, dial_with, dial_with_hook, dial_xdns, fresh_conversation};
pub use mask::{Encoder, HeaderKind, Mask, Spec, SpecError};
pub use noise::{Item, Items, NoisePacket, NoiseSegment, NoiseSource, NoiseStage, SegmentKind};
pub use segment::{
    AckSegment, CmdOnlySegment, Command, DATA_SEGMENT_OVERHEAD, DataSegment, Segment, SegmentOption,
};

pub use roundtrip::RoundTripInfo;
pub use segment::read_segment;
pub use window::{AckList, ReceivingWindow, SendingWindow};
pub use worker::{ReceivingWorker, SendingWorker};
pub use xdns::{ClientId, Resolver, ResolverKind, XdnsConfig, XdnsDomain, XdnsResolver, to_ascii};
