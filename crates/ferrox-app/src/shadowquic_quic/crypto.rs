use std::any::Any;
use std::fmt;
use std::sync::Arc;

use rustls::quic::{HeaderProtectionKey, Keys, PacketKey, PacketKeySet};

use super::transport_parameters::TransportParameters;
use super::types::{ConnectError, ConnectionId, Side, TransportError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoError;

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("crypto error")
    }
}

impl std::error::Error for CryptoError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportKeyingMaterialError;

impl fmt::Display for ExportKeyingMaterialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("keying material export failed")
    }
}

impl std::error::Error for ExportKeyingMaterialError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedVersion;

impl fmt::Display for UnsupportedVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unsupported QUIC version")
    }
}

impl std::error::Error for UnsupportedVersion {}

pub trait HmacKey: Send + Sync {
    fn sign(&self, data: &[u8], out: &mut [u8]);
    fn signature_len(&self) -> usize;
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError>;
}

pub trait ClientConfig: Send + Sync {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError>;
}

pub trait ServerConfig: Send + Sync {
    fn initial_keys(&self, version: u32, dst_cid: ConnectionId)
    -> Result<Keys, UnsupportedVersion>;

    fn retry_tag(&self, version: u32, orig_dst_cid: ConnectionId, packet: &[u8]) -> [u8; 16];

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session>;

    fn jls_upstream_addr(&self) -> Option<String> {
        None
    }

    fn jls_rate_limit(&self) -> u64 {
        0
    }
}

pub trait Session: Send {
    fn initial_keys(&self, dst_cid: ConnectionId, side: Side) -> Keys;
    fn handshake_data(&self) -> Option<Box<dyn Any>>;
    fn peer_identity(&self) -> Option<Box<dyn Any>>;
    fn early_crypto(&self) -> Option<(Box<dyn HeaderProtectionKey>, Box<dyn PacketKey>)>;
    fn early_data_accepted(&self) -> Option<bool>;
    fn is_handshaking(&self) -> bool;
    fn read_handshake(
        &mut self,
        buf: &[u8],
        space: rustls::quic::Space,
    ) -> Result<bool, TransportError>;
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError>;
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys>;
    fn next_1rtt_keys(&mut self) -> Option<PacketKeySet>;
    fn is_valid_retry(&self, orig_dst_cid: ConnectionId, header: &[u8], payload: &[u8]) -> bool;
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError>;
    fn is_jls(&self) -> Option<bool>;
    fn is_jls_enabled(&self) -> bool;
    fn jls_upstream_addr(&self) -> Option<String>;
    fn jls_chosen_user(&self) -> Option<String>;
}
