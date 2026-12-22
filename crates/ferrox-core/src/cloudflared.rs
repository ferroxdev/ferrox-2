use std::fmt;
use std::io::{self, Read};

use smallvec::SmallVec;

pub const DATA_STREAM_SIGNATURE: [u8; 6] = [0x0A, 0x36, 0xCD, 0x12, 0xA1, 0x3E];
pub const RPC_STREAM_SIGNATURE: [u8; 6] = [0x52, 0xBB, 0x82, 0x5C, 0xDB, 0x65];
pub const PROTOCOL_VERSION: [u8; 2] = *b"01";
pub const METADATA_FLOW_CONNECT_RATE_LIMITED: &str = "FlowConnectRateLimited";

pub const DATAGRAM_V2_TYPE_UDP: u8 = 0;
pub const DATAGRAM_V2_TYPE_IP: u8 = 1;
pub const DATAGRAM_V2_TYPE_IP_WITH_TRACE: u8 = 2;
pub const DATAGRAM_V2_TYPE_TRACING_SPAN: u8 = 3;
pub const DATAGRAM_V3_FLAG_IPV6: u8 = 0x01;
pub const DATAGRAM_V3_FLAG_TRACED: u8 = 0x02;
pub const DATAGRAM_V3_FLAG_BUNDLE: u8 = 0x04;
pub const DATAGRAM_V3_TYPE_REGISTRATION: u8 = 0;
pub const DATAGRAM_V3_TYPE_PAYLOAD: u8 = 1;
pub const DATAGRAM_V3_TYPE_ICMP: u8 = 2;
pub const DATAGRAM_V3_TYPE_REGISTRATION_RESPONSE: u8 = 3;
pub const DATAGRAM_V3_RESPONSE_OK: u8 = 0;
pub const DATAGRAM_V3_RESPONSE_DESTINATION_UNREACHABLE: u8 = 1;
pub const DATAGRAM_V3_RESPONSE_UNABLE_TO_BIND_SOCKET: u8 = 2;
pub const DATAGRAM_V3_RESPONSE_TOO_MANY_ACTIVE_FLOWS: u8 = 3;
pub const DATAGRAM_V3_RESPONSE_ERROR_WITH_MESSAGE: u8 = 0xff;

const MAX_CAPNP_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Short,
    BadMessage,
    BadPointer,
    BadList,
    BadText,
    TooDeep,
    UnsupportedFarPointer,
    UnknownStreamType(u8),
    UnknownConnectionType(u16),
    UnknownRpcKind(u16),
    UnknownRegistrationResult(u16),
    InvalidBase64,
    InvalidToken,
    InvalidSecret,
    InvalidTunnelId,
    InvalidClientId,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short => f.write_str("short input"),
            Self::BadMessage => f.write_str("invalid capnp message"),
            Self::BadPointer => f.write_str("invalid capnp pointer"),
            Self::BadList => f.write_str("invalid capnp list"),
            Self::BadText => f.write_str("invalid capnp text"),
            Self::TooDeep => f.write_str("capnp nesting too deep"),
            Self::UnsupportedFarPointer => f.write_str("unsupported capnp far pointer"),
            Self::UnknownStreamType(v) => write!(f, "unknown stream type {v}"),
            Self::UnknownConnectionType(_) => f.write_str("unknown connection type: unknown"),
            Self::UnknownRpcKind(v) => write!(f, "unknown rpc message kind {v}"),
            Self::UnknownRegistrationResult(v) => write!(f, "unknown registration result {v}"),
            Self::InvalidBase64 => f.write_str("invalid base64"),
            Self::InvalidToken => f.write_str("invalid cloudflared token"),
            Self::InvalidSecret => f.write_str("invalid tunnel secret"),
            Self::InvalidTunnelId => f.write_str("invalid tunnel id"),
            Self::InvalidClientId => f.write_str("invalid client id"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(value: Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ConnectionType {
    Http = 0,
    WebSocket = 1,
    Tcp = 2,
}

impl ConnectionType {
    pub fn from_raw(value: u16) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Http),
            1 => Ok(Self::WebSocket),
            2 => Ok(Self::Tcp),
            _ => Err(Error::UnknownConnectionType(value)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Metadata {
    pub key: String,
    pub val: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectRequest {
    pub dest: String,
    pub connection_type: u16,
    pub metadata: Vec<Metadata>,
}

impl ConnectRequest {
    pub fn connection_type(&self) -> Result<ConnectionType, Error> {
        ConnectionType::from_raw(self.connection_type)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectResponse {
    pub error: String,
    pub metadata: Vec<Metadata>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamType {
    Data,
    Rpc,
}

impl StreamType {
    pub fn from_signature(signature: [u8; 6]) -> Result<Self, Error> {
        if signature == DATA_STREAM_SIGNATURE {
            Ok(Self::Data)
        } else if signature == RPC_STREAM_SIGNATURE {
            Ok(Self::Rpc)
        } else {
            Err(Error::UnknownStreamType(signature[0]))
        }
    }
}

pub fn read_stream_signature<R: Read>(reader: &mut R) -> io::Result<StreamType> {
    let mut signature = [0u8; 6];
    reader.read_exact(&mut signature)?;
    StreamType::from_signature(signature).map_err(Into::into)
}

pub fn encode_connect_request(request: &ConnectRequest) -> Vec<u8> {
    let mut body_words = 3usize;
    if !request.dest.is_empty() {
        body_words += text_words(&request.dest);
    }
    if !request.metadata.is_empty() {
        body_words += 1 + request.metadata.len() * 2;
        for metadata in &request.metadata {
            if !metadata.key.is_empty() {
                body_words += text_words(&metadata.key);
            }
            if !metadata.val.is_empty() {
                body_words += text_words(&metadata.val);
            }
        }
    }
    let mut builder = Builder::new_stream(body_words);
    let root = builder.alloc_struct(1, 2);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, request.connection_type);
    if !request.dest.is_empty() {
        let text = builder.alloc_text(&request.dest);
        builder.set_pointer(root.ptr(0), text);
    }
    if !request.metadata.is_empty() {
        let list = builder.alloc_composite_list(0, 2, request.metadata.len());
        builder.set_pointer(root.ptr(1), list);
        for (index, metadata) in request.metadata.iter().enumerate() {
            let elem = list.elem(index);
            if !metadata.key.is_empty() {
                let key = builder.alloc_text(&metadata.key);
                builder.set_pointer(elem.ptr(0), key);
            }
            if !metadata.val.is_empty() {
                let val = builder.alloc_text(&metadata.val);
                builder.set_pointer(elem.ptr(1), val);
            }
        }
    }
    builder.finish_stream(DATA_STREAM_SIGNATURE)
}

pub fn encode_connect_response(response: &ConnectResponse) -> Vec<u8> {
    let mut body_words = 2usize;
    if !response.error.is_empty() {
        body_words += text_words(&response.error);
    }
    if !response.metadata.is_empty() {
        body_words += 1 + response.metadata.len() * 2;
        for metadata in &response.metadata {
            if !metadata.key.is_empty() {
                body_words += text_words(&metadata.key);
            }
            if !metadata.val.is_empty() {
                body_words += text_words(&metadata.val);
            }
        }
    }
    let mut builder = Builder::new_stream(body_words);
    let root = builder.alloc_struct(0, 2);
    builder.set_root_pointer(root);
    if !response.error.is_empty() {
        let text = builder.alloc_text(&response.error);
        builder.set_pointer(root.ptr(0), text);
    }
    if !response.metadata.is_empty() {
        let list = builder.alloc_composite_list(0, 2, response.metadata.len());
        builder.set_pointer(root.ptr(1), list);
        for (index, metadata) in response.metadata.iter().enumerate() {
            let elem = list.elem(index);
            if !metadata.key.is_empty() {
                let key = builder.alloc_text(&metadata.key);
                builder.set_pointer(elem.ptr(0), key);
            }
            if !metadata.val.is_empty() {
                let val = builder.alloc_text(&metadata.val);
                builder.set_pointer(elem.ptr(1), val);
            }
        }
    }
    builder.finish_stream(DATA_STREAM_SIGNATURE)
}

pub fn decode_connect_request(stream: &[u8]) -> Result<ConnectRequest, Error> {
    if stream.len() < 16 || stream[..6] != DATA_STREAM_SIGNATURE || stream[6..8] != PROTOCOL_VERSION
    {
        return Err(Error::BadMessage);
    }
    decode_connect_request_segment(parse_segment0(&stream[8..])?)
}

fn decode_connect_request_message(message: &CapnpMessage) -> Result<ConnectRequest, Error> {
    decode_connect_request_segment(message.segment0()?)
}

fn decode_connect_request_segment(segment0: &[u8]) -> Result<ConnectRequest, Error> {
    let view = MessageView::new(segment0);
    let root = view.root_struct()?;
    let connection_type = view.u16_at(root.data, 0)?;
    let dest = view.read_text(root.ptr(0))?.unwrap_or_default();
    let metadata = read_metadata(&view, root.ptr(1))?;
    Ok(ConnectRequest {
        dest,
        connection_type,
        metadata,
    })
}

fn read_metadata(view: &MessageView<'_>, ptr_word: usize) -> Result<Vec<Metadata>, Error> {
    let Some(list) = view.read_composite(ptr_word)? else {
        return Ok(Vec::new());
    };
    let mut metadata = Vec::with_capacity(list.count.min(64));
    for index in 0..list.count {
        let elem = list.elem(index);
        let key = view.read_text(elem.ptr(0))?.unwrap_or_default();
        let val = view.read_text(elem.ptr(1))?.unwrap_or_default();
        metadata.push(Metadata { key, val });
    }
    Ok(metadata)
}

pub fn decode_connect_response(stream: &[u8]) -> Result<ConnectResponse, Error> {
    if stream.len() < 16 || stream[..6] != DATA_STREAM_SIGNATURE || stream[6..8] != PROTOCOL_VERSION
    {
        return Err(Error::BadMessage);
    }
    let view = MessageView::new(parse_segment0(&stream[8..])?);
    let root = view.root_struct()?;
    let error = view.read_text(root.ptr(0))?.unwrap_or_default();
    let metadata = read_metadata(&view, root.ptr(1))?;
    Ok(ConnectResponse { error, metadata })
}

pub fn read_connect_request<R: Read>(reader: &mut R) -> io::Result<ConnectRequest> {
    let mut header = [0u8; 8];
    reader.read_exact(&mut header)?;
    let kind = StreamType::from_signature(header[..6].try_into().unwrap())?;
    if kind != StreamType::Data || header[6..8] != PROTOCOL_VERSION {
        return Err(Error::BadMessage.into());
    }
    read_connect_request_body(reader)
}

/// Reads the version and Cap’n Proto body after a data-stream signature has been consumed.
pub fn read_connect_request_body<R: Read>(reader: &mut R) -> io::Result<ConnectRequest> {
    let mut version = [0u8; 2];
    reader.read_exact(&mut version)?;
    if version != PROTOCOL_VERSION {
        return Err(Error::BadMessage.into());
    }
    let message = CapnpMessage::read(reader)?;
    decode_connect_request_message(&message).map_err(Into::into)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelAuth {
    pub account_tag: String,
    pub tunnel_secret: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationClientInfo {
    pub client_id: [u8; 16],
    pub features: Vec<String>,
    pub version: String,
    pub arch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationOptions {
    pub client: RegistrationClientInfo,
    pub origin_local_ip: Vec<u8>,
    pub replace_existing: bool,
    pub compression_quality: u8,
    pub num_previous_attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRequest {
    pub auth: TunnelAuth,
    pub tunnel_id: [u8; 16],
    pub conn_index: u8,
    pub options: RegistrationOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationResult {
    ConnectionDetails(ConnectionDetails),
    Error(ConnectionError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDetails {
    pub uuid: [u8; 16],
    pub location_name: String,
    pub tunnel_is_remotely_managed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionError {
    pub cause: String,
    pub retry_after: i64,
    pub should_retry: bool,
}

#[derive(Debug, Clone)]
pub struct CapnpMessage {
    segments: SmallVec<[Vec<u8>; 1]>,
}

fn capnp_header(data: &[u8]) -> Result<(usize, usize), Error> {
    if data.len() < 4 {
        return Err(Error::Short);
    }
    let count = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize + 1;
    if count == 0 || count > 64 {
        return Err(Error::BadMessage);
    }
    let header_len = 4 + count * 4;
    let padded_header = (header_len + 7) & !7;
    if data.len() < padded_header {
        return Err(Error::Short);
    }
    Ok((count, padded_header))
}

fn parse_segment0(data: &[u8]) -> Result<&[u8], Error> {
    let (count, padded_header) = capnp_header(data)?;
    let mut first_bytes = 0usize;
    let mut total = padded_header;
    for index in 0..count {
        let at = 4 + index * 4;
        let words = u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        let bytes = words.checked_mul(8).ok_or(Error::BadMessage)?;
        if index == 0 {
            first_bytes = bytes;
        }
        total = total.checked_add(bytes).ok_or(Error::BadMessage)?;
    }
    if data.len() < total {
        return Err(Error::Short);
    }
    if total > MAX_CAPNP_MESSAGE_BYTES {
        return Err(Error::BadMessage);
    }
    Ok(&data[padded_header..padded_header + first_bytes])
}

impl CapnpMessage {
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let (count, padded_header) = capnp_header(data)?;
        let mut total = padded_header;
        for index in 0..count {
            let at = 4 + index * 4;
            let words = u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize;
            let bytes = words.checked_mul(8).ok_or(Error::BadMessage)?;
            total = total.checked_add(bytes).ok_or(Error::BadMessage)?;
        }
        if data.len() < total {
            return Err(Error::Short);
        }
        if total > MAX_CAPNP_MESSAGE_BYTES {
            return Err(Error::BadMessage);
        }
        if count == 1 {
            return Ok(Self {
                segments: SmallVec::from_buf([data[padded_header..total].to_vec()]),
            });
        }
        let mut segments: SmallVec<[Vec<u8>; 1]> = SmallVec::with_capacity(count);
        let mut at = padded_header;
        for index in 0..count {
            let size_at = 4 + index * 4;
            let words = u32::from_le_bytes(data[size_at..size_at + 4].try_into().unwrap()) as usize;
            let bytes = words.checked_mul(8).ok_or(Error::BadMessage)?;
            segments.push(data[at..at + bytes].to_vec());
            at += bytes;
        }
        Ok(Self { segments })
    }

    pub fn read<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut first = [0u8; 4];
        reader.read_exact(&mut first)?;
        let count = u32::from_le_bytes(first) as usize + 1;
        if count == 0 || count > 64 {
            return Err(Error::BadMessage.into());
        }
        let mut sizes_raw = [0u8; 256];
        reader.read_exact(&mut sizes_raw[..count * 4])?;
        let header_len = 4 + count * 4;
        let pad = (8 - (header_len & 7)) & 7;
        if pad > 0 {
            let mut padding = [0u8; 4];
            reader.read_exact(&mut padding[..pad])?;
        }
        let mut sizes = [0usize; 64];
        let mut total = 0usize;
        for (index, chunk) in sizes_raw[..count * 4].as_chunks::<4>().0.iter().enumerate() {
            let words = u32::from_le_bytes(*chunk) as usize;
            let bytes = words.checked_mul(8).ok_or(Error::BadMessage)?;
            total = total.checked_add(bytes).ok_or(Error::BadMessage)?;
            sizes[index] = bytes;
        }
        let message_bytes = total
            .checked_add(header_len)
            .and_then(|bytes| bytes.checked_add(pad))
            .ok_or(Error::BadMessage)?;
        if message_bytes > MAX_CAPNP_MESSAGE_BYTES {
            return Err(Error::BadMessage.into());
        }
        let mut segments: SmallVec<[Vec<u8>; 1]> = SmallVec::with_capacity(count);
        for &bytes in &sizes[..count] {
            let mut segment = vec![0u8; bytes];
            reader.read_exact(&mut segment)?;
            segments.push(segment);
        }
        Ok(Self { segments })
    }

    pub fn from_single_segment(segment: Vec<u8>) -> Self {
        Self {
            segments: SmallVec::from_buf([segment]),
        }
    }

    pub fn segment0(&self) -> Result<&[u8], Error> {
        self.segments
            .first()
            .map(Vec::as_slice)
            .ok_or(Error::BadMessage)
    }
}

pub fn read_capnp_message<R: Read>(reader: &mut R) -> io::Result<CapnpMessage> {
    CapnpMessage::read(reader)
}

pub fn encode_bootstrap_return(question_id: u32) -> Vec<u8> {
    let mut builder = Builder::new_message(9);
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 3);
    let ret = builder.alloc_struct(1, 1);
    builder.set_pointer(root.ptr(0), ret);
    builder.set_u32(ret.data, 0, question_id);
    builder.set_u16(ret.data, 6, 0);
    let payload = builder.alloc_struct(0, 2);
    builder.set_pointer(ret.ptr(0), payload);
    builder.set_capability_pointer(payload.ptr(0), 0);
    let cap_table = builder.alloc_composite_list(1, 1, 1);
    let descriptor = cap_table.elem(0);
    builder.set_u16(descriptor.data, 0, 1);
    builder.set_u32(descriptor.data, 4, 0);
    builder.set_pointer(payload.ptr(1), cap_table);
    builder.finish_message()
}

pub fn decode_bootstrap_question_id(message: &CapnpMessage) -> Result<Option<u32>, Error> {
    let view = MessageView::new(message.segment0()?);
    let root = view.root_struct()?;
    if view.u16_at(root.data, 0)? != 8 {
        return Ok(None);
    }
    let bootstrap = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
    Ok(Some(view.u32_at(bootstrap.data, 0)?))
}

pub fn encode_bootstrap(question_id: u32) -> Vec<u8> {
    let mut builder = Builder::new_message(4);
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 8);
    let bootstrap = builder.alloc_struct(1, 1);
    builder.set_pointer(root.ptr(0), bootstrap);
    builder.set_u32(bootstrap.data, 0, question_id);
    builder.finish_message()
}

pub fn encode_register_call(
    question_id: u32,
    request: &RegistrationRequest,
    target: CallTarget,
) -> Vec<u8> {
    let target_words = match target {
        CallTarget::PromisedAnswer(_) => 3,
        CallTarget::ImportedCap(_) => 0,
    };
    let mut body_words = 30
        + target_words
        + text_words(&request.auth.account_tag)
        + data_words(&request.auth.tunnel_secret)
        + request.options.client.features.len()
        + request
            .options
            .client
            .features
            .iter()
            .map(|feature| text_words(feature))
            .sum::<usize>()
        + text_words(&request.options.client.version)
        + text_words(&request.options.client.arch);
    if !request.options.origin_local_ip.is_empty() {
        body_words += data_words(&request.options.origin_local_ip);
    }
    let mut builder = Builder::new_message(body_words);
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 2);
    let call = builder.alloc_struct(3, 3);
    builder.set_pointer(root.ptr(0), call);
    builder.set_u32(call.data, 0, question_id);
    builder.set_u16(call.data, 4, 0);
    builder.set_u64(call.data + 1, 0, 0xf716_95ec_7fe8_5497);
    let message_target = builder.alloc_struct(1, 1);
    builder.set_pointer(call.ptr(0), message_target);
    match target {
        CallTarget::PromisedAnswer(question) => {
            builder.set_u16(message_target.data, 4, 1);
            let answer = builder.alloc_struct(1, 1);
            builder.set_pointer(message_target.ptr(0), answer);
            builder.set_u32(answer.data, 0, question);
            let transform = builder.alloc_composite_list(1, 0, 0);
            builder.set_pointer(answer.ptr(0), transform);
        }
        CallTarget::ImportedCap(cap) => {
            builder.set_u16(message_target.data, 4, 0);
            builder.set_u32(message_target.data, 0, cap);
        }
    }
    let payload = builder.alloc_struct(0, 2);
    builder.set_pointer(call.ptr(1), payload);
    let params = builder.alloc_struct(1, 3);
    builder.set_pointer(payload.ptr(0), params);
    builder.set_u8(params.data, 0, request.conn_index);
    let auth = builder.alloc_struct(0, 2);
    builder.set_pointer(params.ptr(0), auth);
    let account_tag = builder.alloc_text(&request.auth.account_tag);
    builder.set_pointer(auth.ptr(0), account_tag);
    let secret = builder.alloc_data(&request.auth.tunnel_secret);
    builder.set_pointer(auth.ptr(1), secret);
    let tunnel_id = builder.alloc_data(&request.tunnel_id);
    builder.set_pointer(params.ptr(1), tunnel_id);
    let options = builder.alloc_struct(1, 2);
    builder.set_pointer(params.ptr(2), options);
    builder.set_bit(options.data, 0, request.options.replace_existing);
    builder.set_u8(options.data, 1, request.options.compression_quality);
    builder.set_u8(options.data, 2, request.options.num_previous_attempts);
    let client = builder.alloc_struct(0, 4);
    builder.set_pointer(options.ptr(0), client);
    let client_id = builder.alloc_data(&request.options.client.client_id);
    builder.set_pointer(client.ptr(0), client_id);
    let feature_list = builder.alloc_pointer_list(request.options.client.features.len());
    builder.set_pointer(client.ptr(1), feature_list);
    for (index, feature) in request.options.client.features.iter().enumerate() {
        let text = builder.alloc_text(feature);
        builder.set_pointer(feature_list.elem_ptr(index), text);
    }
    let version = builder.alloc_text(&request.options.client.version);
    builder.set_pointer(client.ptr(2), version);
    let arch = builder.alloc_text(&request.options.client.arch);
    builder.set_pointer(client.ptr(3), arch);
    if !request.options.origin_local_ip.is_empty() {
        let origin = builder.alloc_data(&request.options.origin_local_ip);
        builder.set_pointer(options.ptr(1), origin);
    }
    let cap_table = builder.alloc_composite_list(1, 1, 0);
    builder.set_pointer(payload.ptr(1), cap_table);
    builder.finish_message()
}

pub fn encode_unregister_call(question_id: u32, target: CallTarget) -> Vec<u8> {
    let target_words = match target {
        CallTarget::PromisedAnswer(_) => 3,
        CallTarget::ImportedCap(_) => 0,
    };
    let mut builder = Builder::new_message(13 + target_words);
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 2);
    let call = builder.alloc_struct(3, 3);
    builder.set_pointer(root.ptr(0), call);
    builder.set_u32(call.data, 0, question_id);
    builder.set_u16(call.data, 4, 1);
    builder.set_u64(call.data + 1, 0, 0xf716_95ec_7fe8_5497);
    let message_target = builder.alloc_struct(1, 1);
    builder.set_pointer(call.ptr(0), message_target);
    match target {
        CallTarget::PromisedAnswer(question) => {
            builder.set_u16(message_target.data, 4, 1);
            let answer = builder.alloc_struct(1, 1);
            builder.set_pointer(message_target.ptr(0), answer);
            builder.set_u32(answer.data, 0, question);
            let transform = builder.alloc_composite_list(1, 0, 0);
            builder.set_pointer(answer.ptr(0), transform);
        }
        CallTarget::ImportedCap(cap) => {
            builder.set_u16(message_target.data, 4, 0);
            builder.set_u32(message_target.data, 0, cap);
        }
    }
    let payload = builder.alloc_struct(0, 2);
    builder.set_pointer(call.ptr(1), payload);
    let cap_table = builder.alloc_composite_list(1, 1, 0);
    builder.set_pointer(payload.ptr(1), cap_table);
    builder.finish_message()
}

pub fn encode_unregister_udp_session_call(
    question_id: u32,
    session_id: &[u8; 16],
    message: &str,
    target: CallTarget,
) -> Vec<u8> {
    let target_words = match target {
        CallTarget::PromisedAnswer(_) => 3,
        CallTarget::ImportedCap(_) => 0,
    };
    let mut builder = Builder::new_message(17 + target_words + text_words(message));
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 2);
    let call = builder.alloc_struct(3, 3);
    builder.set_pointer(root.ptr(0), call);
    builder.set_u32(call.data, 0, question_id);
    builder.set_u16(call.data, 4, 1);
    builder.set_u64(call.data + 1, 0, SESSION_MANAGER_INTERFACE_ID);
    let message_target = builder.alloc_struct(1, 1);
    builder.set_pointer(call.ptr(0), message_target);
    match target {
        CallTarget::PromisedAnswer(question) => {
            builder.set_u16(message_target.data, 4, 1);
            let answer = builder.alloc_struct(1, 1);
            builder.set_pointer(message_target.ptr(0), answer);
            builder.set_u32(answer.data, 0, question);
            let transform = builder.alloc_composite_list(1, 0, 0);
            builder.set_pointer(answer.ptr(0), transform);
        }
        CallTarget::ImportedCap(cap) => {
            builder.set_u16(message_target.data, 4, 0);
            builder.set_u32(message_target.data, 0, cap);
        }
    }
    let payload = builder.alloc_struct(0, 2);
    builder.set_pointer(call.ptr(1), payload);
    let params = builder.alloc_struct(0, 2);
    builder.set_pointer(payload.ptr(0), params);
    let session = builder.alloc_data(session_id);
    builder.set_pointer(params.ptr(0), session);
    let text = builder.alloc_text(message);
    builder.set_pointer(params.ptr(1), text);
    let cap_table = builder.alloc_composite_list(1, 1, 0);
    builder.set_pointer(payload.ptr(1), cap_table);
    builder.finish_message()
}

pub fn encode_finish(question_id: u32, release_result_caps: bool) -> Vec<u8> {
    let mut builder = Builder::new_message(3);
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 4);
    let finish = builder.alloc_struct(1, 0);
    builder.set_pointer(root.ptr(0), finish);
    builder.set_u32(finish.data, 0, question_id);
    builder.set_bit(finish.data, 32, !release_result_caps);
    builder.finish_message()
}

pub fn encode_abort(reason: &str) -> Vec<u8> {
    let mut builder = Builder::new_message(4 + text_words(reason));
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 1);
    let exception = builder.alloc_struct(1, 1);
    builder.set_pointer(root.ptr(0), exception);
    let reason = builder.alloc_text(reason);
    builder.set_pointer(exception.ptr(0), reason);
    builder.finish_message()
}

pub fn encode_release(id: u32, reference_count: u32) -> Vec<u8> {
    let mut builder = Builder::new_message(3);
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 6);
    let release = builder.alloc_struct(1, 0);
    builder.set_pointer(root.ptr(0), release);
    builder.set_u32(release.data, 0, id);
    builder.set_u32(release.data, 4, reference_count);
    builder.finish_message()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallTarget {
    PromisedAnswer(u32),
    ImportedCap(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcMessage {
    Return(ReturnMessage),
    Finish(FinishMessage),
    Abort(AbortMessage),
    Release(u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnMessage {
    pub answer_id: u32,
    pub answer: ReturnAnswer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnAnswer {
    Results,
    Exception(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishMessage {
    pub question_id: u32,
    pub release_result_caps: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbortMessage {
    pub reason: String,
}

pub fn decode_rpc_message(message: &CapnpMessage) -> Result<RpcMessage, Error> {
    let view = MessageView::new(message.segment0()?);
    let root = view.root_struct()?;
    let kind = view.u16_at(root.data, 0)?;
    match kind {
        3 => {
            let ret = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
            let answer_id = view.u32_at(ret.data, 0)?;
            let answer = match view.u16_at(ret.data, 6)? {
                0 => ReturnAnswer::Results,
                1 => {
                    let exc = view.read_struct(ret.ptr(0))?.ok_or(Error::BadPointer)?;
                    ReturnAnswer::Exception(view.read_text(exc.ptr(0))?.unwrap_or_default())
                }
                _ => return Err(Error::BadMessage),
            };
            Ok(RpcMessage::Return(ReturnMessage { answer_id, answer }))
        }
        4 => {
            let finish = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
            let question_id = view.u32_at(finish.data, 0)?;
            let release = !view.bit_at(finish.data, 32)?;
            Ok(RpcMessage::Finish(FinishMessage {
                question_id,
                release_result_caps: release,
            }))
        }
        6 => {
            let release = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
            let id = view.u32_at(release.data, 0)?;
            let count = view.u32_at(release.data, 4)?;
            Ok(RpcMessage::Release(id, count))
        }
        1 => {
            let abort = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
            let reason = view.read_text(abort.ptr(0))?.unwrap_or_default();
            Ok(RpcMessage::Abort(AbortMessage { reason }))
        }
        other => Err(Error::UnknownRpcKind(other)),
    }
}

pub const CONFIGURATION_MANAGER_INTERFACE_ID: u64 = 0xb48e_dfbd_aa25_db04;
pub const SESSION_MANAGER_INTERFACE_ID: u64 = 0x8394_45a5_9fb0_1686;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateConfigurationCall {
    pub question_id: u32,
    pub version: i32,
    pub config: Vec<u8>,
}

pub fn decode_update_configuration_call(
    message: &CapnpMessage,
) -> Result<Option<UpdateConfigurationCall>, Error> {
    let view = MessageView::new(message.segment0()?);
    let root = view.root_struct()?;
    if view.u16_at(root.data, 0)? != 2 {
        return Ok(None);
    }
    let call = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
    let question_id = view.u32_at(call.data, 0)?;
    let method_id = view.u16_at(call.data, 4)?;
    let interface_id = view.u64_at(call.data + 1, 0)?;
    if interface_id != CONFIGURATION_MANAGER_INTERFACE_ID || method_id != 0 {
        return Ok(None);
    }
    let payload = view.read_struct(call.ptr(1))?.ok_or(Error::BadPointer)?;
    let params = view.read_struct(payload.ptr(0))?.ok_or(Error::BadPointer)?;
    let version = view.u32_at(params.data, 0)?.cast_signed();
    let config = view.read_data(params.ptr(0))?.unwrap_or_default();
    Ok(Some(UpdateConfigurationCall {
        question_id,
        version,
        config,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionManagerCall {
    Register {
        question_id: u32,
        session_id: [u8; 16],
        dst_ip: Vec<u8>,
        dst_port: u16,
        close_after_idle_hint: i64,
    },
    Unregister {
        question_id: u32,
        session_id: [u8; 16],
        message: String,
    },
}

pub fn decode_session_manager_call(
    message: &CapnpMessage,
) -> Result<Option<SessionManagerCall>, Error> {
    let view = MessageView::new(message.segment0()?);
    let root = view.root_struct()?;
    if view.u16_at(root.data, 0)? != 2 {
        return Ok(None);
    }
    let call = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
    let question_id = view.u32_at(call.data, 0)?;
    let method_id = view.u16_at(call.data, 4)?;
    let interface_id = view.u64_at(call.data + 1, 0)?;
    if interface_id != SESSION_MANAGER_INTERFACE_ID {
        return Ok(None);
    }
    let payload = view.read_struct(call.ptr(1))?.ok_or(Error::BadPointer)?;
    let params = view.read_struct(payload.ptr(0))?.ok_or(Error::BadPointer)?;
    let session_id = view.read_data(params.ptr(0))?.ok_or(Error::BadPointer)?;
    if session_id.len() != 16 {
        return Err(Error::BadMessage);
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&session_id);
    match method_id {
        0 => Ok(Some(SessionManagerCall::Register {
            question_id,
            session_id: id,
            dst_ip: view.read_data(params.ptr(1))?.unwrap_or_default(),
            dst_port: view.u16_at(params.data, 0)?,
            close_after_idle_hint: view.u64_at(params.data + 1, 0)?.cast_signed(),
        })),
        1 => Ok(Some(SessionManagerCall::Unregister {
            question_id,
            session_id: id,
            message: view.read_text(params.ptr(1))?.unwrap_or_default(),
        })),
        _ => Ok(None),
    }
}

pub fn encode_register_udp_session_return(answer_id: u32, error: &str) -> Vec<u8> {
    let mut builder = Builder::new_message(
        10 + if error.is_empty() {
            0
        } else {
            text_words(error)
        },
    );
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 3);
    let ret = builder.alloc_struct(1, 1);
    builder.set_pointer(root.ptr(0), ret);
    builder.set_u32(ret.data, 0, answer_id);
    builder.set_u16(ret.data, 6, 0);
    let payload = builder.alloc_struct(0, 2);
    builder.set_pointer(ret.ptr(0), payload);
    let results = builder.alloc_struct(0, 1);
    builder.set_pointer(payload.ptr(0), results);
    let response = builder.alloc_struct(0, 2);
    builder.set_pointer(results.ptr(0), response);
    if !error.is_empty() {
        let text = builder.alloc_text(error);
        builder.set_pointer(response.ptr(0), text);
    }
    let cap_table = builder.alloc_composite_list(1, 1, 0);
    builder.set_pointer(payload.ptr(1), cap_table);
    builder.finish_message()
}

pub fn encode_void_return(answer_id: u32) -> Vec<u8> {
    let mut builder = Builder::new_message(7);
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 3);
    let ret = builder.alloc_struct(1, 1);
    builder.set_pointer(root.ptr(0), ret);
    builder.set_u32(ret.data, 0, answer_id);
    builder.set_u16(ret.data, 6, 0);
    let payload = builder.alloc_struct(0, 2);
    builder.set_pointer(ret.ptr(0), payload);
    let results = builder.alloc_struct(0, 0);
    builder.set_pointer(payload.ptr(0), results);
    let cap_table = builder.alloc_composite_list(1, 1, 0);
    builder.set_pointer(payload.ptr(1), cap_table);
    builder.finish_message()
}

pub fn encode_update_configuration_return(
    answer_id: u32,
    latest_applied_version: i32,
    error: &str,
) -> Vec<u8> {
    let mut builder = Builder::new_message(
        9 + if error.is_empty() {
            0
        } else {
            text_words(error)
        },
    );
    let root = builder.alloc_struct(1, 1);
    builder.set_root_pointer(root);
    builder.set_u16(root.data, 0, 3);
    let ret = builder.alloc_struct(1, 1);
    builder.set_pointer(root.ptr(0), ret);
    builder.set_u32(ret.data, 0, answer_id);
    builder.set_u16(ret.data, 6, 0);
    let payload = builder.alloc_struct(0, 2);
    builder.set_pointer(ret.ptr(0), payload);
    let response = builder.alloc_struct(1, 1);
    builder.set_pointer(payload.ptr(0), response);
    builder.set_u32(response.data, 0, latest_applied_version.cast_unsigned());
    if !error.is_empty() {
        let text = builder.alloc_text(error);
        builder.set_pointer(response.ptr(0), text);
    }
    let cap_table = builder.alloc_composite_list(1, 1, 0);
    builder.set_pointer(payload.ptr(1), cap_table);
    builder.finish_message()
}

pub fn decode_registration_return(message: &CapnpMessage) -> Result<RegistrationReturn, Error> {
    let view = MessageView::new(message.segment0()?);
    let root = view.root_struct()?;
    if view.u16_at(root.data, 0)? != 3 {
        return Err(Error::BadMessage);
    }
    let ret = view.read_struct(root.ptr(0))?.ok_or(Error::BadPointer)?;
    let answer_id = view.u32_at(ret.data, 0)?;
    match view.u16_at(ret.data, 6)? {
        1 => {
            let exc = view.read_struct(ret.ptr(0))?.ok_or(Error::BadPointer)?;
            let message = view.read_text(exc.ptr(0))?.unwrap_or_default();
            Ok(RegistrationReturn::Exception { answer_id, message })
        }
        0 => {
            let payload = view.read_struct(ret.ptr(0))?.ok_or(Error::BadPointer)?;
            let results = view.read_struct(payload.ptr(0))?.ok_or(Error::BadPointer)?;
            let response = view.read_struct(results.ptr(0))?.ok_or(Error::BadPointer)?;
            let which = view.u16_at(response.data, 0)?;
            let result = match which {
                1 => {
                    let details = view
                        .read_struct(response.ptr(0))?
                        .ok_or(Error::BadPointer)?;
                    let uuid = view.read_data(details.ptr(0))?.ok_or(Error::BadPointer)?;
                    if uuid.len() != 16 {
                        return Err(Error::BadMessage);
                    }
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&uuid);
                    RegistrationResult::ConnectionDetails(ConnectionDetails {
                        uuid: id,
                        location_name: view.read_text(details.ptr(1))?.unwrap_or_default(),
                        tunnel_is_remotely_managed: view.bit_at(details.data, 0)?,
                    })
                }
                0 => {
                    let error = view
                        .read_struct(response.ptr(0))?
                        .ok_or(Error::BadPointer)?;
                    RegistrationResult::Error(ConnectionError {
                        cause: view.read_text(error.ptr(0))?.unwrap_or_default(),
                        retry_after: view.u64_at(error.data, 0)?.cast_signed(),
                        should_retry: view.bit_at(error.data, 64)?,
                    })
                }
                other => return Err(Error::UnknownRegistrationResult(other)),
            };
            Ok(RegistrationReturn::Result { answer_id, result })
        }
        _ => Err(Error::BadMessage),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationReturn {
    Result {
        answer_id: u32,
        result: RegistrationResult,
    },
    Exception {
        answer_id: u32,
        message: String,
    },
}

pub fn encode_datagram_v3_registration(
    flags: u8,
    destination_port: u16,
    close_after_idle_seconds: u16,
    request_id: &[u8; 16],
    address: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 1 + 2 + 2 + 16 + address.len());
    out.push(DATAGRAM_V3_TYPE_REGISTRATION);
    out.push(flags);
    out.extend_from_slice(&destination_port.to_be_bytes());
    out.extend_from_slice(&close_after_idle_seconds.to_be_bytes());
    out.extend_from_slice(request_id);
    out.extend_from_slice(address);
    out
}

pub fn encode_datagram_v3_payload_into<'a>(
    request_id: &[u8; 16],
    payload: &[u8],
    out: &'a mut [u8],
) -> Option<&'a [u8]> {
    let end = 17usize.checked_add(payload.len())?;
    if out.len() < end {
        return None;
    }
    out[0] = DATAGRAM_V3_TYPE_PAYLOAD;
    out[1..17].copy_from_slice(&request_id[..]);
    out[17..end].copy_from_slice(payload);
    Some(&out[..end])
}

pub fn encode_datagram_v3_response(code: u8, request_id: &[u8; 16], message: &str) -> Vec<u8> {
    let bytes = message.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(20 + len);
    out.push(DATAGRAM_V3_TYPE_REGISTRATION_RESPONSE);
    out.push(code);
    out.extend_from_slice(request_id);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&bytes[..len]);
    out
}

fn text_words(text: &str) -> usize {
    (text.len() + 1).div_ceil(8)
}

fn data_words(bytes: &[u8]) -> usize {
    bytes.len().div_ceil(8)
}

struct Builder {
    buf: Vec<u8>,
    prefix_words: usize,
}

#[derive(Debug, Clone, Copy)]
struct StructRef {
    start: usize,
    data: usize,
    data_words: usize,
    ptrs: usize,
}

impl StructRef {
    fn ptr(&self, index: usize) -> usize {
        self.start + self.data_words + index
    }
}

#[derive(Debug, Clone, Copy)]
struct ListRef {
    start: usize,
    tag_start: usize,
    data: usize,
    ptrs: usize,
    count: usize,
    elem: u8,
}

impl ListRef {
    fn elem(&self, index: usize) -> StructRef {
        let start = self.start + index * (self.data + self.ptrs);
        StructRef {
            start,
            data: start,
            data_words: self.data,
            ptrs: self.ptrs,
        }
    }

    fn elem_ptr(&self, index: usize) -> usize {
        self.start + index
    }
}

#[derive(Debug, Clone, Copy)]
enum PointerKindInternal {
    Struct,
    List,
    Composite,
}

#[derive(Debug, Clone, Copy)]
struct PointerRef {
    kind: PointerKindInternal,
    start: usize,
    data: usize,
    ptrs: usize,
    len: usize,
    elem: u8,
}

impl From<StructRef> for PointerRef {
    fn from(value: StructRef) -> Self {
        Self {
            kind: PointerKindInternal::Struct,
            start: value.start,
            data: value.data_words,
            ptrs: value.ptrs,
            len: 0,
            elem: 0,
        }
    }
}

impl From<ListRef> for PointerRef {
    fn from(value: ListRef) -> Self {
        if value.elem == 7 {
            Self {
                kind: PointerKindInternal::Composite,
                start: value.tag_start,
                data: value.data,
                ptrs: value.ptrs,
                len: value.count,
                elem: 0,
            }
        } else {
            Self {
                kind: PointerKindInternal::List,
                start: value.start,
                data: 0,
                ptrs: 0,
                len: value.count,
                elem: value.elem,
            }
        }
    }
}

impl Builder {
    fn new_message(body_words: usize) -> Self {
        Self::new(1, body_words)
    }

    fn new_stream(body_words: usize) -> Self {
        Self::new(2, body_words)
    }

    fn new(prefix_words: usize, body_words: usize) -> Self {
        let total_words = prefix_words + 1 + body_words;
        let mut buf = Vec::with_capacity(total_words * 8);
        buf.resize((prefix_words + 1) * 8, 0);
        Self { buf, prefix_words }
    }

    fn words(&self) -> usize {
        self.buf.len() / 8
    }

    fn alloc_words(&mut self, count: usize) -> usize {
        let start = self.words();
        self.buf.resize(self.buf.len() + count * 8, 0);
        start
    }

    fn alloc_struct(&mut self, data: usize, ptrs: usize) -> StructRef {
        let start = self.alloc_words(data + ptrs);
        StructRef {
            start,
            data: start,
            data_words: data,
            ptrs,
        }
    }

    fn alloc_composite_list(&mut self, data: usize, ptrs: usize, count: usize) -> ListRef {
        let stride = data + ptrs;
        let tag_start = self.alloc_words(1 + count * stride);
        let tag = ((count as u64) << 2) | ((data as u64) << 32) | ((ptrs as u64) << 48);
        self.set_word_raw(tag_start, 0, tag);
        ListRef {
            start: tag_start + 1,
            tag_start,
            data,
            ptrs,
            count,
            elem: 7,
        }
    }

    fn alloc_pointer_list(&mut self, count: usize) -> ListRef {
        let start = self.alloc_words(count);
        ListRef {
            start,
            tag_start: start,
            data: 0,
            ptrs: 1,
            count,
            elem: 6,
        }
    }

    fn alloc_text(&mut self, text: &str) -> PointerRef {
        let bytes = text.as_bytes();
        let count = bytes.len() + 1;
        let start = self.alloc_words(count.div_ceil(8));
        let at = start * 8;
        self.buf[at..at + bytes.len()].copy_from_slice(bytes);
        PointerRef {
            kind: PointerKindInternal::List,
            start,
            data: 0,
            ptrs: 0,
            len: count,
            elem: 2,
        }
    }

    fn alloc_data(&mut self, data: &[u8]) -> PointerRef {
        self.alloc_byte_list(data)
    }

    fn alloc_byte_list(&mut self, bytes: &[u8]) -> PointerRef {
        let count = bytes.len();
        let start = self.alloc_words(count.div_ceil(8));
        let at = start * 8;
        self.buf[at..at + count].copy_from_slice(bytes);
        PointerRef {
            kind: PointerKindInternal::List,
            start,
            data: 0,
            ptrs: 0,
            len: count,
            elem: 2,
        }
    }

    fn set_capability_pointer(&mut self, ptr_word: usize, index: u32) {
        self.set_word_raw(ptr_word, 0, 3u64 | (u64::from(index) << 2));
    }

    fn set_root_pointer(&mut self, target: StructRef) {
        let ptr_word = self.prefix_words;
        let ptr = i64::try_from(ptr_word).expect("a message word fits an offset") + 1;
        let off = i64::try_from(target.start).expect("a message word fits an offset") - ptr;
        let raw = (((off as u64) & 0x3fff_ffff) << 2)
            | ((target.data_words as u64) << 32)
            | ((target.ptrs as u64) << 48);
        self.set_word_raw(ptr_word, 0, raw);
    }

    fn set_pointer<P: Into<PointerRef>>(&mut self, ptr_word: usize, target: P) {
        let target = target.into();
        let ptr = i64::try_from(ptr_word).expect("a message word fits an offset") + 1;
        let off = i64::try_from(target.start).expect("a message word fits an offset") - ptr;
        let off = ((off as u64) & 0x3fff_ffff) << 2;
        let raw = match target.kind {
            PointerKindInternal::Struct => {
                off | ((target.data as u64) << 32) | ((target.ptrs as u64) << 48)
            }
            PointerKindInternal::List => {
                off | 1 | ((target.elem as u64) << 32) | ((target.len as u64) << 35)
            }
            PointerKindInternal::Composite => {
                let content_words = target.len * (target.data + target.ptrs);
                off | 1 | (7u64 << 32) | ((content_words as u64) << 35)
            }
        };
        self.set_word_raw(ptr_word, 0, raw);
    }

    fn set_word_raw(&mut self, index: usize, byte: usize, value: u64) {
        let at = index * 8 + byte;
        self.buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u64(&mut self, index: usize, byte: usize, value: u64) {
        self.set_word_raw(index, byte, value);
    }

    fn set_u32(&mut self, index: usize, byte: usize, value: u32) {
        let at = index * 8 + byte;
        self.buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u16(&mut self, index: usize, byte: usize, value: u16) {
        let at = index * 8 + byte;
        self.buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u8(&mut self, index: usize, byte: usize, value: u8) {
        self.buf[index * 8 + byte] = value;
    }

    fn set_bit(&mut self, index: usize, bit: usize, value: bool) {
        if !value {
            return;
        }
        let byte = bit / 8;
        let at = index * 8 + byte;
        self.buf[at] |= 1 << (bit % 8);
    }

    fn finish_message(mut self) -> Vec<u8> {
        debug_assert_eq!(self.buf.len(), self.buf.capacity());
        let segment_words = self.words() - self.prefix_words;
        let header = (segment_words as u64) << 32;
        self.set_word_raw(self.prefix_words - 1, 0, header);
        self.buf
    }

    fn finish_stream(mut self, signature: [u8; 6]) -> Vec<u8> {
        debug_assert_eq!(self.prefix_words, 2);
        self.buf[..6].copy_from_slice(&signature);
        self.buf[6..8].copy_from_slice(&PROTOCOL_VERSION);
        self.finish_message()
    }
}

struct MessageView<'a> {
    seg: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
struct ViewStruct {
    data: usize,
    data_words: usize,
}

#[derive(Debug, Clone, Copy)]
struct ViewList {
    start: usize,
    data: usize,
    ptrs: usize,
    count: usize,
}

impl ViewStruct {
    fn ptr(&self, index: usize) -> usize {
        self.data + self.data_words + index
    }
}

impl<'a> MessageView<'a> {
    fn new(seg: &'a [u8]) -> Self {
        Self { seg }
    }

    fn word(&self, index: usize) -> Result<u64, Error> {
        let at = index.checked_mul(8).ok_or(Error::BadPointer)?;
        let end = at.checked_add(8).ok_or(Error::BadPointer)?;
        if end > self.seg.len() {
            return Err(Error::BadPointer);
        }
        Ok(u64::from_le_bytes(self.seg[at..end].try_into().unwrap()))
    }

    fn words(&self) -> usize {
        self.seg.len() / 8
    }

    fn u16_at(&self, word: usize, byte: usize) -> Result<u16, Error> {
        let at = word
            .checked_mul(8)
            .and_then(|v| v.checked_add(byte))
            .ok_or(Error::BadPointer)?;
        let end = at.checked_add(2).ok_or(Error::BadPointer)?;
        if end > self.seg.len() {
            return Err(Error::BadPointer);
        }
        Ok(u16::from_le_bytes(self.seg[at..end].try_into().unwrap()))
    }

    fn u32_at(&self, word: usize, byte: usize) -> Result<u32, Error> {
        let at = word
            .checked_mul(8)
            .and_then(|v| v.checked_add(byte))
            .ok_or(Error::BadPointer)?;
        let end = at.checked_add(4).ok_or(Error::BadPointer)?;
        if end > self.seg.len() {
            return Err(Error::BadPointer);
        }
        Ok(u32::from_le_bytes(self.seg[at..end].try_into().unwrap()))
    }

    fn u64_at(&self, word: usize, byte: usize) -> Result<u64, Error> {
        if byte != 0 {
            return Err(Error::BadPointer);
        }
        self.word(word)
    }

    fn bit_at(&self, word: usize, bit: usize) -> Result<bool, Error> {
        let at = word
            .checked_mul(8)
            .and_then(|v| v.checked_add(bit / 8))
            .ok_or(Error::BadPointer)?;
        if at >= self.seg.len() {
            return Err(Error::BadPointer);
        }
        Ok(((self.seg[at] >> (bit % 8)) & 1) != 0)
    }

    fn signed_offset(raw: u64) -> i64 {
        let offset = ((raw >> 2) & 0x3fff_ffff).cast_signed();
        if offset >= (1 << 29) {
            offset - (1 << 30)
        } else {
            offset
        }
    }

    fn target(ptr_word: usize, raw: u64) -> Result<usize, Error> {
        let target = i64::try_from(ptr_word).expect("a message word fits an offset")
            + 1
            + Self::signed_offset(raw);
        usize::try_from(target).map_err(|_| Error::BadPointer)
    }

    fn read_struct(&self, ptr_word: usize) -> Result<Option<ViewStruct>, Error> {
        let raw = self.word(ptr_word)?;
        if raw == 0 {
            return Ok(None);
        }
        match raw & 3 {
            0 => {
                let start = Self::target(ptr_word, raw)?;
                let data_words = ((raw >> 32) & 0xffff) as usize;
                let ptrs = ((raw >> 48) & 0xffff) as usize;
                let end = start
                    .checked_add(data_words)
                    .and_then(|value| value.checked_add(ptrs))
                    .ok_or(Error::BadPointer)?;
                if end > self.words() {
                    return Err(Error::BadPointer);
                }
                Ok(Some(ViewStruct {
                    data: start,
                    data_words,
                }))
            }
            1 => {
                let elem = ((raw >> 32) & 7) as u8;
                let count_words = (raw >> 35) as usize;
                let start = Self::target(ptr_word, raw)?;
                if elem != 7 {
                    if start
                        .checked_add(count_words)
                        .is_none_or(|end| end > self.words())
                    {
                        return Err(Error::BadPointer);
                    }
                    return Err(Error::BadList);
                }
                let tag = self.word(start)?;
                if tag & 3 != 0 {
                    return Err(Error::BadPointer);
                }
                let data_words = ((tag >> 32) & 0xffff) as usize;
                let ptrs = ((tag >> 48) & 0xffff) as usize;
                let stride = data_words + ptrs;
                let element_count = ((tag >> 2) & 0x3fff_ffff) as usize;
                let count = if stride > 0 && count_words.is_multiple_of(stride) {
                    count_words / stride
                } else {
                    element_count
                };
                let end = start
                    .checked_add(1)
                    .and_then(|value| value.checked_add(count.checked_mul(stride)?))
                    .ok_or(Error::BadPointer)?;
                if end > self.words() {
                    return Err(Error::BadPointer);
                }
                Ok(Some(ViewStruct {
                    data: start + 1,
                    data_words,
                }))
            }
            2 => Err(Error::UnsupportedFarPointer),
            _ => Ok(None),
        }
    }

    fn root_struct(&self) -> Result<ViewStruct, Error> {
        self.read_struct(0)?.ok_or(Error::BadPointer)
    }

    fn read_text(&self, ptr_word: usize) -> Result<Option<String>, Error> {
        let raw = self.word(ptr_word)?;
        if raw == 0 {
            return Ok(None);
        }
        if raw & 3 != 1 || ((raw >> 32) & 7) != 2 {
            return Err(Error::BadPointer);
        }
        let count = (raw >> 35) as usize;
        let start = Self::target(ptr_word, raw)?;
        let at = start.checked_mul(8).ok_or(Error::BadPointer)?;
        let end = at.checked_add(count).ok_or(Error::BadPointer)?;
        if end > self.seg.len() {
            return Err(Error::BadPointer);
        }
        let mut bytes = &self.seg[at..end];
        if bytes.last() == Some(&0) {
            bytes = &bytes[..bytes.len() - 1];
        }
        String::from_utf8(bytes.to_vec())
            .map(Some)
            .map_err(|_| Error::BadText)
    }

    fn read_data(&self, ptr_word: usize) -> Result<Option<Vec<u8>>, Error> {
        let raw = self.word(ptr_word)?;
        if raw == 0 {
            return Ok(None);
        }
        if raw & 3 != 1 || ((raw >> 32) & 7) != 2 {
            return Err(Error::BadPointer);
        }
        let count = (raw >> 35) as usize;
        let start = Self::target(ptr_word, raw)?;
        let at = start.checked_mul(8).ok_or(Error::BadPointer)?;
        let end = at.checked_add(count).ok_or(Error::BadPointer)?;
        if end > self.seg.len() {
            return Err(Error::BadPointer);
        }
        Ok(Some(self.seg[at..end].to_vec()))
    }

    fn read_composite(&self, ptr_word: usize) -> Result<Option<ViewList>, Error> {
        let raw = self.word(ptr_word)?;
        if raw == 0 {
            return Ok(None);
        }
        if raw & 3 != 1 || ((raw >> 32) & 7) != 7 {
            return Err(Error::BadPointer);
        }
        let tag_word = Self::target(ptr_word, raw)?;
        let tag = self.word(tag_word)?;
        if tag & 3 != 0 {
            return Err(Error::BadList);
        }
        let data = ((tag >> 32) & 0xffff) as usize;
        let ptrs = ((tag >> 48) & 0xffff) as usize;
        let stride = data + ptrs;
        let content_words = (raw >> 35) as usize;
        if stride == 0 {
            return Err(Error::BadList);
        }
        if !content_words.is_multiple_of(stride) {
            return Err(Error::BadList);
        }
        let count = content_words / stride;
        let end = tag_word
            .checked_add(1)
            .and_then(|value| value.checked_add(count.checked_mul(stride)?))
            .ok_or(Error::BadPointer)?;
        if end > self.words() {
            return Err(Error::BadPointer);
        }
        Ok(Some(ViewList {
            start: tag_word + 1,
            data,
            ptrs,
            count,
        }))
    }
}

impl ViewList {
    fn elem(&self, index: usize) -> ViewStruct {
        let start = self.start + index * (self.data + self.ptrs);
        ViewStruct {
            data: start,
            data_words: self.data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_register_call() -> Vec<u8> {
        let mut builder = Builder::new_message(18);
        let root = builder.alloc_struct(1, 1);
        builder.set_root_pointer(root);
        builder.set_u16(root.data, 0, 2);
        let call = builder.alloc_struct(2, 2);
        builder.set_pointer(root.ptr(0), call);
        builder.set_u32(call.data, 0, 9);
        builder.set_u16(call.data, 4, 0);
        builder.set_u64(call.data + 1, 0, SESSION_MANAGER_INTERFACE_ID);
        let payload = builder.alloc_struct(0, 2);
        builder.set_pointer(call.ptr(1), payload);
        let params = builder.alloc_struct(2, 3);
        builder.set_pointer(payload.ptr(0), params);
        builder.set_u16(params.data, 0, 443);
        builder.set_u64(params.data + 1, 0, 123_456);
        let id = builder.alloc_data(&[7u8; 16]);
        builder.set_pointer(params.ptr(0), id);
        let ip = builder.alloc_data(&[192, 0, 2, 4]);
        builder.set_pointer(params.ptr(1), ip);
        let trace = builder.alloc_text("");
        builder.set_pointer(params.ptr(2), trace);
        let cap_table = builder.alloc_composite_list(1, 1, 0);
        builder.set_pointer(payload.ptr(1), cap_table);
        builder.finish_message()
    }

    #[test]
    fn decodes_register_udp_session_call() {
        let message = CapnpMessage::parse(&encode_register_call()).unwrap();
        let call = decode_session_manager_call(&message).unwrap().unwrap();
        assert_eq!(
            call,
            SessionManagerCall::Register {
                question_id: 9,
                session_id: [7u8; 16],
                dst_ip: vec![192, 0, 2, 4],
                dst_port: 443,
                close_after_idle_hint: 123_456,
            }
        );
    }

    #[test]
    fn update_configuration_return_has_direct_result() {
        let message =
            CapnpMessage::parse(&encode_update_configuration_return(7, 42, "oops")).unwrap();
        let view = MessageView::new(message.segment0().unwrap());
        let root = view.root_struct().unwrap();
        assert_eq!(view.u16_at(root.data, 0).unwrap(), 3);
        let ret = view.read_struct(root.ptr(0)).unwrap().unwrap();
        assert_eq!(view.u32_at(ret.data, 0).unwrap(), 7);
        let payload = view.read_struct(ret.ptr(0)).unwrap().unwrap();
        let response = view.read_struct(payload.ptr(0)).unwrap().unwrap();
        assert_eq!(view.u32_at(response.data, 0).unwrap(), 42);
        assert_eq!(view.read_text(response.ptr(0)).unwrap().unwrap(), "oops");
    }

    #[test]
    fn register_udp_session_return_nests_result_and_error() {
        let message = CapnpMessage::parse(&encode_register_udp_session_return(4, "nope")).unwrap();
        let view = MessageView::new(message.segment0().unwrap());
        let root = view.root_struct().unwrap();
        let ret = view.read_struct(root.ptr(0)).unwrap().unwrap();
        assert_eq!(view.u32_at(ret.data, 0).unwrap(), 4);
        let payload = view.read_struct(ret.ptr(0)).unwrap().unwrap();
        let results = view.read_struct(payload.ptr(0)).unwrap().unwrap();
        let response = view.read_struct(results.ptr(0)).unwrap().unwrap();
        assert_eq!(view.read_text(response.ptr(0)).unwrap().unwrap(), "nope");
    }

    #[test]
    fn void_return_has_empty_results() {
        let message = CapnpMessage::parse(&encode_void_return(11)).unwrap();
        let view = MessageView::new(message.segment0().unwrap());
        let root = view.root_struct().unwrap();
        let ret = view.read_struct(root.ptr(0)).unwrap().unwrap();
        assert_eq!(view.u32_at(ret.data, 0).unwrap(), 11);
        let payload = view.read_struct(ret.ptr(0)).unwrap().unwrap();
        let results = view.read_struct(payload.ptr(0)).unwrap().unwrap();
        assert_eq!(results.data_words, 0);
    }
}
