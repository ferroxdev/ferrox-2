use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Ipv6Addr;

use bytes::Bytes;
use sha2::Digest as _;

pub const VERSION: u8 = 0x10;
pub const HEADER_SIZE: usize = 4;
pub const MAX_PACKET_SIZE: usize = 0x0fff;

pub const DATA: u16 = 0;
pub const CALL_CONNECT_REQUEST: u16 = 1;
pub const CALL_CONNECT_ACK: u16 = 2;
pub const CALL_CONNECT_NAK: u16 = 3;
pub const CALL_CONNECTED: u16 = 4;
pub const CALL_ABORT: u16 = 5;
pub const CALL_DISCONNECT: u16 = 6;
pub const CALL_DISCONNECT_ACK: u16 = 7;
pub const ECHO_REQUEST: u16 = 8;
pub const ECHO_RESPONSE: u16 = 9;

pub const ATTRIBUTE_PROTOCOL_ID: u8 = 1;
pub const ATTRIBUTE_STATUS_INFO: u8 = 2;
pub const ATTRIBUTE_CRYPTO_BINDING: u8 = 3;
pub const ATTRIBUTE_CRYPTO_BINDING_REQUEST: u8 = 4;

const STATUS_NO_ERROR: u32 = 0;
const STATUS_DUPLICATE_ATTRIBUTE: u32 = 1;
const STATUS_UNRECOGNIZED_ATTRIBUTE: u32 = 2;
const STATUS_INVALID_LENGTH: u32 = 3;
pub const STATUS_UNSUPPORTED_VALUE: u32 = 4;
pub const STATUS_UNEXPECTED_FRAME: u32 = 5;
pub const STATUS_RETRY_COUNT_EXCEEDED: u32 = 6;
pub const STATUS_INVALID_FRAME: u32 = 7;
pub const STATUS_TIMEOUT: u32 = 8;
const STATUS_UNEXPECTED_ATTRIBUTE: u32 = 9;
const STATUS_MISSING_ATTRIBUTE: u32 = 10;
const STATUS_UNEXPECTED_STATUS: u32 = 11;

const HASH_SHA1: u8 = 1;
const HASH_SHA256: u8 = 2;

const DUPLEX_METHOD: &str = "SSTP_DUPLEX_POST";
const DUPLEX_PATH: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
const CONTENT_LENGTH: &str = "Content-Length: 18446744073709551615\r\n";
const READ_BUFFER: usize = 64 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(String),
    Timeout,
    InvalidControl(String),
    RequestRejected,
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) | Self::InvalidControl(message) | Self::Other(message) => {
                f.write_str(message)
            }
            Self::Timeout => f.write_str("SSTP stream timed out"),
            Self::RequestRejected => f.write_str("SSTP connect request rejected"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        if crate::tls::TlsError::is_timeout(&error) {
            Self::Timeout
        } else {
            Self::Io(error.to_string())
        }
    }
}

impl From<Error> for String {
    fn from(error: Error) -> Self {
        error.to_string()
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn format_host(host: &str) -> String {
    let ipv6 = match host.split_once('%') {
        Some((address, zone)) => !zone.is_empty() && address.parse::<Ipv6Addr>().is_ok(),
        None => host.parse::<Ipv6Addr>().is_ok(),
    };
    if ipv6 {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

pub fn correlation_id() -> String {
    let mut id = [0u8; 16];
    let _ = getrandom::fill(&mut id);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[0],
        id[1],
        id[2],
        id[3],
        id[4],
        id[5],
        id[6],
        id[7],
        id[8],
        id[9],
        id[10],
        id[11],
        id[12],
        id[13],
        id[14],
        id[15]
    )
}

fn read_http_line<R: BufRead>(reader: &mut R) -> Result<String> {
    const MAX_LINE: u64 = 8 * 1024;
    let mut line = String::new();
    let read = reader.by_ref().take(MAX_LINE + 1).read_line(&mut line)?;
    if read == 0 {
        return Err(Error::Other("unexpected end of HTTP handshake".to_owned()));
    }
    if !line.ends_with('\n') || line.len() as u64 > MAX_LINE {
        return Err(Error::Other("HTTP handshake line is too long".to_owned()));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn read_http_headers<R: BufRead>(reader: &mut R) -> Result<()> {
    loop {
        if read_http_line(reader)?.is_empty() {
            return Ok(());
        }
    }
}

fn request_path(target: &str) -> Option<Vec<u8>> {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let path = if path.starts_with('/') {
        path
    } else {
        let (_, rest) = path.split_once("://")?;
        let slash = rest.find('/')?;
        &rest[slash..]
    };
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = bytes
                    .get(index + 1)
                    .and_then(|byte| char::from(*byte).to_digit(16))?;
                let low = bytes
                    .get(index + 2)
                    .and_then(|byte| char::from(*byte).to_digit(16))?;
                decoded.push(u8::try_from((high << 4) | low).ok()?);
                index += 3;
            }
            b'#' => return None,
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    Some(decoded)
}

fn http_date() -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[usize::from(now.weekday().number_days_from_sunday())],
        now.day(),
        MONTHS[usize::from(u8::from(now.month())) - 1],
        now.year(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

pub struct Conn<S> {
    io: S,
    buf: Bytes,
    scratch: Vec<u8>,
    out: Vec<u8>,
    nonce: [u8; 32],
    hash_protocol: u8,
}

impl<S> fmt::Debug for Conn<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn")
            .field("hash_protocol", &self.hash_protocol)
            .finish_non_exhaustive()
    }
}

impl<S> Conn<S> {
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn test(io: S) -> Self {
        Self {
            io,
            buf: Bytes::new(),
            scratch: vec![0u8; READ_BUFFER],
            out: Vec::new(),
            nonce: [0; 32],
            hash_protocol: 0,
        }
    }

    fn from_reader(reader: BufReader<S>) -> Self {
        let buf = Bytes::copy_from_slice(reader.buffer());
        let io = reader.into_inner();
        Self {
            io,
            buf,
            scratch: vec![0u8; READ_BUFFER],
            out: Vec::new(),
            nonce: [0; 32],
            hash_protocol: 0,
        }
    }
}

impl<S: Read + Write> Conn<S> {
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.io
    }

    pub fn client_handshake(mut io: S, host: &str) -> Result<Self> {
        let request = format!(
            "{DUPLEX_METHOD} {DUPLEX_PATH} HTTP/1.1\r\n{CONTENT_LENGTH}Host: {}\r\nSSTPCORRELATIONID: {{{}}}\r\n\r\n",
            format_host(host),
            correlation_id()
        );
        io.write_all(request.as_bytes())?;
        io.flush()?;
        let mut reader = BufReader::with_capacity(READ_BUFFER, io);
        loop {
            let line = read_http_line(&mut reader)?;
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 2 || !fields[0].starts_with("HTTP/1.") {
                return Err(Error::Other(format!("invalid SSTP HTTP response: {line}")));
            }
            read_http_headers(&mut reader)?;
            match fields[1] {
                "100" => {}
                "200" => return Ok(Self::from_reader(reader)),
                _ => return Err(Error::Other(format!("SSTP HTTP request failed: {line}"))),
            }
        }
    }

    pub fn server_handshake(io: S) -> Result<Self> {
        let mut reader = BufReader::with_capacity(READ_BUFFER, io);
        let line = read_http_line(&mut reader)?;
        read_http_headers(&mut reader)?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 3 || fields[2] != "HTTP/1.1" {
            reader.get_mut().write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Err(Error::Other(format!("invalid SSTP HTTP request: {line}")));
        }
        let Some(path) = request_path(fields[1]) else {
            reader.get_mut().write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Err(Error::Other(format!(
                "unexpected SSTP HTTP request: {line}"
            )));
        };
        if !fields[0].eq_ignore_ascii_case(DUPLEX_METHOD)
            || !path.eq_ignore_ascii_case(DUPLEX_PATH.as_bytes())
        {
            reader.get_mut().write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            return Err(Error::Other(format!(
                "unexpected SSTP HTTP request: {line}"
            )));
        }
        reader.get_mut().write_all(
            format!(
                "HTTP/1.1 200 OK\r\n{CONTENT_LENGTH}Date: {}\r\n\r\n",
                http_date()
            )
            .as_bytes(),
        )?;
        reader.get_mut().flush()?;
        Ok(Self::from_reader(reader))
    }

    fn fill(&mut self, need: usize) -> Result<()> {
        while self.buf.len() < need {
            let carry = self.buf.len();
            if carry == self.scratch.len() {
                return Err(Error::Other("SSTP read buffer is full".to_owned()));
            }
            self.scratch[..carry].copy_from_slice(&self.buf);
            match self.io.read(&mut self.scratch[carry..]) {
                Ok(0) => {
                    self.buf = Bytes::new();
                    return Err(Error::Other("unexpected end of SSTP stream".to_owned()));
                }
                Ok(size) => {
                    self.buf = Bytes::copy_from_slice(&self.scratch[..carry + size]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn read_packet_raw(&mut self) -> Result<(u16, Bytes)> {
        self.fill(HEADER_SIZE)?;
        if self.buf[0] != VERSION {
            let version = self.buf[0];
            self.buf = Bytes::new();
            return Err(Error::Other(format!("unsupported SSTP version: {version}")));
        }
        let length = usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]])) & MAX_PACKET_SIZE;
        if length < HEADER_SIZE {
            self.buf = Bytes::new();
            return Err(Error::Other(format!(
                "invalid SSTP packet length: {length}"
            )));
        }
        self.fill(length)?;
        let packet = self.buf.split_to(length);
        let control = packet[1] & 1 != 0;
        if !control {
            return Ok((DATA, packet.slice(HEADER_SIZE..)));
        }
        if length < 8 {
            self.buf = Bytes::new();
            return Err(Error::InvalidControl("short control header".to_owned()));
        }
        let message = u16::from_be_bytes([packet[4], packet[5]]);
        if message == DATA || message > ECHO_RESPONSE {
            self.buf = Bytes::new();
            return Err(Error::InvalidControl(format!(
                "unknown message type: {message}"
            )));
        }
        if message >= CALL_DISCONNECT_ACK && u16::from_be_bytes([packet[6], packet[7]]) != 0 {
            self.buf = Bytes::new();
            return Err(Error::InvalidControl(format!(
                "unexpected attributes in message {message}"
            )));
        }
        Ok((message, packet))
    }

    pub fn read_packet(&mut self) -> Result<(u16, Bytes)> {
        self.read_packet_raw()
    }

    pub fn poll_packet(&mut self) -> Result<Option<(u16, Bytes)>> {
        match self.read_packet_raw() {
            Err(Error::Timeout) => Ok(None),
            Ok(packet) => Ok(Some(packet)),
            Err(error) => Err(error),
        }
    }

    fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.io.write_all(frame)?;
        self.io.flush()?;
        Ok(())
    }

    pub fn write_data(&mut self, payload: &[u8]) -> Result<()> {
        self.write_data_batch(std::iter::once(payload))
    }

    pub fn begin_data(&mut self) {
        self.out.clear();
    }

    pub fn push_data(&mut self, encode: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
        let start = self.out.len();
        self.out.extend_from_slice(&[VERSION, 0, 0, 0]);
        encode(&mut self.out);
        let length = self.out.len() - start;
        if length > MAX_PACKET_SIZE {
            self.out.truncate(start);
            return Err(Error::Other(format!(
                "SSTP data packet exceeds maximum length: {length}"
            )));
        }
        self.out[start + 2..start + 4].copy_from_slice(&(length as u16).to_be_bytes());
        Ok(())
    }

    pub fn flush_data(&mut self) -> Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        self.io.write_all(self.out.as_slice())?;
        self.io.flush()?;
        Ok(())
    }

    pub fn write_data_batch<'a>(
        &mut self,
        payloads: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<()> {
        self.begin_data();
        for payload in payloads {
            let length = HEADER_SIZE + payload.len();
            if length > MAX_PACKET_SIZE {
                self.out.clear();
                return Err(Error::Other(format!(
                    "SSTP data packet exceeds maximum length: {length}"
                )));
            }
            self.out.push(VERSION);
            self.out.push(0);
            self.out.extend_from_slice(&(length as u16).to_be_bytes());
            self.out.extend_from_slice(payload);
        }
        self.flush_data()
    }

    pub fn write_control(&mut self, message: u16) -> Result<()> {
        match message {
            CALL_CONNECT_REQUEST => {
                let frame = control_packet(message, &[(ATTRIBUTE_PROTOCOL_ID, vec![0, 1])]);
                self.write_frame(&frame)
            }
            CALL_CONNECT_ACK => {
                let _ = getrandom::fill(&mut self.nonce);
                let mut request = vec![0u8; 36];
                request[3] = HASH_SHA1 | HASH_SHA256;
                request[4..36].copy_from_slice(&self.nonce);
                let frame = control_packet(message, &[(ATTRIBUTE_CRYPTO_BINDING_REQUEST, request)]);
                self.write_frame(&frame)
            }
            _ => self.write_frame(&control_packet(message, &[])),
        }
    }

    pub fn write_status(&mut self, message: u16, id: u8, status: u32) -> Result<()> {
        let frame = control_packet(message, &[status_attribute(id, status, &[])]);
        self.write_frame(&frame)
    }

    pub fn check_request(&mut self, frame: &[u8]) -> Result<()> {
        let attributes = parse_attributes(frame)?;
        let mut seen = [false; 256];
        let mut rejected = Vec::new();
        for (id, value) in attributes {
            let mut proposed = value.as_slice();
            let status = if seen[usize::from(id)] {
                STATUS_DUPLICATE_ATTRIBUTE
            } else if id == ATTRIBUTE_PROTOCOL_ID {
                if value.len() != 2 {
                    STATUS_INVALID_LENGTH
                } else if u16::from_be_bytes([value[0], value[1]]) != 1 {
                    STATUS_UNSUPPORTED_VALUE
                } else {
                    STATUS_NO_ERROR
                }
            } else if id == ATTRIBUTE_STATUS_INFO {
                match decode_status(&value) {
                    None => STATUS_INVALID_LENGTH,
                    Some((_, code)) if code != STATUS_NO_ERROR => STATUS_UNEXPECTED_STATUS,
                    Some(_) => STATUS_NO_ERROR,
                }
            } else {
                proposed = &[];
                STATUS_UNRECOGNIZED_ATTRIBUTE
            };
            seen[usize::from(id)] = true;
            if status != STATUS_NO_ERROR {
                rejected.push(status_attribute(id, status, proposed));
            }
        }
        if !seen[usize::from(ATTRIBUTE_PROTOCOL_ID)] {
            rejected.push(status_attribute(
                ATTRIBUTE_PROTOCOL_ID,
                STATUS_MISSING_ATTRIBUTE,
                &[],
            ));
        }
        if rejected.is_empty() {
            return Ok(());
        }
        let response = control_packet(CALL_CONNECT_NAK, &rejected);
        if response.len() > MAX_PACKET_SIZE {
            return Err(Error::InvalidControl(
                "SSTP connect rejection exceeds maximum length".to_owned(),
            ));
        }
        self.write_frame(&response)?;
        Err(Error::RequestRejected)
    }

    pub fn check_ack(&mut self, frame: &[u8]) -> Result<()> {
        let request = binding_value(frame, ATTRIBUTE_CRYPTO_BINDING_REQUEST, 36)?;
        let flags = request[3];
        if flags & HASH_SHA256 != 0 {
            self.hash_protocol = HASH_SHA256;
        } else if flags & HASH_SHA1 != 0 {
            self.hash_protocol = HASH_SHA1;
        } else {
            return Err(Error::Other(format!(
                "unsupported SSTP hash protocols: {flags}"
            )));
        }
        self.nonce.copy_from_slice(&request[4..36]);
        Ok(())
    }

    pub fn send_connected(&mut self, certificate: &[u8], hlak: &[u8; 32]) -> Result<()> {
        let algorithm = if self.hash_protocol == HASH_SHA1 {
            HashAlgorithm::Sha1
        } else {
            HashAlgorithm::Sha256
        };
        let mut binding = vec![0u8; 100];
        binding[3] = self.hash_protocol;
        binding[4..36].copy_from_slice(&self.nonce);
        let certificate_hash = hash_digest(algorithm, certificate);
        binding[36..36 + certificate_hash.len()].copy_from_slice(&certificate_hash);
        let mut frame = control_packet(CALL_CONNECTED, &[(ATTRIBUTE_CRYPTO_BINDING, binding)]);
        let mac = compound_mac(algorithm, hlak, &frame);
        let offset = frame.len() - 32;
        frame[offset..offset + mac.len()].copy_from_slice(&mac);
        self.write_frame(&frame)
    }

    pub fn verify_connected(
        &mut self,
        frame: &[u8],
        certificate: &[u8],
        hlak: &[u8; 32],
    ) -> Result<()> {
        let binding = binding_value(frame, ATTRIBUTE_CRYPTO_BINDING, 100)?;
        let algorithm = match binding[3] {
            HASH_SHA256 => HashAlgorithm::Sha256,
            HASH_SHA1 => HashAlgorithm::Sha1,
            value => {
                return Err(Error::Other(format!(
                    "unsupported SSTP hash protocol: {value}"
                )));
            }
        };
        if binding[4..36] != self.nonce[..] {
            return Err(Error::Other(
                "SSTP crypto binding nonce mismatch".to_owned(),
            ));
        }
        let certificate_hash = hash_digest(algorithm, certificate);
        if binding[36..36 + certificate_hash.len()] != certificate_hash[..] {
            return Err(Error::Other("SSTP certificate hash mismatch".to_owned()));
        }
        let mut zeroed = frame.to_vec();
        let mac_offset = zeroed.len() - 32;
        let received = zeroed[mac_offset..].to_vec();
        zeroed[mac_offset..].fill(0);
        let expected = compound_mac(algorithm, hlak, &zeroed);
        if received[..expected.len()] != expected[..] {
            return Err(Error::Other("SSTP compound MAC mismatch".to_owned()));
        }
        Ok(())
    }
}

pub fn status_error(frame: &[u8]) -> Result<()> {
    validate_status_attributes(frame)?;
    match u16::from_be_bytes([frame[4], frame[5]]) {
        CALL_ABORT => Err(Error::Other("peer aborted SSTP call".to_owned())),
        CALL_CONNECT_NAK => Err(Error::Other(
            "peer rejected SSTP connect request".to_owned(),
        )),
        _ => Ok(()),
    }
}

fn validate_status_attributes(frame: &[u8]) -> Result<()> {
    for (id, value) in parse_attributes(frame)? {
        if id == ATTRIBUTE_STATUS_INFO {
            let (attribute_id, status) = decode_status(&value)
                .ok_or_else(|| Error::InvalidControl("short SSTP status".to_owned()))?;
            if status != STATUS_NO_ERROR {
                return Err(status_error_value(attribute_id, status));
            }
        }
    }
    Ok(())
}

fn status_error_value(attribute_id: u8, status: u32) -> Error {
    let reason = match status {
        STATUS_DUPLICATE_ATTRIBUTE => "duplicate attribute",
        STATUS_UNRECOGNIZED_ATTRIBUTE => "unrecognized attribute",
        STATUS_INVALID_LENGTH => "invalid attribute length",
        STATUS_UNSUPPORTED_VALUE => "unsupported value",
        STATUS_UNEXPECTED_FRAME => "unexpected frame",
        STATUS_RETRY_COUNT_EXCEEDED => "retry count exceeded",
        STATUS_INVALID_FRAME => "invalid frame",
        STATUS_TIMEOUT => "negotiation timeout",
        STATUS_UNEXPECTED_ATTRIBUTE => "unexpected attribute",
        STATUS_MISSING_ATTRIBUTE => "missing required attribute",
        STATUS_UNEXPECTED_STATUS => "unexpected status",
        _ => return Error::Other(format!("SSTP peer status {status}")),
    };
    if attribute_id != 0 {
        Error::Other(format!(
            "SSTP peer reported {reason} for attribute {attribute_id}"
        ))
    } else {
        Error::Other(format!("SSTP peer reported {reason}"))
    }
}

fn control_packet(message: u16, attributes: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let length = 8 + attributes
        .iter()
        .map(|(_, value)| 4 + value.len())
        .sum::<usize>();
    let mut frame = vec![0u8; length];
    frame[0] = VERSION;
    frame[1] = 1;
    frame[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    frame[4..6].copy_from_slice(&message.to_be_bytes());
    frame[6..8].copy_from_slice(&(attributes.len() as u16).to_be_bytes());
    let mut data = &mut frame[8..];
    for (id, value) in attributes {
        let size = 4 + value.len();
        data[1] = *id;
        data[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        data[4..size].copy_from_slice(value);
        data = &mut data[size..];
    }
    frame
}

fn status_attribute(id: u8, status: u32, proposed: &[u8]) -> (u8, Vec<u8>) {
    let copy = proposed.len().min(64);
    let mut value = vec![0u8; 8 + copy];
    value[3] = id;
    value[4..8].copy_from_slice(&status.to_be_bytes());
    value[8..].copy_from_slice(&proposed[..copy]);
    (ATTRIBUTE_STATUS_INFO, value)
}

fn parse_attributes(frame: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    if frame.len() < 8 {
        return Err(Error::InvalidControl("short control header".to_owned()));
    }
    let count = usize::from(u16::from_be_bytes([frame[6], frame[7]]));
    let mut data = &frame[8..];
    let mut attributes = Vec::with_capacity(count);
    for _ in 0..count {
        if data.len() < 4 {
            return Err(Error::InvalidControl("missing SSTP attribute".to_owned()));
        }
        let length = usize::from(u16::from_be_bytes([data[2], data[3]])) & MAX_PACKET_SIZE;
        if length < 4 || length > data.len() {
            return Err(Error::InvalidControl(format!(
                "invalid SSTP attribute length: {length}"
            )));
        }
        attributes.push((data[1], data[4..length].to_vec()));
        data = &data[length..];
    }
    Ok(attributes)
}

fn decode_status(value: &[u8]) -> Option<(u8, u32)> {
    if value.len() == 4 {
        return Some((
            0,
            u32::from_be_bytes([value[0], value[1], value[2], value[3]]),
        ));
    }
    if value.len() < 8 {
        return None;
    }
    Some((
        value[3],
        u32::from_be_bytes([value[4], value[5], value[6], value[7]]),
    ))
}

fn binding_value(frame: &[u8], id: u8, size: usize) -> Result<Vec<u8>> {
    let mut binding = None;
    for (attribute_id, value) in parse_attributes(frame)? {
        if attribute_id == id {
            if binding.is_some() || value.len() != size {
                return Err(Error::InvalidControl(
                    "invalid SSTP crypto binding attribute".to_owned(),
                ));
            }
            binding = Some(value);
        } else if attribute_id == ATTRIBUTE_STATUS_INFO {
            let (attribute_id, status) = decode_status(&value)
                .ok_or_else(|| Error::InvalidControl("short SSTP status".to_owned()))?;
            if status != STATUS_NO_ERROR {
                return Err(status_error_value(attribute_id, status));
            }
        }
    }
    binding.ok_or_else(|| Error::InvalidControl("missing SSTP crypto binding attribute".to_owned()))
}

#[derive(Clone, Copy)]
enum HashAlgorithm {
    Sha1,
    Sha256,
}

fn hash_digest(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        HashAlgorithm::Sha1 => {
            let mut hash = sha1::Sha1::new();
            hash.update(data);
            hash.finalize().to_vec()
        }
        HashAlgorithm::Sha256 => {
            let mut hash = sha2::Sha256::new();
            hash.update(data);
            hash.finalize().to_vec()
        }
    }
}

fn hmac(algorithm: HashAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = match algorithm {
        HashAlgorithm::Sha1 => ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key),
        HashAlgorithm::Sha256 => ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key),
    };
    ring::hmac::sign(&key, data).as_ref().to_vec()
}

fn compound_mac(algorithm: HashAlgorithm, hlak: &[u8; 32], frame: &[u8]) -> Vec<u8> {
    let mut key = [0u8; 32];
    key.copy_from_slice(hlak);
    let mut derive_data = b"SSTP inner method derived CMK".to_vec();
    let size = match algorithm {
        HashAlgorithm::Sha1 => 20u8,
        HashAlgorithm::Sha256 => 32u8,
    };
    derive_data.extend_from_slice(&[size, 0, 1]);
    let derived = hmac(algorithm, &key, &derive_data);
    hmac(algorithm, &derived, frame)
}

pub fn data_packet(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER_SIZE + payload.len());
    frame.push(VERSION);
    frame.push(0);
    frame.extend_from_slice(&((HEADER_SIZE + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    #[test]
    fn data_payloads_slice_the_read_chunk() {
        let mut data = Vec::new();
        data.extend_from_slice(&[VERSION, 0, 0, 8, 1, 2, 3, 4]);
        data.extend_from_slice(&[VERSION, 0, 0, 9, 5, 6, 7, 8, 9]);
        let reader = BufReader::with_capacity(READ_BUFFER, Cursor::new(data));
        let mut conn = Conn::from_reader(reader);
        let (message, first) = conn.read_packet().unwrap();
        assert_eq!(message, DATA);
        assert_eq!(&first[..], &[1, 2, 3, 4]);
        let (message, second) = conn.read_packet().unwrap();
        assert_eq!(message, DATA);
        assert_eq!(&second[..], &[5, 6, 7, 8, 9]);
        assert_eq!(
            second.as_ptr() as usize - first.as_ptr() as usize,
            first.len() + HEADER_SIZE
        );
    }
}
