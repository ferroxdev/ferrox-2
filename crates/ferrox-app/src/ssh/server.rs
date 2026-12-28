//! The Tailscale SSH server side: transport, policy-driven none auth, and shell, exec, SFTP and forwarding channels.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs as _};
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt as _;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;

use super::keys::PrivateKey;
use super::packet::{
    Algorithms, MSG_CHANNEL_CLOSE, MSG_CHANNEL_DATA, MSG_CHANNEL_EOF, MSG_CHANNEL_FAILURE,
    MSG_CHANNEL_OPEN, MSG_CHANNEL_OPEN_CONFIRMATION, MSG_CHANNEL_OPEN_FAILURE, MSG_CHANNEL_REQUEST,
    MSG_CHANNEL_WINDOW_ADJUST, MSG_DEBUG, MSG_DISCONNECT, MSG_EXT_INFO, MSG_GLOBAL_REQUEST,
    MSG_IGNORE, MSG_KEXINIT, MSG_REQUEST_FAILURE, MSG_SERVICE_ACCEPT, MSG_SERVICE_REQUEST,
    MSG_USERAUTH_BANNER, MSG_USERAUTH_FAILURE, MSG_USERAUTH_REQUEST, MSG_USERAUTH_SUCCESS,
    PacketReader, PacketWriter, ServerKexContext, read_banner, server_kex,
};
use super::recording::{Recording, RecordingConfig, connection_id};
use super::wire::{put_str, put_u32, take_str, take_u32};

const MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
const MSG_CHANNEL_SUCCESS: u8 = 99;
const MSG_REQUEST_SUCCESS: u8 = 81;
const LOCAL_WINDOW: u32 = 2 * 1024 * 1024;
const LOCAL_MAX_PACKET: u32 = 128 * 1024;
const MAX_CHANNEL_PAYLOAD: usize = 32 * 1024;

fn take_owned(bytes: &[u8], at: &mut usize) -> io::Result<Vec<u8>> {
    Ok(take_str(bytes, at)?.to_vec())
}

pub(crate) struct HostKey {
    key: PrivateKey,
    public_line: String,
}

impl HostKey {
    pub(crate) fn public_line(&self) -> &str {
        &self.public_line
    }
}

fn read_seed(path: &Path) -> Result<[u8; 32], String> {
    std::fs::read(path)
        .map_err(|error| format!("read SSH host key: {error}"))?
        .try_into()
        .map_err(|_| "tailscale: invalid SSH host key file".to_owned())
}

pub(crate) fn load_or_create_host_key(directory: &Path) -> Result<HostKey, String> {
    let path = directory.join("ssh_host_ed25519_key");
    let seed = match std::fs::read(&path) {
        Ok(bytes) => bytes
            .try_into()
            .map_err(|_| "tailscale: invalid SSH host key file".to_owned())?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed)
                .map_err(|error| format!("generate SSH host key: {error}"))?;
            if write_secret(&path, &seed)? {
                seed
            } else {
                read_seed(&path)?
            }
        }
        Err(error) => return Err(format!("read SSH host key: {error}")),
    };
    let key = PrivateKey::from_ed25519_seed(seed);
    let blob = key.blob();
    let public_line = format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(blob)
    );
    Ok(HostKey { key, public_line })
}

fn write_secret(path: &Path, seed: &[u8]) -> Result<bool, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        match options.open(path) {
            Ok(mut file) => {
                file.write_all(seed)
                    .map_err(|error| format!("write SSH host key: {error}"))?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(format!("create SSH host key: {error}")),
        }
    }
    #[cfg(not(unix))]
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        match options.open(path) {
            Ok(mut file) => {
                file.write_all(seed)
                    .map_err(|error| format!("write SSH host key: {error}"))?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(format!("create SSH host key: {error}")),
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub(crate) struct Authorized {
    pub(crate) local_user: String,
    pub(crate) banner: Option<String>,
    pub(crate) accept_env: Vec<String>,
    pub(crate) allow_agent_forwarding: bool,
    pub(crate) allow_local_port_forwarding: bool,
    pub(crate) allow_remote_port_forwarding: bool,
    pub(crate) session_duration: Option<Duration>,
    pub(crate) recording: Option<RecordingConfig>,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AuthDecision {
    Accept(Authorized),
    Reject(Option<String>),
}

pub(crate) trait Authorizer: Send + Sync {
    fn authorize(&self, requested: &str, remote: SocketAddr) -> AuthDecision;
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ServerOptions {
    pub(crate) disable_pty: bool,
    pub(crate) disable_sftp: bool,
    pub(crate) disable_forwarding: bool,
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn serve(
    stream: crate::conn::Connection,
    remote: SocketAddr,
    host_key: Arc<HostKey>,
    authorizer: Arc<dyn Authorizer>,
    options: ServerOptions,
) {
    let _ = serve_inner(&stream, remote, &host_key, authorizer.as_ref(), options);
}

fn serve_inner(
    stream: &crate::conn::Connection,
    remote: SocketAddr,
    host_key: &HostKey,
    authorizer: &dyn Authorizer,
    options: ServerOptions,
) -> io::Result<()> {
    let local = stream.local_addr().unwrap_or(remote);
    let reader_io = stream.try_clone()?;
    let writer_io = stream.try_clone()?;
    let _ = stream.set_read_timeout(Some(crate::budgets::handshake()));
    let _ = stream.set_write_timeout(Some(crate::budgets::handshake()));
    let mut writer = PacketWriter::new(writer_io);
    let recycle = Arc::new(Mutex::new(Vec::new()));
    let mut reader = PacketReader::new(reader_io, recycle);
    let server_version = format!("SSH-2.0-ferrox_{}", env!("CARGO_PKG_VERSION")).into_bytes();
    writer.send_identification(&server_version)?;
    let client_version = read_banner(&mut reader)?;
    let algorithms = Algorithms::server();
    let context = ServerKexContext {
        algorithms: &algorithms,
        client_version: &client_version,
        server_version: &server_version,
        host_key: &host_key.key,
    };
    server_kex(&mut writer, &mut reader, &context)?;
    let Some(granted) = authenticate(&mut writer, &mut reader, remote, authorizer)? else {
        return Ok(());
    };
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(Some(crate::budgets::relay_stall()));
    let table = Arc::new(ChannelTable {
        writer: Arc::new(Mutex::new(writer)),
        channels: Mutex::new(HashMap::new()),
        listeners: Mutex::new(HashMap::new()),
        agent: Mutex::new(None),
        window_cv: Condvar::new(),
        next_id: AtomicU32::new(0),
        remote,
        local,
        options,
        authorized: granted,
        connection_id: connection_id(),
    });
    session_loop(&mut reader, &table)?;
    close_all(&table);
    Ok(())
}

fn send_packet(writer: &Arc<Mutex<PacketWriter>>, payload: &[u8]) -> io::Result<()> {
    writer
        .lock()
        .map_err(|_| io::Error::other("ssh writer poisoned"))?
        .send(payload)
}

fn authenticate(
    writer: &mut PacketWriter,
    reader: &mut PacketReader,
    remote: SocketAddr,
    authorizer: &dyn Authorizer,
) -> io::Result<Option<Authorized>> {
    loop {
        let packet = reader.recv()?;
        let kind = packet.kind();
        match kind {
            Some(MSG_SERVICE_REQUEST) => {
                let body = packet.body();
                let mut at = 0;
                let service = take_str(body, &mut at)?.to_vec();
                reader.recycle(packet.into_buffer());
                if service != b"ssh-userauth" {
                    return Ok(None);
                }
                let mut accept = vec![MSG_SERVICE_ACCEPT];
                put_str(&mut accept, &service);
                writer.send(&accept)?;
            }
            Some(MSG_USERAUTH_REQUEST) => {
                let body = packet.body();
                let mut at = 0;
                let user = take_str(body, &mut at)?.to_vec();
                let _service = take_str(body, &mut at)?.to_vec();
                let _method = take_str(body, &mut at)?.to_vec();
                reader.recycle(packet.into_buffer());
                let user = String::from_utf8(user).unwrap_or_default();
                match authorizer.authorize(&user, remote) {
                    AuthDecision::Accept(granted) => {
                        if let Some(message) = granted
                            .banner
                            .as_deref()
                            .filter(|message| !message.is_empty())
                        {
                            let mut banner = vec![MSG_USERAUTH_BANNER];
                            put_str(&mut banner, message.as_bytes());
                            put_str(&mut banner, b"");
                            writer.send(&banner)?;
                        }
                        writer.send(&[MSG_USERAUTH_SUCCESS])?;
                        return Ok(Some(granted));
                    }
                    AuthDecision::Reject(message) => {
                        if let Some(message) = message.filter(|message| !message.is_empty()) {
                            let mut banner = vec![MSG_USERAUTH_BANNER];
                            put_str(&mut banner, message.as_bytes());
                            put_str(&mut banner, b"");
                            writer.send(&banner)?;
                        }
                        let mut failure = vec![MSG_USERAUTH_FAILURE];
                        put_str(&mut failure, b"");
                        failure.push(0);
                        writer.send(&failure)?;
                        return Ok(None);
                    }
                }
            }
            Some(MSG_DISCONNECT) => return Ok(None),
            Some(MSG_EXT_INFO | MSG_IGNORE | MSG_DEBUG | MSG_KEXINIT) => {
                reader.recycle(packet.into_buffer());
            }
            _ => {
                reader.recycle(packet.into_buffer());
                return Ok(None);
            }
        }
    }
}

struct ChannelTable {
    writer: Arc<Mutex<PacketWriter>>,
    channels: Mutex<HashMap<u32, Channel>>,
    listeners: Mutex<HashMap<(String, u32), Arc<AtomicBool>>>,
    agent: Mutex<Option<AgentState>>,
    window_cv: Condvar,
    next_id: AtomicU32,
    remote: SocketAddr,
    local: SocketAddr,
    options: ServerOptions,
    authorized: Authorized,
    connection_id: String,
}

#[derive(Clone)]
#[cfg_attr(not(unix), allow(dead_code))]
struct PtyRequest {
    term: String,
    cols: u32,
    rows: u32,
    width: u32,
    height: u32,
}

struct Channel {
    remote: u32,
    confirmed: bool,
    remote_window: u32,
    remote_max_packet: u32,
    input: Option<ChannelInput>,
    pty_master: Option<Arc<File>>,
    child: Option<Arc<Mutex<Child>>>,
    pid: Option<u32>,
    session: Option<SessionState>,
    started: bool,
}

struct AgentState {
    path: PathBuf,
    dir: PathBuf,
    stop: Arc<AtomicBool>,
}

struct SessionState {
    env: Vec<(String, String)>,
    pty: Option<PtyRequest>,
}

enum ChannelInput {
    Stream(Box<dyn Write + Send>),
    #[cfg_attr(not(unix), allow(dead_code))]
    Pty(Arc<File>),
}

impl ChannelInput {
    fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Stream(writer) => writer.write_all(data),
            Self::Pty(file) => {
                let mut file = &**file;
                file.write_all(data)
            }
        }
    }
}

struct Spawned {
    child: Arc<Mutex<Child>>,
    pid: Option<u32>,
    input: ChannelInput,
    pty_master: Option<Arc<File>>,
    reader: Box<dyn Read + Send>,
    extra: Option<Box<dyn Read + Send>>,
}

#[allow(clippy::too_many_lines)]
fn session_loop(reader: &mut PacketReader, table: &Arc<ChannelTable>) -> io::Result<()> {
    loop {
        let packet = reader.recv()?;
        match packet.kind() {
            Some(MSG_CHANNEL_OPEN) => {
                let body = packet.body().to_vec();
                reader.recycle(packet.into_buffer());
                open_channel(table, &body);
            }
            Some(MSG_CHANNEL_REQUEST) => {
                let body = packet.body().to_vec();
                reader.recycle(packet.into_buffer());
                channel_request(table, &body);
            }
            Some(MSG_CHANNEL_DATA) => {
                let body = packet.body();
                let mut at = 0;
                let recipient = take_u32(body, &mut at)?;
                let data = take_str(body, &mut at)?;
                let data = data.to_vec();
                reader.recycle(packet.into_buffer());
                channel_data(table, recipient, &data);
            }
            Some(MSG_CHANNEL_EOF) => {
                let body = packet.body();
                let mut at = 0;
                let recipient = take_u32(body, &mut at)?;
                reader.recycle(packet.into_buffer());
                if let Ok(mut channels) = table.channels.lock()
                    && let Some(channel) = channels.get_mut(&recipient)
                    && !channel
                        .input
                        .as_ref()
                        .is_some_and(|input| matches!(input, ChannelInput::Pty(_)))
                {
                    channel.input = None;
                }
            }
            Some(MSG_CHANNEL_CLOSE) => {
                let body = packet.body();
                let mut at = 0;
                let recipient = take_u32(body, &mut at)?;
                reader.recycle(packet.into_buffer());
                close_channel(table, recipient);
            }
            Some(MSG_CHANNEL_WINDOW_ADJUST) => {
                let body = packet.body();
                let mut at = 0;
                let recipient = take_u32(body, &mut at)?;
                let bytes = take_u32(body, &mut at)?;
                reader.recycle(packet.into_buffer());
                if let Ok(mut channels) = table.channels.lock()
                    && let Some(channel) = channels.get_mut(&recipient)
                {
                    channel.remote_window = channel.remote_window.saturating_add(bytes);
                    table.window_cv.notify_all();
                }
            }
            Some(MSG_GLOBAL_REQUEST) => {
                let body = packet.body();
                let mut at = 0;
                let name = take_str(body, &mut at)?.to_vec();
                let want_reply = body.get(at).is_some_and(|byte| *byte != 0);
                let result = handle_global_request(table, &name, body, at + 1);
                reader.recycle(packet.into_buffer());
                match result {
                    Ok(port) => {
                        if want_reply {
                            let mut reply = vec![MSG_REQUEST_SUCCESS];
                            if let Some(port) = port {
                                put_u32(&mut reply, port);
                            }
                            send_packet(&table.writer, &reply)?;
                        }
                    }
                    Err(()) => {
                        if want_reply {
                            send_packet(&table.writer, &[MSG_REQUEST_FAILURE])?;
                        }
                    }
                }
            }
            Some(MSG_CHANNEL_OPEN_CONFIRMATION) => {
                let body = packet.body();
                let mut at = 0;
                let recipient = take_u32(body, &mut at)?;
                let sender = take_u32(body, &mut at)?;
                let window = take_u32(body, &mut at)?;
                let max_packet = take_u32(body, &mut at)?;
                reader.recycle(packet.into_buffer());
                if let Ok(mut channels) = table.channels.lock()
                    && let Some(channel) = channels.get_mut(&recipient)
                {
                    channel.remote = sender;
                    channel.confirmed = true;
                    channel.remote_window = window;
                    channel.remote_max_packet = max_packet;
                    table.window_cv.notify_all();
                }
            }
            Some(MSG_CHANNEL_OPEN_FAILURE) => {
                let body = packet.body();
                let mut at = 0;
                let recipient = take_u32(body, &mut at)?;
                reader.recycle(packet.into_buffer());
                if let Ok(mut channels) = table.channels.lock() {
                    channels.remove(&recipient);
                    table.window_cv.notify_all();
                }
            }
            Some(MSG_DISCONNECT) | None => return Ok(()),
            Some(_) => reader.recycle(packet.into_buffer()),
        }
    }
}

fn handle_global_request(
    table: &Arc<ChannelTable>,
    name: &[u8],
    body: &[u8],
    at: usize,
) -> Result<Option<u32>, ()> {
    let mut at = at;
    match name {
        b"tcpip-forward" => {
            let host = take_owned(body, &mut at).map_err(|_| ())?;
            let port = take_u32(body, &mut at).map_err(|_| ())?;
            let host = String::from_utf8_lossy(&host).into_owned();
            let assigned = start_remote_forward(table, &host, port)?;
            Ok((port == 0).then_some(assigned))
        }
        b"cancel-tcpip-forward" => {
            let host = take_owned(body, &mut at).map_err(|_| ())?;
            let port = take_u32(body, &mut at).map_err(|_| ())?;
            let host = String::from_utf8_lossy(&host).into_owned();
            cancel_remote_forward(table, &host, port)?;
            Ok(None)
        }
        _ => Err(()),
    }
}

fn start_remote_forward(
    table: &Arc<ChannelTable>,
    bind_host: &str,
    bind_port: u32,
) -> Result<u32, ()> {
    if table.options.disable_forwarding || !table.authorized.allow_remote_port_forwarding {
        return Err(());
    }
    let port = u16::try_from(bind_port).map_err(|_| ())?;
    let host = match bind_host {
        "" | "*" => "0.0.0.0",
        other => other,
    };
    let listener = (host, port)
        .to_socket_addrs()
        .map_err(|_| ())?
        .find_map(|address| TcpListener::bind(address).ok())
        .ok_or(())?;
    let assigned = listener.local_addr().map_err(|_| ())?.port();
    listener.set_nonblocking(true).map_err(|_| ())?;
    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut listeners) = table.listeners.lock() {
        listeners.insert(
            (bind_host.to_owned(), u32::from(assigned)),
            Arc::clone(&stop),
        );
    } else {
        return Err(());
    }
    let table = Arc::clone(table);
    let host = bind_host.to_owned();
    let _ = thread::Builder::new()
        .name("ferrox-ssh-reverse".to_owned())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, origin)) => {
                        let _ = stream.set_nodelay(true);
                        let table = Arc::clone(&table);
                        let host = host.clone();
                        let _ = thread::Builder::new()
                            .name("ferrox-ssh-reverse-conn".to_owned())
                            .spawn(move || {
                                open_forwarded_channel(&table, &host, assigned, stream, origin);
                            });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
    Ok(u32::from(assigned))
}

fn cancel_remote_forward(
    table: &Arc<ChannelTable>,
    bind_host: &str,
    bind_port: u32,
) -> Result<(), ()> {
    let Ok(mut listeners) = table.listeners.lock() else {
        return Err(());
    };
    let key = if bind_port == 0 {
        listeners
            .keys()
            .find(|(host, _)| host == bind_host)
            .cloned()
    } else {
        Some((bind_host.to_owned(), bind_port))
    };
    let Some(key) = key else {
        return Err(());
    };
    let Some(stop) = listeners.remove(&key) else {
        return Err(());
    };
    stop.store(true, Ordering::Relaxed);
    Ok(())
}

fn open_forwarded_channel(
    table: &Arc<ChannelTable>,
    bind_host: &str,
    bind_port: u16,
    stream: TcpStream,
    origin: SocketAddr,
) {
    let Ok(writer) = stream.try_clone() else {
        return;
    };
    let mut extra = Vec::new();
    let connected = if bind_host.is_empty() || bind_host == "*" {
        "localhost"
    } else {
        bind_host
    };
    put_str(&mut extra, connected.as_bytes());
    put_u32(&mut extra, u32::from(bind_port));
    put_str(&mut extra, origin.ip().to_string().as_bytes());
    put_u32(&mut extra, u32::from(origin.port()));
    open_server_channel(table, b"forwarded-tcpip", &extra, stream, writer);
}

fn open_server_channel<R, W>(
    table: &Arc<ChannelTable>,
    kind: &[u8],
    extra: &[u8],
    read_stream: R,
    write_stream: W,
) where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let id = table.next_id.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut channels) = table.channels.lock() {
        channels.insert(
            id,
            Channel {
                remote: 0,
                confirmed: false,
                remote_window: 0,
                remote_max_packet: 0,
                input: Some(ChannelInput::Stream(Box::new(write_stream))),
                pty_master: None,
                child: None,
                pid: None,
                session: None,
                started: true,
            },
        );
    } else {
        return;
    }
    let mut payload = vec![MSG_CHANNEL_OPEN];
    put_str(&mut payload, kind);
    put_u32(&mut payload, id);
    put_u32(&mut payload, LOCAL_WINDOW);
    put_u32(&mut payload, LOCAL_MAX_PACKET);
    payload.extend_from_slice(extra);
    if send_packet(&table.writer, &payload).is_err() {
        if let Ok(mut channels) = table.channels.lock() {
            channels.remove(&id);
            table.window_cv.notify_all();
        }
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let remote = {
        let Ok(mut channels) = table.channels.lock() else {
            return;
        };
        loop {
            let Some(channel) = channels.get(&id) else {
                return;
            };
            if channel.confirmed {
                break channel.remote;
            }
            let now = Instant::now();
            if now >= deadline {
                channels.remove(&id);
                return;
            }
            let Ok((guard, _)) = table.window_cv.wait_timeout(channels, deadline - now) else {
                return;
            };
            channels = guard;
        }
    };
    pump_stream(table, id, remote, read_stream);
}

#[cfg(unix)]
fn start_agent_forward(table: &Arc<ChannelTable>) -> bool {
    let Ok(mut slot) = table.agent.lock() else {
        return false;
    };
    if slot.is_some() {
        return true;
    }
    let id = table.next_id.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ferrox-ssh-agent-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    if builder.create(&dir).is_err() {
        return false;
    }
    let path = dir.join("agent.sock");
    let Ok(listener) = UnixListener::bind(&path) else {
        let _ = std::fs::remove_dir(&dir);
        return false;
    };
    if listener.set_nonblocking(true).is_err() {
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
        return false;
    }
    let stop = Arc::new(AtomicBool::new(false));
    *slot = Some(AgentState {
        path: path.clone(),
        dir: dir.clone(),
        stop: Arc::clone(&stop),
    });
    drop(slot);
    let table = Arc::clone(table);
    let _ = thread::Builder::new()
        .name("ferrox-ssh-agent".to_owned())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let table = Arc::clone(&table);
                        let _ = thread::Builder::new()
                            .name("ferrox-ssh-agent-conn".to_owned())
                            .spawn(move || open_agent_channel(&table, stream));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
    true
}

#[cfg(not(unix))]
fn start_agent_forward(_table: &Arc<ChannelTable>) -> bool {
    false
}

#[cfg(unix)]
fn open_agent_channel(table: &Arc<ChannelTable>, stream: UnixStream) {
    let Ok(writer) = stream.try_clone() else {
        return;
    };
    open_server_channel(table, b"auth-agent@openssh.com", &[], stream, writer);
}

fn open_channel(table: &Arc<ChannelTable>, body: &[u8]) {
    let mut at = 0;
    let Ok(kind) = take_owned(body, &mut at) else {
        return;
    };
    let Ok(sender) = take_u32(body, &mut at) else {
        return;
    };
    let Ok(window) = take_u32(body, &mut at) else {
        return;
    };
    let Ok(max_packet) = take_u32(body, &mut at) else {
        return;
    };
    match kind.as_slice() {
        b"session" => {
            let id = table.next_id.fetch_add(1, Ordering::Relaxed);
            let channel = Channel {
                remote: sender,
                confirmed: true,
                remote_window: window,
                remote_max_packet: max_packet,
                input: None,
                pty_master: None,
                child: None,
                pid: None,
                session: Some(SessionState {
                    env: Vec::new(),
                    pty: None,
                }),
                started: false,
            };
            if let Ok(mut channels) = table.channels.lock() {
                channels.insert(id, channel);
            }
            confirm_channel(table, sender, id);
        }
        b"direct-tcpip" => open_direct_tcpip(table, body, &mut at, sender, window, max_packet),
        #[cfg(unix)]
        b"direct-streamlocal@openssh.com" => {
            open_direct_streamlocal(table, body, &mut at, sender, window, max_packet);
        }
        _ => refuse_channel(table, sender, 3, "unknown channel type"),
    }
}

fn confirm_channel(table: &Arc<ChannelTable>, remote: u32, local: u32) {
    let mut payload = vec![MSG_CHANNEL_OPEN_CONFIRMATION];
    put_u32(&mut payload, remote);
    put_u32(&mut payload, local);
    put_u32(&mut payload, LOCAL_WINDOW);
    put_u32(&mut payload, LOCAL_MAX_PACKET);
    let _ = send_packet(&table.writer, &payload);
}

fn refuse_channel(table: &Arc<ChannelTable>, remote: u32, reason: u32, text: &str) {
    let mut payload = vec![MSG_CHANNEL_OPEN_FAILURE];
    put_u32(&mut payload, remote);
    put_u32(&mut payload, reason);
    put_str(&mut payload, text.as_bytes());
    put_str(&mut payload, b"");
    let _ = send_packet(&table.writer, &payload);
}

fn open_direct_tcpip(
    table: &Arc<ChannelTable>,
    body: &[u8],
    at: &mut usize,
    sender: u32,
    window: u32,
    max_packet: u32,
) {
    if table.options.disable_forwarding || !table.authorized.allow_local_port_forwarding {
        refuse_channel(table, sender, 1, "port forwarding is disabled");
        return;
    }
    let (Ok(host), Ok(port), Ok(_origin), Ok(_origin_port)) = (
        take_owned(body, at),
        take_u32(body, at),
        take_owned(body, at),
        take_u32(body, at),
    ) else {
        refuse_channel(table, sender, 2, "invalid forwarding request");
        return;
    };
    let host = String::from_utf8_lossy(&host).into_owned();
    let Some(port) = u16::try_from(port).ok() else {
        refuse_channel(table, sender, 2, "invalid forwarding port");
        return;
    };
    let Ok(mut addresses) = (host.as_str(), port).to_socket_addrs() else {
        refuse_channel(table, sender, 2, "cannot resolve forwarding target");
        return;
    };
    let Some(address) = addresses.next() else {
        refuse_channel(table, sender, 2, "cannot resolve forwarding target");
        return;
    };
    let Ok(stream) = TcpStream::connect(address) else {
        refuse_channel(table, sender, 2, "cannot connect forwarding target");
        return;
    };
    let _ = stream.set_nodelay(true);
    let Ok(writer) = stream.try_clone() else {
        refuse_channel(table, sender, 2, "cannot connect forwarding target");
        return;
    };
    let id = table.next_id.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut channels) = table.channels.lock() {
        channels.insert(
            id,
            Channel {
                remote: sender,
                confirmed: true,
                remote_window: window,
                remote_max_packet: max_packet,
                input: Some(ChannelInput::Stream(Box::new(writer))),
                pty_master: None,
                child: None,
                pid: None,
                session: None,
                started: true,
            },
        );
    }
    confirm_channel(table, sender, id);
    let table = Arc::clone(table);
    let _ = thread::Builder::new()
        .name("ferrox-ssh-forward".to_owned())
        .spawn(move || pump_stream(&table, id, sender, stream));
}

#[cfg(unix)]
fn open_direct_streamlocal(
    table: &Arc<ChannelTable>,
    body: &[u8],
    at: &mut usize,
    sender: u32,
    window: u32,
    max_packet: u32,
) {
    if table.options.disable_forwarding || !table.authorized.allow_local_port_forwarding {
        refuse_channel(table, sender, 1, "port forwarding is disabled");
        return;
    }
    let (Ok(path), Ok(_reserved), Ok(_reserved_port)) = (
        take_owned(body, at),
        take_owned(body, at),
        take_u32(body, at),
    ) else {
        refuse_channel(table, sender, 2, "invalid forwarding request");
        return;
    };
    let path = String::from_utf8_lossy(&path).into_owned();
    if path.is_empty() {
        refuse_channel(table, sender, 2, "invalid forwarding request");
        return;
    }
    let Ok(stream) = UnixStream::connect(Path::new(&path)) else {
        refuse_channel(table, sender, 2, "cannot connect forwarding target");
        return;
    };
    let Ok(writer) = stream.try_clone() else {
        refuse_channel(table, sender, 2, "cannot connect forwarding target");
        return;
    };
    let id = table.next_id.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut channels) = table.channels.lock() {
        channels.insert(
            id,
            Channel {
                remote: sender,
                confirmed: true,
                remote_window: window,
                remote_max_packet: max_packet,
                input: Some(ChannelInput::Stream(Box::new(writer))),
                pty_master: None,
                child: None,
                pid: None,
                session: None,
                started: true,
            },
        );
    }
    confirm_channel(table, sender, id);
    let table = Arc::clone(table);
    let _ = thread::Builder::new()
        .name("ferrox-ssh-forward".to_owned())
        .spawn(move || pump_stream(&table, id, sender, stream));
}

fn pump_stream<R: Read>(table: &Arc<ChannelTable>, local_id: u32, remote: u32, mut stream: R) {
    let mut buffer = vec![0u8; MAX_CHANNEL_PAYLOAD];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if send_channel_data_wait(table, local_id, remote, &buffer[..read]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = send_packet(&table.writer, &channel_simple(MSG_CHANNEL_EOF, remote));
    let _ = send_packet(&table.writer, &channel_simple(MSG_CHANNEL_CLOSE, remote));
    if let Ok(mut channels) = table.channels.lock() {
        channels.remove(&local_id);
        table.window_cv.notify_all();
    }
}

fn channel_simple(kind: u8, remote: u32) -> Vec<u8> {
    let mut payload = vec![kind];
    put_u32(&mut payload, remote);
    payload
}

fn channel_data(table: &Arc<ChannelTable>, recipient: u32, data: &[u8]) {
    let remote = {
        let Ok(mut channels) = table.channels.lock() else {
            return;
        };
        let Some(channel) = channels.get_mut(&recipient) else {
            return;
        };
        let Some(input) = channel.input.as_mut() else {
            return;
        };
        if input.write_data(data).is_err() {
            return;
        }
        channel.remote
    };
    let mut adjust = vec![MSG_CHANNEL_WINDOW_ADJUST];
    put_u32(&mut adjust, remote);
    put_u32(&mut adjust, u32::try_from(data.len()).unwrap_or(u32::MAX));
    let _ = send_packet(&table.writer, &adjust);
}

fn send_channel_data_wait(
    table: &Arc<ChannelTable>,
    local_id: u32,
    remote: u32,
    data: &[u8],
) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        let (chunk, take) = {
            let mut channels = table
                .channels
                .lock()
                .map_err(|_| io::Error::other("ssh channels poisoned"))?;
            loop {
                let prepared = {
                    let Some(channel) = channels.get_mut(&local_id) else {
                        return Ok(());
                    };
                    if channel.remote_window == 0 {
                        None
                    } else {
                        let max_packet = usize::try_from(channel.remote_max_packet)
                            .unwrap_or(MAX_CHANNEL_PAYLOAD)
                            .clamp(1, MAX_CHANNEL_PAYLOAD);
                        let remaining = data.len() - offset;
                        let take = remaining
                            .min(max_packet)
                            .min(usize::try_from(channel.remote_window).unwrap_or(usize::MAX));
                        channel.remote_window -= u32::try_from(take).unwrap_or(0);
                        Some((data[offset..offset + take].to_vec(), take))
                    }
                };
                let Some(prepared) = prepared else {
                    let (guard, _) = table
                        .window_cv
                        .wait_timeout(channels, Duration::from_secs(1))
                        .map_err(|_| io::Error::other("ssh channels poisoned"))?;
                    channels = guard;
                    continue;
                };
                break prepared;
            }
        };
        let mut writer = table
            .writer
            .lock()
            .map_err(|_| io::Error::other("ssh writer poisoned"))?;
        writer.send_channel_data(remote, &chunk)?;
        drop(writer);
        offset += take;
    }
    Ok(())
}

fn close_channel(table: &Arc<ChannelTable>, recipient: u32) {
    let removed = match table.channels.lock() {
        Ok(mut channels) => {
            let removed = channels.remove(&recipient);
            table.window_cv.notify_all();
            removed
        }
        Err(_) => None,
    };
    if let Some(mut channel) = removed {
        kill_channel(&mut channel);
        let _ = send_packet(
            &table.writer,
            &channel_simple(MSG_CHANNEL_CLOSE, channel.remote),
        );
    }
}

fn close_all(table: &Arc<ChannelTable>) {
    if let Ok(mut agent) = table.agent.lock()
        && let Some(agent) = agent.take()
    {
        agent.stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_file(&agent.path);
        let _ = std::fs::remove_dir(&agent.dir);
    }
    if let Ok(mut listeners) = table.listeners.lock() {
        for (_, stop) in listeners.drain() {
            stop.store(true, Ordering::Relaxed);
        }
    }
    if let Ok(mut channels) = table.channels.lock() {
        for (_, mut channel) in channels.drain() {
            kill_channel(&mut channel);
        }
        table.window_cv.notify_all();
    }
}

fn kill_channel(channel: &mut Channel) {
    #[cfg(unix)]
    if let Some(pid) = channel.pid {
        let pid = i32::try_from(pid).unwrap_or(0);
        if pid > 0 {
            // SAFETY: the pid is the session leader this server spawned and its process group is its own.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    #[cfg(not(unix))]
    if let Some(child) = &channel.child
        && let Ok(mut child) = child.lock()
    {
        let _ = child.kill();
    }
    channel.input = None;
}

fn channel_request(table: &Arc<ChannelTable>, body: &[u8]) {
    let mut at = 0;
    let Ok(recipient) = take_u32(body, &mut at) else {
        return;
    };
    let Ok(request) = take_owned(body, &mut at) else {
        return;
    };
    let Ok(want_reply) = super::wire::take_bool(body, &mut at) else {
        return;
    };
    match request.as_slice() {
        b"pty-req" => handle_pty_request(table, recipient, body, at, want_reply),
        b"env" => handle_env(table, recipient, body, at, want_reply),
        b"shell" => start_shell(table, recipient, None, None, want_reply),
        b"exec" => {
            let Ok(command) = take_owned(body, &mut at) else {
                reply_channel_request(table, recipient, want_reply, false);
                return;
            };
            start_shell(
                table,
                recipient,
                Some(String::from_utf8_lossy(&command).into_owned()),
                None,
                want_reply,
            );
        }
        b"subsystem" => {
            let Ok(name) = take_owned(body, &mut at) else {
                reply_channel_request(table, recipient, want_reply, false);
                return;
            };
            if name != b"sftp" {
                reply_channel_request(table, recipient, want_reply, false);
                return;
            }
            if table.options.disable_sftp {
                reply_channel_request(table, recipient, want_reply, false);
                return;
            }
            start_shell(table, recipient, None, Some("sftp"), want_reply);
        }
        b"window-change" => handle_window_change(table, recipient, body, at),
        b"signal" => handle_signal(table, recipient, body, at),
        b"auth-agent-req@openssh.com" => {
            let allow = !table.options.disable_forwarding
                && table.authorized.allow_agent_forwarding
                && start_agent_forward(table);
            reply_channel_request(table, recipient, want_reply, allow);
        }
        _ => reply_channel_request(table, recipient, want_reply, false),
    }
}

fn reply_channel_request(table: &Arc<ChannelTable>, recipient: u32, want_reply: bool, ok: bool) {
    if !want_reply {
        return;
    }
    let Some(remote) = table
        .channels
        .lock()
        .ok()
        .and_then(|channels| channels.get(&recipient).map(|channel| channel.remote))
    else {
        return;
    };
    let kind = if ok {
        MSG_CHANNEL_SUCCESS
    } else {
        MSG_CHANNEL_FAILURE
    };
    let _ = send_packet(&table.writer, &channel_simple(kind, remote));
}

fn handle_pty_request(
    table: &Arc<ChannelTable>,
    recipient: u32,
    body: &[u8],
    mut at: usize,
    want_reply: bool,
) {
    if table.options.disable_pty {
        reply_channel_request(table, recipient, want_reply, false);
        return;
    }
    let parsed = (|| -> io::Result<PtyRequest> {
        let term = take_str(body, &mut at)?.to_vec();
        let cols = take_u32(body, &mut at)?;
        let rows = take_u32(body, &mut at)?;
        let width = take_u32(body, &mut at)?;
        let height = take_u32(body, &mut at)?;
        let _modes = take_str(body, &mut at)?;
        Ok(PtyRequest {
            term: String::from_utf8_lossy(&term).into_owned(),
            cols,
            rows,
            width,
            height,
        })
    })();
    let Ok(pty) = parsed else {
        reply_channel_request(table, recipient, want_reply, false);
        return;
    };
    let accepted = match table.channels.lock() {
        Ok(mut channels) => match channels.get_mut(&recipient) {
            Some(channel) if channel.session.is_some() && !channel.started => {
                if let Some(session) = channel.session.as_mut() {
                    session.pty = Some(pty);
                }
                true
            }
            _ => false,
        },
        Err(_) => false,
    };
    reply_channel_request(table, recipient, want_reply, accepted);
}

fn handle_env(
    table: &Arc<ChannelTable>,
    recipient: u32,
    body: &[u8],
    mut at: usize,
    want_reply: bool,
) {
    let parsed = (|| -> io::Result<(String, String)> {
        let name = take_str(body, &mut at)?.to_vec();
        let value = take_str(body, &mut at)?.to_vec();
        Ok((
            String::from_utf8_lossy(&name).into_owned(),
            String::from_utf8_lossy(&value).into_owned(),
        ))
    })();
    let Ok((name, value)) = parsed else {
        reply_channel_request(table, recipient, want_reply, false);
        return;
    };
    if !env_accepted(&name, &table.authorized.accept_env) {
        reply_channel_request(table, recipient, want_reply, false);
        return;
    }
    let accepted = match table.channels.lock() {
        Ok(mut channels) => match channels.get_mut(&recipient) {
            Some(channel) if !channel.started => {
                if let Some(session) = channel.session.as_mut() {
                    session.env.push((name, value));
                }
                true
            }
            _ => false,
        },
        Err(_) => false,
    };
    reply_channel_request(table, recipient, want_reply, accepted);
}

fn env_accepted(name: &str, patterns: &[String]) -> bool {
    if name.starts_with("LD_") || name.starts_with("DYLD_") {
        return false;
    }
    match name {
        "IFS" | "ENV" | "BASH_ENV" | "SHELLOPTS" | "BASHOPTS" | "PS4" | "GLOBIGNORE" => {
            return false;
        }
        "USER" | "LOGNAME" | "HOME" | "SHELL" | "PATH" => return false,
        _ => {}
    }
    if name == "TERM" || name == "LANG" || name.starts_with("LC_") {
        return true;
    }
    patterns.iter().any(|pattern| wildcard_match(pattern, name))
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            mark = t;
        } else if let Some(star_at) = star {
            p = star_at + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

fn handle_window_change(table: &Arc<ChannelTable>, recipient: u32, body: &[u8], mut at: usize) {
    let parsed = (|| -> io::Result<(u32, u32, u32, u32)> {
        Ok((
            take_u32(body, &mut at)?,
            take_u32(body, &mut at)?,
            take_u32(body, &mut at)?,
            take_u32(body, &mut at)?,
        ))
    })();
    let Ok((cols, rows, width, height)) = parsed else {
        return;
    };
    let master = table.channels.lock().ok().and_then(|channels| {
        channels
            .get(&recipient)
            .and_then(|channel| channel.pty_master.clone())
    });
    if let Some(master) = master {
        resize_pty(&master, rows, cols, width, height);
    }
}

fn handle_signal(table: &Arc<ChannelTable>, recipient: u32, body: &[u8], mut at: usize) {
    let Ok(name) = take_owned(body, &mut at) else {
        return;
    };
    let name = String::from_utf8_lossy(&name);
    let Some(signal) = signal_number(&name) else {
        return;
    };
    let pid = table
        .channels
        .lock()
        .ok()
        .and_then(|channels| channels.get(&recipient).and_then(|channel| channel.pid));
    let Some(pid) = pid else {
        return;
    };
    #[cfg(unix)]
    {
        let pid = i32::try_from(pid).unwrap_or(0);
        if pid > 0 {
            // SAFETY: the pid is the session leader this server spawned and owns its process group.
            unsafe {
                libc::kill(-pid, signal);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (signal, pid);
        if let Ok(channels) = table.channels.lock()
            && let Some(channel) = channels.get(&recipient)
            && let Some(child) = &channel.child
            && let Ok(mut child) = child.lock()
        {
            let _ = child.kill();
        }
    }
}

#[cfg(unix)]
fn signal_number(name: &str) -> Option<libc::c_int> {
    Some(match name {
        "ABRT" => libc::SIGABRT,
        "ALRM" => libc::SIGALRM,
        "FPE" => libc::SIGFPE,
        "HUP" => libc::SIGHUP,
        "ILL" => libc::SIGILL,
        "INT" => libc::SIGINT,
        "KILL" => libc::SIGKILL,
        "PIPE" => libc::SIGPIPE,
        "QUIT" => libc::SIGQUIT,
        "SEGV" => libc::SIGSEGV,
        "TERM" => libc::SIGTERM,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        _ => return None,
    })
}

#[cfg(not(unix))]
fn signal_number(name: &str) -> Option<i32> {
    match name {
        "INT" | "TERM" | "KILL" => Some(1),
        _ => None,
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
struct LocalUser {
    name: String,
    uid: Option<u32>,
    gid: Option<u32>,
    home: String,
    shell: String,
    switch: bool,
}

fn resolve_user(name: &str) -> Result<LocalUser, String> {
    #[cfg(unix)]
    {
        use std::ffi::{CStr, CString};
        let c_name = CString::new(name).map_err(|_| "invalid local user".to_owned())?;
        let mut buffer = vec![0u8; 16 * 1024];
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let outcome = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                &raw mut passwd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &raw mut result,
            )
        };
        if outcome != 0 || result.is_null() {
            return Err(format!("local user `{name}` was not found"));
        }
        let field = |pointer: *const libc::c_char| -> String {
            if pointer.is_null() {
                String::new()
            } else {
                // SAFETY: the passwd result points into the live buffer for this call.
                unsafe { CStr::from_ptr(pointer) }
                    .to_string_lossy()
                    .into_owned()
            }
        };
        let uid = passwd.pw_uid;
        let gid = passwd.pw_gid;
        let home = field(passwd.pw_dir);
        let shell = field(passwd.pw_shell);
        // SAFETY: geteuid only reads the current process credential.
        let euid = unsafe { libc::geteuid() };
        if uid != euid && euid != 0 {
            return Err(format!("switching to local user `{name}` requires root"));
        }
        Ok(LocalUser {
            name: name.to_owned(),
            uid: Some(uid),
            gid: Some(gid),
            home: if home.is_empty() {
                "/".to_owned()
            } else {
                home
            },
            shell: if shell.is_empty() {
                "/bin/sh".to_owned()
            } else {
                shell
            },
            switch: uid != euid,
        })
    }
    #[cfg(not(unix))]
    {
        let current = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_default();
        if !current.eq_ignore_ascii_case(name) {
            return Err(format!(
                "switching to local user `{name}` is not carried on this platform"
            ));
        }
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_owned());
        let shell = std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".to_owned());
        Ok(LocalUser {
            name: current,
            uid: None,
            gid: None,
            home,
            shell,
            switch: false,
        })
    }
}

fn send_stderr(table: &Arc<ChannelTable>, remote: u32, data: &[u8]) {
    let mut payload = vec![MSG_CHANNEL_EXTENDED_DATA];
    put_u32(&mut payload, remote);
    put_u32(&mut payload, 1);
    put_str(&mut payload, data);
    let _ = send_packet(&table.writer, &payload);
}

#[allow(clippy::too_many_lines)]
fn start_shell(
    table: &Arc<ChannelTable>,
    recipient: u32,
    command: Option<String>,
    subsystem: Option<&str>,
    want_reply: bool,
) {
    let request = match table.channels.lock() {
        Ok(channels) => match channels.get(&recipient) {
            Some(channel) if !channel.started && channel.session.is_some() => channel
                .session
                .as_ref()
                .map(|session| (channel.remote, session.env.clone(), session.pty.clone())),
            _ => None,
        },
        Err(_) => None,
    };
    let Some((remote, env, pty)) = request else {
        reply_channel_request(table, recipient, want_reply, false);
        return;
    };
    let recording = match table.authorized.recording.as_ref() {
        Some(config) => {
            let term = pty.as_ref().map_or("xterm-256color", |pty| {
                if pty.term.is_empty() {
                    "xterm-256color"
                } else {
                    pty.term.as_str()
                }
            });
            let width = pty.as_ref().map_or(0, |pty| pty.cols);
            let height = pty.as_ref().map_or(0, |pty| pty.rows);
            let mut recording_config = config.clone();
            recording_config.metadata_only = subsystem.is_some();
            match Recording::start(
                &recording_config,
                &table.authorized.local_user,
                command.as_deref().or(subsystem),
                term,
                width,
                height,
                &table.connection_id,
            ) {
                Ok(recording) => Some(Arc::new(recording)),
                Err(error) => {
                    if let Some(message) = config
                        .failure
                        .as_ref()
                        .map(|failure| &failure.reject_message)
                        .filter(|message| !message.is_empty())
                    {
                        reply_channel_request(table, recipient, want_reply, true);
                        let message = format!("{message}\r\n");
                        send_stderr(table, remote, message.as_bytes());
                        let _ = send_packet(&table.writer, &exit_request(remote, 254));
                        let _ =
                            send_packet(&table.writer, &channel_simple(MSG_CHANNEL_EOF, remote));
                        close_channel(table, recipient);
                        return;
                    }
                    eprintln!("ssh recording: {error}; continuing without recording");
                    None
                }
            }
        }
        None => None,
    };
    let spawned = spawn_session(table, &env, pty.as_ref(), command, subsystem);
    match spawned {
        Ok(spawned) => {
            let duration = table.authorized.session_duration;
            let child = spawned.child;
            let reader = spawned.reader;
            let extra = spawned.extra;
            let installed = match table.channels.lock() {
                Ok(mut channels) => match channels.get_mut(&recipient) {
                    Some(channel) if !channel.started => {
                        channel.started = true;
                        channel.child = Some(Arc::clone(&child));
                        channel.pid = spawned.pid;
                        channel.input = Some(spawned.input);
                        channel.pty_master = spawned.pty_master;
                        true
                    }
                    _ => false,
                },
                Err(_) => false,
            };
            if !installed {
                if let Some(recording) = &recording {
                    recording.close();
                }
                #[cfg(unix)]
                if let Some(pid) = spawned.pid {
                    let pid = i32::try_from(pid).unwrap_or(0);
                    if pid > 0 {
                        // SAFETY: the pid is the session leader this server spawned and owns its process group.
                        unsafe {
                            libc::kill(-pid, libc::SIGKILL);
                        }
                    }
                }
                #[cfg(not(unix))]
                if let Ok(mut child) = child.lock() {
                    let _ = child.kill();
                }
                reply_channel_request(table, recipient, want_reply, false);
                return;
            }
            reply_channel_request(table, recipient, want_reply, true);
            if let Some(duration) = duration {
                let table = Arc::clone(table);
                let _ = thread::Builder::new()
                    .name("ferrox-ssh-limit".to_owned())
                    .spawn(move || {
                        thread::sleep(duration);
                        let removed = table
                            .channels
                            .lock()
                            .ok()
                            .and_then(|mut channels| channels.remove(&recipient));
                        if let Some(mut channel) = removed {
                            let mut notice = vec![MSG_CHANNEL_DATA];
                            put_u32(&mut notice, remote);
                            put_str(&mut notice, b"Session duration exceeded.\r\n");
                            let _ = send_packet(&table.writer, &notice);
                            kill_channel(&mut channel);
                            let _ = send_packet(&table.writer, &exit_request(remote, 1));
                            let _ = send_packet(
                                &table.writer,
                                &channel_simple(MSG_CHANNEL_EOF, remote),
                            );
                            let _ = send_packet(
                                &table.writer,
                                &channel_simple(MSG_CHANNEL_CLOSE, remote),
                            );
                            table.window_cv.notify_all();
                        }
                    });
            }
            if let Some(recording) = recording
                .as_ref()
                .filter(|recording| recording.terminates_on_failure())
            {
                let recording = Arc::clone(recording);
                let table = Arc::clone(table);
                let child = Arc::clone(&child);
                let _ = thread::Builder::new()
                    .name("ferrox-ssh-rec-term".to_owned())
                    .spawn(move || {
                        let Some(message) = recording.wait_termination() else {
                            return;
                        };
                        let text = format!("\r\n\r\n{message}\r\n\r\n");
                        send_stderr(&table, remote, text.as_bytes());
                        #[cfg(unix)]
                        if let Ok(child) = child.lock() {
                            let pid = i32::try_from(child.id()).unwrap_or(0);
                            if pid > 0 {
                                // SAFETY: the pid belongs to this server's child and is its own process group leader.
                                unsafe {
                                    libc::kill(-pid, libc::SIGKILL);
                                }
                            }
                        }
                        #[cfg(not(unix))]
                        if let Ok(mut child) = child.lock() {
                            let _ = child.kill();
                        }
                    });
            }
            let table = Arc::clone(table);
            let _ = thread::Builder::new()
                .name("ferrox-ssh-session".to_owned())
                .spawn(move || {
                    pump_process(&table, recipient, remote, &child, reader, extra, recording);
                });
        }
        Err(error) => {
            if let Some(recording) = &recording {
                recording.close();
            }
            reply_channel_request(table, recipient, want_reply, false);
            let text = format!("{error}\r\n");
            let mut payload = vec![MSG_CHANNEL_DATA];
            put_u32(&mut payload, remote);
            put_str(&mut payload, text.as_bytes());
            let _ = send_packet(&table.writer, &payload);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn spawn_session(
    table: &Arc<ChannelTable>,
    env: &[(String, String)],
    pty: Option<&PtyRequest>,
    command: Option<String>,
    subsystem: Option<&str>,
) -> Result<Spawned, String> {
    let user = resolve_user(&table.authorized.local_user)?;
    let (program, args) = if let Some(command) = command {
        (user.shell.clone(), vec!["-c".to_owned(), command])
    } else if let Some(subsystem) = subsystem {
        if subsystem != "sftp" {
            return Err(format!("unsupported subsystem `{subsystem}`"));
        }
        let path = find_sftp_server().ok_or_else(|| "sftp-server not found".to_owned())?;
        (path.to_string_lossy().into_owned(), Vec::new())
    } else {
        let base = Path::new(&user.shell)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("sh");
        (user.shell.clone(), vec![format!("-{base}")])
    };
    let mut process = Command::new(&program);
    process.args(&args);
    process.current_dir(&user.home);
    process.env_clear();
    process.env("USER", &user.name);
    process.env("LOGNAME", &user.name);
    process.env("HOME", &user.home);
    process.env("SHELL", &user.shell);
    process.env(
        "PATH",
        std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_owned()),
    );
    process.env(
        "SSH_CONNECTION",
        format!(
            "{} {} {} {}",
            table.remote.ip(),
            table.remote.port(),
            table.local.ip(),
            table.local.port()
        ),
    );
    process.env(
        "SSH_CLIENT",
        format!(
            "{} {} {}",
            table.remote.ip(),
            table.remote.port(),
            table.local.port()
        ),
    );
    #[cfg(unix)]
    if let Some(path) = table
        .agent
        .lock()
        .ok()
        .and_then(|agent| agent.as_ref().map(|state| state.path.clone()))
    {
        process.env("SSH_AUTH_SOCK", path);
    }
    if let Some(pty) = pty {
        process.env("TERM", &pty.term);
    }
    for (name, value) in env {
        if pty.is_some() && name.as_str() == "TERM" {
            continue;
        }
        process.env(name, value);
    }
    #[cfg(unix)]
    let pty_master = if let Some(pty) = pty {
        let (master, slave) = open_pty(pty)?;
        let stdin = slave.try_clone().map_err(|error| error.to_string())?;
        let stdout = slave.try_clone().map_err(|error| error.to_string())?;
        let stderr = slave.try_clone().map_err(|error| error.to_string())?;
        process.stdin(Stdio::from(stdin));
        process.stdout(Stdio::from(stdout));
        process.stderr(Stdio::from(stderr));
        drop(slave);
        Some(master)
    } else {
        process.stdin(Stdio::piped());
        process.stdout(Stdio::piped());
        process.stderr(Stdio::piped());
        None
    };
    #[cfg(not(unix))]
    let pty_master: Option<File> = {
        let _ = &pty;
        process.stdin(Stdio::piped());
        process.stdout(Stdio::piped());
        process.stderr(Stdio::piped());
        None
    };
    #[cfg(unix)]
    configure_unix_process(&mut process, &user, pty.is_some());
    let child = process.spawn().map_err(|error| error.to_string())?;
    let pid = child.id();
    let child = Arc::new(Mutex::new(child));
    #[cfg(unix)]
    if let Some(master) = pty_master {
        let reader = master.try_clone().map_err(|error| error.to_string())?;
        let master = Arc::new(master);
        return Ok(Spawned {
            child,
            pid: Some(pid),
            input: ChannelInput::Pty(Arc::clone(&master)),
            pty_master: Some(master),
            reader: Box::new(reader),
            extra: None,
        });
    }
    #[cfg(not(unix))]
    let _ = pty_master;
    let mut child_lock = child
        .lock()
        .map_err(|_| "child state is poisoned".to_owned())?;
    let input = child_lock
        .stdin
        .take()
        .ok_or_else(|| "child has no stdin".to_owned())?;
    let stdout = child_lock
        .stdout
        .take()
        .ok_or_else(|| "child has no stdout".to_owned())?;
    let stderr = child_lock.stderr.take();
    drop(child_lock);
    Ok(Spawned {
        child,
        pid: Some(pid),
        input: ChannelInput::Stream(Box::new(input)),
        pty_master: None,
        reader: Box::new(stdout),
        extra: stderr.map(|stderr| Box::new(stderr) as Box<dyn Read + Send>),
    })
}

#[cfg(unix)]
fn open_pty(pty: &PtyRequest) -> Result<(File, File), String> {
    use std::os::fd::FromRawFd as _;
    let mut master = 0;
    let mut slave = 0;
    // SAFETY: openpty fills the two descriptors and uses the null termios/winsize defaults.
    let outcome = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if outcome != 0 {
        return Err(format!("openpty: {}", io::Error::last_os_error()));
    }
    // SAFETY: openpty returned two live descriptors that this function owns.
    let master = unsafe { File::from_raw_fd(master) };
    // SAFETY: openpty returned two live descriptors that this function owns.
    let slave = unsafe { File::from_raw_fd(slave) };
    resize_pty(&master, pty.rows, pty.cols, pty.width, pty.height);
    Ok((master, slave))
}

#[cfg(unix)]
fn configure_unix_process(process: &mut Command, user: &LocalUser, pty: bool) {
    use std::ffi::CString;
    use std::os::unix::process::CommandExt as _;
    let name = CString::new(user.name.as_str())
        .unwrap_or_else(|_| CString::new("").expect("an empty cstring is valid"));
    let gid = user.gid;
    let switch = user.switch;
    let uid = user.uid;
    // SAFETY: the closure only calls async-signal-safe credential and terminal setup calls in the forked child.
    unsafe {
        process.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(target_vendor = "apple")]
            let tiocsctty = libc::c_ulong::from(libc::TIOCSCTTY);
            #[cfg(not(target_vendor = "apple"))]
            let tiocsctty = libc::TIOCSCTTY;
            if pty && libc::ioctl(0, tiocsctty, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if switch {
                if let Some(gid) = gid
                    && libc::setgid(gid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(gid) = gid
                    && libc::initgroups(name.as_ptr(), gid as _) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(uid) = uid
                    && libc::setuid(uid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
fn resize_pty(master: &File, rows: u32, cols: u32, width: u32, height: u32) {
    use std::os::fd::AsRawFd as _;
    let size = libc::winsize {
        ws_row: u16::try_from(rows).unwrap_or(u16::MAX),
        ws_col: u16::try_from(cols).unwrap_or(u16::MAX),
        ws_xpixel: u16::try_from(width).unwrap_or(u16::MAX),
        ws_ypixel: u16::try_from(height).unwrap_or(u16::MAX),
    };
    // SAFETY: the descriptor is a live pty master and ioctl writes the supplied window size.
    unsafe {
        libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size);
    }
}

#[cfg(not(unix))]
fn resize_pty(_master: &File, _rows: u32, _cols: u32, _width: u32, _height: u32) {}

fn find_sftp_server() -> Option<PathBuf> {
    for path in [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
    ] {
        let path = Path::new(path);
        if path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    let paths = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&paths) {
        let candidate = directory.join("sftp-server");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[allow(clippy::needless_pass_by_value)]
fn pump_process(
    table: &Arc<ChannelTable>,
    local_id: u32,
    remote: u32,
    child: &Arc<Mutex<Child>>,
    reader: Box<dyn Read + Send>,
    extra: Option<Box<dyn Read + Send>>,
    recording: Option<Arc<Recording>>,
) {
    let failed = Arc::new(AtomicBool::new(false));
    let helper = extra.map(|mut reader| {
        let table = Arc::clone(table);
        let failed = Arc::clone(&failed);
        let recording = recording.clone();
        thread::spawn(move || {
            if !copy_output(&table, local_id, remote, &mut reader, recording.as_deref()) {
                failed.store(true, Ordering::Release);
            }
        })
    });
    let mut reader = reader;
    if !copy_output(table, local_id, remote, &mut reader, recording.as_deref()) {
        failed.store(true, Ordering::Release);
    }
    if let Some(helper) = helper {
        let _ = helper.join();
    }
    if let Some(recording) = &recording {
        recording.close();
    }
    if failed.load(Ordering::Acquire) {
        #[cfg(unix)]
        if let Ok(child) = child.lock() {
            let pid = i32::try_from(child.id()).unwrap_or(0);
            if pid > 0 {
                // SAFETY: the pid belongs to this server's child and is its own process group leader.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
        }
        #[cfg(not(unix))]
        if let Ok(mut child) = child.lock() {
            let _ = child.kill();
        }
    }
    let status = loop {
        match child.lock() {
            Ok(mut child) => match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {}
                Err(_) => break None,
            },
            Err(_) => break None,
        }
        thread::sleep(Duration::from_millis(20));
    };
    let code = status
        .and_then(|status| status.code())
        .map_or(1, |code| u32::try_from(code).unwrap_or(1));
    let _ = send_packet(&table.writer, &exit_request(remote, code));
    let _ = send_packet(&table.writer, &channel_simple(MSG_CHANNEL_EOF, remote));
    let _ = send_packet(&table.writer, &channel_simple(MSG_CHANNEL_CLOSE, remote));
    if let Ok(mut channels) = table.channels.lock() {
        channels.remove(&local_id);
        table.window_cv.notify_all();
    }
}

fn copy_output(
    table: &Arc<ChannelTable>,
    local_id: u32,
    remote: u32,
    reader: &mut dyn Read,
    recording: Option<&Recording>,
) -> bool {
    let mut buffer = vec![0u8; MAX_CHANNEL_PAYLOAD];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) | Err(_) => return true,
            Ok(read) => {
                if let Some(recording) = recording {
                    recording.write_output(&buffer[..read]);
                }
                if send_channel_data_wait(table, local_id, remote, &buffer[..read]).is_err() {
                    return false;
                }
            }
        }
    }
}

fn exit_request(remote: u32, code: u32) -> Vec<u8> {
    let mut payload = vec![MSG_CHANNEL_REQUEST];
    put_u32(&mut payload, remote);
    put_str(&mut payload, b"exit-status");
    payload.push(0);
    put_u32(&mut payload, code);
    payload
}

#[cfg(test)]
mod tests {
    use super::{env_accepted, wildcard_match};

    #[test]
    fn filters_environment_variables() {
        let allowed = vec!["MY_*".to_owned(), "[XY]VAR".to_owned()];
        assert!(env_accepted("LANG", &[]));
        assert!(env_accepted("LC_ALL", &[]));
        assert!(env_accepted("TERM", &[]));
        assert!(env_accepted("MY_VALUE", &allowed));
        assert!(!env_accepted("LD_PRELOAD", &["*".to_owned()]));
        assert!(!env_accepted("DYLD_INSERT_LIBRARIES", &["*".to_owned()]));
        assert!(!env_accepted("BASH_ENV", &["*".to_owned()]));
        assert!(!env_accepted("PATH", &["*".to_owned()]));
        assert!(!env_accepted("OTHER", &allowed));
        assert!(wildcard_match("MY_*", "MY_VALUE"));
        assert!(!wildcard_match("MY_?", "MY_LONG"));
    }
}
