//! Unix remote-host bridges for SSH stdio and authenticated TCP forwarding.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const RELAY_TOKEN_ENV_VAR: &str = "HERDR_REMOTE_RELAY_TOKEN";
const RELAY_READY_PATH_ENV_VAR: &str = "HERDR_REMOTE_RELAY_READY_PATH";
const RELAY_TOKEN_BYTES: usize = 32;
const RELAY_READY_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
const RELAY_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const RELAY_POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(serde::Serialize)]
struct RelayEndpoint {
    port: u16,
    token: String,
}

pub(crate) fn run_remote_client_bridge() -> io::Result<()> {
    ensure_remote_server_running()?;

    let socket_path = crate::server::socket_paths::client_socket_path();
    let stream = UnixStream::connect(&socket_path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "failed to connect to remote Herdr client socket {}: {err}",
                socket_path.display()
            ),
        )
    })?;

    let mut stdout = io::stdout().lock();
    let mut socket_to_stdout = stream.try_clone()?;
    let mut stdin_to_socket = stream;

    let _upload = thread::spawn(move || {
        let mut stdin = io::stdin();
        let _ = super::copy_flush(&mut stdin, &mut stdin_to_socket);
        let _ = stdin_to_socket.shutdown(std::net::Shutdown::Write);
    });

    super::copy_flush(&mut socket_to_stdout, &mut stdout).map(|_| ())
}

pub(crate) fn start_remote_client_relay() -> io::Result<()> {
    ensure_remote_server_running()?;

    let token = random_relay_token()?;
    let directory = private_relay_dir()?;
    let ready_path = directory.join("ready");
    let exe = std::env::current_exe()?;
    let mut command = Command::new(exe);
    command
        .arg("remote-client-relay-run")
        .env(RELAY_TOKEN_ENV_VAR, &token)
        .env(RELAY_READY_PATH_ENV_VAR, &ready_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::platform::detach_server_daemon_command(&mut command);

    let mut child = command.spawn().map_err(|err| {
        let _ = fs::remove_dir(&directory);
        io::Error::new(
            err.kind(),
            format!("failed to start remote client relay: {err}"),
        )
    })?;
    let port = match wait_for_relay_ready(&mut child, &ready_path) {
        Ok(port) => port,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&ready_path);
            let _ = fs::remove_file(ready_temp_path(&ready_path));
            let _ = fs::remove_dir(&directory);
            return Err(err);
        }
    };
    let _ = fs::remove_file(&ready_path);

    serde_json::to_writer(io::stdout().lock(), &RelayEndpoint { port, token })?;
    println!();
    Ok(())
}

pub(crate) fn run_remote_client_relay() -> io::Result<()> {
    let token = std::env::var(RELAY_TOKEN_ENV_VAR).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "remote client relay token is missing",
        )
    })?;
    validate_relay_token(&token)?;
    let ready_path = std::env::var_os(RELAY_READY_PATH_ENV_VAR)
        .map(PathBuf::from)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "remote client relay ready path is missing",
            )
        })?;
    validate_ready_path(&ready_path)?;
    let _cleanup = RelayReadyCleanup::new(ready_path.clone());

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    write_ready_port(&ready_path, port)?;

    let tcp = accept_authenticated_relay(&listener, &token, RELAY_CONNECT_TIMEOUT)?;
    tcp.set_read_timeout(None)?;
    tcp.set_write_timeout(None)?;

    let socket_path = crate::server::socket_paths::client_socket_path();
    let local = UnixStream::connect(&socket_path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "failed to connect remote client relay to {}: {err}",
                socket_path.display()
            ),
        )
    })?;
    bridge_tcp_to_local(tcp, local)
}

fn wait_for_relay_ready(child: &mut Child, ready_path: &Path) -> io::Result<u16> {
    let deadline = Instant::now() + RELAY_READY_TIMEOUT;
    loop {
        match fs::read_to_string(ready_path) {
            Ok(value) => {
                return value
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "remote client relay wrote an invalid port",
                        )
                    });
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!(
                "remote client relay exited with {status} before becoming ready"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for remote client relay",
            ));
        }
        thread::sleep(RELAY_POLL_INTERVAL);
    }
}

fn accept_authenticated_relay(
    listener: &TcpListener,
    token: &str,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_read_timeout(Some(RELAY_AUTH_TIMEOUT))?;
                stream.set_write_timeout(Some(RELAY_AUTH_TIMEOUT))?;
                if authenticate_relay_stream(&mut stream, token).is_ok() {
                    return Ok(stream);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for an authenticated remote client relay connection",
            ));
        }
        thread::sleep(RELAY_POLL_INTERVAL);
    }
}

fn authenticate_relay_stream(stream: &mut TcpStream, expected_token: &str) -> io::Result<()> {
    let expected_len = super::REMOTE_RELAY_HANDSHAKE_PREFIX.len() + expected_token.len();
    let mut handshake = vec![0_u8; expected_len];
    stream.read_exact(&mut handshake)?;
    let (prefix, token) = handshake.split_at(super::REMOTE_RELAY_HANDSHAKE_PREFIX.len());
    if !constant_time_eq(prefix, super::REMOTE_RELAY_HANDSHAKE_PREFIX)
        || !constant_time_eq(token, expected_token.as_bytes())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "remote client relay authentication failed",
        ));
    }
    stream.write_all(&[super::REMOTE_RELAY_HANDSHAKE_ACK])?;
    stream.flush()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

fn bridge_tcp_to_local(tcp: TcpStream, local: UnixStream) -> io::Result<()> {
    let mut tcp_to_local = tcp.try_clone()?;
    let mut local_from_tcp = local.try_clone()?;
    let mut local_to_tcp = local;
    let mut tcp_from_local = tcp;

    let upload = thread::spawn(move || {
        let result = super::copy_flush(&mut local_to_tcp, &mut tcp_from_local);
        let _ = tcp_from_local.shutdown(Shutdown::Write);
        result
    });
    let download = super::copy_flush(&mut tcp_to_local, &mut local_from_tcp);
    let _ = local_from_tcp.shutdown(Shutdown::Write);
    let upload = upload
        .join()
        .map_err(|_| io::Error::other("remote client relay worker panicked"))?;
    download?;
    upload?;
    Ok(())
}

fn random_relay_token() -> io::Result<String> {
    let mut bytes = [0_u8; RELAY_TOKEN_BYTES];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut token = String::with_capacity(RELAY_TOKEN_BYTES * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut token, "{byte:02x}")
            .map_err(|_| io::Error::other("failed to encode remote relay token"))?;
    }
    Ok(token)
}

fn validate_relay_token(token: &str) -> io::Result<()> {
    if token.len() == RELAY_TOKEN_BYTES * 2 && token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "remote client relay token is invalid",
        ))
    }
}

fn private_relay_dir() -> io::Result<PathBuf> {
    let base = crate::platform::remote_private_temp_base();
    for attempt in 0..100 {
        let directory = base.join(format!("herdr-relay-{}-{attempt}", std::process::id()));
        match crate::platform::create_remote_private_dir(&directory) {
            Ok(()) => return Ok(directory),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create private remote relay directory",
    ))
}

fn validate_ready_path(path: &Path) -> io::Result<()> {
    let valid_name = path.file_name().is_some_and(|name| name == "ready");
    let valid_parent = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("herdr-relay-"));
    if valid_name && valid_parent && path.is_absolute() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "remote client relay ready path is invalid",
        ))
    }
}

fn write_ready_port(path: &Path, port: u16) -> io::Result<()> {
    let temporary_path = ready_temp_path(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary_path)?;
    let result = (|| {
        writeln!(file, "{port}")?;
        file.flush()?;
        fs::rename(&temporary_path, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary_path);
    }
    result
}

fn ready_temp_path(path: &Path) -> PathBuf {
    path.with_extension("tmp")
}

struct RelayReadyCleanup {
    ready_path: PathBuf,
}

impl RelayReadyCleanup {
    fn new(ready_path: PathBuf) -> Self {
        Self { ready_path }
    }
}

impl Drop for RelayReadyCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.ready_path);
        let _ = fs::remove_file(ready_temp_path(&self.ready_path));
        if let Some(directory) = self.ready_path.parent() {
            let _ = fs::remove_dir(directory);
        }
    }
}

fn ensure_remote_server_running() -> io::Result<()> {
    let socket_path = crate::server::socket_paths::client_socket_path();
    if crate::server::autodetect::is_server_listening() {
        let status = crate::api::read_runtime_status_at(
            &crate::api::socket_path(),
            Duration::from_millis(500),
        )?
        .ok_or_else(|| io::Error::other("remote server status API is unavailable"))?;
        if status
            .capabilities
            .as_ref()
            .and_then(|capabilities| capabilities.endpoint_protocol_generation)
            == Some(crate::protocol::endpoint::ENDPOINT_PROTOCOL_GENERATION)
        {
            return Ok(());
        }
        return Err(io::Error::other(
            "remote herdr server needs one final update before this bridge can attach; rerun `herdr --remote` from an interactive terminal to approve it",
        ));
    }

    crate::server::autodetect::spawn_server_daemon()?;
    crate::server::autodetect::wait_for_server_socket(&socket_path, Duration::from_secs(5))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_rejects_bad_token_before_accepting_valid_client() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let token = "a".repeat(RELAY_TOKEN_BYTES * 2);
        let server_token = token.clone();
        let server = thread::spawn(move || {
            accept_authenticated_relay(&listener, &server_token, Duration::from_secs(2))
        });

        let mut rejected = TcpStream::connect(address).unwrap();
        rejected
            .write_all(super::super::REMOTE_RELAY_HANDSHAKE_PREFIX)
            .unwrap();
        rejected
            .write_all("b".repeat(RELAY_TOKEN_BYTES * 2).as_bytes())
            .unwrap();
        rejected.shutdown(Shutdown::Both).unwrap();

        let mut accepted = TcpStream::connect(address).unwrap();
        accepted
            .write_all(super::super::REMOTE_RELAY_HANDSHAKE_PREFIX)
            .unwrap();
        accepted.write_all(token.as_bytes()).unwrap();
        let mut ack = [1_u8; 1];
        accepted.read_exact(&mut ack).unwrap();

        assert_eq!(ack, [super::super::REMOTE_RELAY_HANDSHAKE_ACK]);
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn generated_relay_tokens_are_valid_and_distinct() {
        let first = random_relay_token().unwrap();
        let second = random_relay_token().unwrap();

        validate_relay_token(&first).unwrap();
        validate_relay_token(&second).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn relay_ready_path_must_use_private_relay_shape() {
        assert!(validate_ready_path(Path::new("/tmp/herdr-relay-123-0/ready")).is_ok());
        assert!(validate_ready_path(Path::new("/tmp/not-a-relay/ready")).is_err());
        assert!(validate_ready_path(Path::new("relative/herdr-relay-123-0/ready")).is_err());
    }
}
