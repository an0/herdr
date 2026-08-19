//! Eternal Terminal port forwarding for the local remote-attach client.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use interprocess::local_socket::traits::Listener as _;
use interprocess::local_socket::ListenerNonblockingMode;
use interprocess::TryClone as _;
use portable_pty::{
    native_pty_system, Child as PtyChild, CommandBuilder, ExitStatus, MasterPty, PtySize,
};

const ET_START_TIMEOUT: Duration = Duration::from_secs(60);
const ET_START_POLL: Duration = Duration::from_millis(50);
const RELAY_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const LOCAL_ACCEPT_POLL: Duration = Duration::from_millis(50);
const BRIDGE_SOCKET_PERMISSION_MODE: u32 = 0o600;
const TUNNEL_PTY_ROWS: u16 = 24;
const TUNNEL_PTY_COLS: u16 = 120;

pub(super) fn validate_options(target: &str, tunnel_command: Option<&str>) -> io::Result<()> {
    if tunnel_command.is_none() {
        validate_direct_et_target(target)?;
    }
    Ok(())
}

pub(super) struct EtPortBridge {
    local_bridge: Option<LocalTcpBridge>,
    tunnel: Option<EtTunnel>,
}

impl EtPortBridge {
    pub(super) fn start(
        target: &str,
        et_port: Option<u16>,
        tunnel_command: Option<&str>,
        remote_port: u16,
        token: &str,
        local_socket: PathBuf,
    ) -> io::Result<Self> {
        let (tunnel, tcp) = EtTunnel::start(target, et_port, tunnel_command, remote_port, token)?;
        let local_bridge = LocalTcpBridge::start(local_socket, tcp)?;
        Ok(Self {
            local_bridge: Some(local_bridge),
            tunnel: Some(tunnel),
        })
    }
}

impl Drop for EtPortBridge {
    fn drop(&mut self) {
        self.local_bridge.take();
        self.tunnel.take();
    }
}

struct EtTunnel {
    process: Option<TunnelProcess>,
    directory: PathBuf,
    log_path: PathBuf,
}

impl EtTunnel {
    fn start(
        target: &str,
        et_port: Option<u16>,
        tunnel_command: Option<&str>,
        remote_port: u16,
        token: &str,
    ) -> io::Result<(Self, TcpStream)> {
        validate_options(target, tunnel_command)?;
        let local_port = unused_loopback_port()?;
        let directory = private_tunnel_dir()?;
        let log_path = directory.join("tunnel.log");
        let log = File::create(&log_path)?;
        let mut command =
            tunnel_process_command(target, et_port, tunnel_command, local_port, remote_port)?;
        command.env("ET_NO_TELEMETRY", "1");
        command.env("HERDR_REMOTE_TARGET", target);
        command.env("HERDR_REMOTE_LOCAL_PORT", local_port.to_string());
        command.env("HERDR_REMOTE_PORT", remote_port.to_string());
        command.env("HERDR_REMOTE_ET_PORT", et_port.unwrap_or(2022).to_string());
        command.env("HERDR_REMOTE_TUNNEL", format!("{local_port}:{remote_port}"));

        let process = TunnelProcess::spawn(command, log).map_err(|err| {
            let _ = fs::remove_dir_all(&directory);
            io::Error::new(
                err.kind(),
                format!("failed to start Eternal Terminal tunnel: {err}"),
            )
        })?;
        let mut tunnel = Self {
            process: Some(process),
            directory,
            log_path,
        };
        let tcp = tunnel.wait_until_connected(local_port, token)?;
        Ok((tunnel, tcp))
    }

    fn wait_until_connected(&mut self, local_port: u16, token: &str) -> io::Result<TcpStream> {
        let deadline = Instant::now() + ET_START_TIMEOUT;
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_port);

        loop {
            if let Some(status) = self
                .process
                .as_mut()
                .map(TunnelProcess::try_wait)
                .transpose()?
                .flatten()
            {
                if !status.success() {
                    return Err(self.start_error(&format!(
                        "tunnel command exited with {status} before the relay was ready"
                    )));
                }
            }

            let connect_error = match TcpStream::connect_timeout(&address.into(), ET_START_POLL) {
                Ok(mut stream) => match authenticate_remote_relay(&mut stream, token) {
                    Ok(()) => return Ok(stream),
                    Err(err) => err,
                },
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    err
                }
                Err(err) => return Err(err),
            };

            if Instant::now() >= deadline {
                return Err(self.start_error(&format!(
                    "timed out waiting for the Eternal Terminal tunnel: {connect_error}"
                )));
            }
            thread::sleep(ET_START_POLL);
        }
    }

    fn start_error(&self, message: &str) -> io::Error {
        let log = fs::read(&self.log_path).unwrap_or_default();
        let start = log.len().saturating_sub(4096);
        let log = String::from_utf8_lossy(&log[start..]);
        let log = log.trim();
        if log.is_empty() {
            io::Error::other(format!(
                "{message}; verify the tunnel command can reach etserver"
            ))
        } else {
            io::Error::other(format!("{message}: {log}"))
        }
    }
}

impl Drop for EtTunnel {
    fn drop(&mut self) {
        self.process.take();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

struct TunnelProcess {
    child: Option<Box<dyn PtyChild + Send + Sync>>,
    process_group_id: Option<u32>,
    _master: Box<dyn MasterPty + Send>,
}

impl TunnelProcess {
    fn spawn(command: CommandBuilder, mut log: File) -> io::Result<Self> {
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: TUNNEL_PTY_ROWS,
                cols: TUNNEL_PTY_COLS,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| io::Error::other(err.to_string()))?;
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|err| io::Error::other(err.to_string()))?;
        let child = pair
            .slave
            .spawn_command(command)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let process_group_id = child.process_id();

        let process = Self {
            child: Some(child),
            process_group_id,
            _master: pair.master,
        };
        // The reader exits when the PTY closes. Joining it during teardown could
        // hang if an external wrapper deliberately leaves a detached descendant.
        let output_thread = thread::Builder::new()
            .name("herdr-et-tunnel-log".to_string())
            .spawn(move || {
                let _ = io::copy(&mut reader, &mut log);
            });
        if let Err(err) = output_thread {
            drop(process);
            return Err(err);
        }

        Ok(process)
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        let status = child.try_wait()?;
        if status.is_some() {
            self.child.take();
        }
        Ok(status)
    }
}

impl Drop for TunnelProcess {
    fn drop(&mut self) {
        terminate_tunnel_process(self);
    }
}

fn tunnel_process_command(
    target: &str,
    et_port: Option<u16>,
    tunnel_command: Option<&str>,
    local_port: u16,
    remote_port: u16,
) -> io::Result<CommandBuilder> {
    if let Some(template) = tunnel_command {
        let rendered = render_tunnel_command(
            template,
            target,
            et_port.unwrap_or(2022),
            local_port,
            remote_port,
        );
        let mut command = CommandBuilder::new("/bin/sh");
        command.arg("-c");
        command.arg(rendered);
        return Ok(command);
    }

    let mut command = CommandBuilder::new("et");
    command.arg("-N");
    if let Some(port) = et_port {
        command.arg("-p");
        command.arg(port.to_string());
    }
    command.arg("-t");
    command.arg(format!("{local_port}:{remote_port}"));
    command.arg(target);
    Ok(command)
}

fn render_tunnel_command(
    template: &str,
    target: &str,
    et_port: u16,
    local_port: u16,
    remote_port: u16,
) -> String {
    template
        .replace("{et_port}", &et_port.to_string())
        .replace("{local_port}", &local_port.to_string())
        .replace("{remote_port}", &remote_port.to_string())
        .replace(
            "{tunnel}",
            &super::shell_quote(&format!("{local_port}:{remote_port}")),
        )
        .replace("{target}", &super::shell_quote(target))
}

fn validate_direct_et_target(target: &str) -> io::Result<()> {
    if target.contains("://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Eternal Terminal transport does not accept SSH URI targets by default; use an SSH Host alias or --remote-tunnel-command",
        ));
    }
    Ok(())
}

fn authenticate_remote_relay(stream: &mut TcpStream, token: &str) -> io::Result<()> {
    stream.set_read_timeout(Some(RELAY_AUTH_TIMEOUT))?;
    stream.set_write_timeout(Some(RELAY_AUTH_TIMEOUT))?;
    stream.write_all(super::REMOTE_RELAY_HANDSHAKE_PREFIX)?;
    stream.write_all(token.as_bytes())?;
    stream.flush()?;
    let mut ack = [0_u8; 1];
    stream.read_exact(&mut ack)?;
    if ack[0] != super::REMOTE_RELAY_HANDSHAKE_ACK {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "remote client relay rejected the tunnel",
        ));
    }
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)
}

struct LocalTcpBridge {
    local_socket: PathBuf,
    socket_identity: crate::ipc::SocketFileIdentity,
    should_stop: Arc<AtomicBool>,
    tcp: TcpStream,
    thread: Option<JoinHandle<()>>,
}

impl LocalTcpBridge {
    fn start(local_socket: PathBuf, tcp: TcpStream) -> io::Result<Self> {
        crate::ipc::prepare_socket_path(&local_socket, |path| {
            format!("remote bridge is already listening at {}", path.display())
        })?;
        let listener = crate::ipc::bind_private_local_listener(&local_socket)?;
        let socket_identity = crate::ipc::socket_file_identity(&local_socket)?;
        if let Err(err) =
            crate::ipc::restrict_socket_permissions(&local_socket, BRIDGE_SOCKET_PERMISSION_MODE)
        {
            let _ = crate::ipc::remove_socket_file_if_owned(&local_socket, &socket_identity);
            return Err(err);
        }
        if let Err(err) = listener.set_nonblocking(ListenerNonblockingMode::Accept) {
            let _ = crate::ipc::remove_socket_file_if_owned(&local_socket, &socket_identity);
            return Err(err);
        }

        let controller = match tcp.try_clone() {
            Ok(controller) => controller,
            Err(err) => {
                let _ = crate::ipc::remove_socket_file_if_owned(&local_socket, &socket_identity);
                return Err(err);
            }
        };
        let should_stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&should_stop);
        let thread = thread::spawn(move || loop {
            if thread_stop.load(Ordering::Acquire) {
                break;
            }
            match listener.accept() {
                Ok(mut local) => {
                    if let Err(err) = crate::ipc::set_local_stream_polling(&mut local, false)
                        .and_then(|()| bridge_local_to_tcp(local, tcp))
                    {
                        tracing::error!(error = %err, "Eternal Terminal client bridge failed");
                    }
                    // Reattach starts a new bridge, so this bridge owns exactly
                    // the one local client connection it authenticated for.
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(LOCAL_ACCEPT_POLL);
                }
                Err(err) => {
                    tracing::error!(error = %err, "Eternal Terminal client listener failed");
                    break;
                }
            }
        });

        Ok(Self {
            local_socket,
            socket_identity,
            should_stop,
            tcp: controller,
            thread: Some(thread),
        })
    }
}

impl Drop for LocalTcpBridge {
    fn drop(&mut self) {
        self.should_stop.store(true, Ordering::Release);
        let _ = self.tcp.shutdown(Shutdown::Both);
        let _ = crate::ipc::remove_socket_file_if_owned(&self.local_socket, &self.socket_identity);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn bridge_local_to_tcp(local: crate::ipc::LocalStream, tcp: TcpStream) -> io::Result<()> {
    let mut local_to_tcp = local.try_clone()?;
    let mut tcp_from_local = tcp.try_clone()?;
    let mut tcp_to_local = tcp;
    let mut local_from_tcp = local;

    let upload = thread::spawn(move || {
        let result = super::copy_flush(&mut local_to_tcp, &mut tcp_from_local);
        let _ = tcp_from_local.shutdown(Shutdown::Write);
        result
    });
    let download = super::copy_flush(&mut tcp_to_local, &mut local_from_tcp);
    let crate::ipc::LocalStream::UdSocket(local_from_tcp) = local_from_tcp;
    let _ = local_from_tcp.inner().shutdown(Shutdown::Write);
    let upload = upload
        .join()
        .map_err(|_| io::Error::other("Eternal Terminal bridge worker panicked"))?;
    download?;
    upload?;
    Ok(())
}

fn unused_loopback_port() -> io::Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.local_addr().map(|address| address.port())
}

fn private_tunnel_dir() -> io::Result<PathBuf> {
    let base = crate::platform::remote_private_temp_base();
    for attempt in 0..100 {
        let directory = base.join(format!("herdr-et-{}-{attempt}", std::process::id()));
        match crate::platform::create_remote_private_dir(&directory) {
            Ok(()) => return Ok(directory),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create private Eternal Terminal tunnel directory",
    ))
}

fn terminate_tunnel_process(process: &mut TunnelProcess) {
    if let Some(process_group_id) = process.process_group_id {
        signal_tunnel_process_group(process_group_id, libc::SIGTERM);
    } else if let Some(child) = process.child.as_mut() {
        let _ = child.kill();
    }

    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        let child_exited = process
            .try_wait()
            .map_or(true, |status| status.is_some() || process.child.is_none());
        let group_exited = process
            .process_group_id
            .is_none_or(|process_group_id| !tunnel_process_group_exists(process_group_id));
        if child_exited && group_exited {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }

    if let Some(process_group_id) = process.process_group_id {
        signal_tunnel_process_group(process_group_id, libc::SIGKILL);
    } else if let Some(child) = process.child.as_mut() {
        let _ = child.kill();
    }
    if let Some(mut child) = process.child.take() {
        let _ = child.wait();
    }
}

fn signal_tunnel_process_group(process_group_id: u32, signal: i32) {
    let Ok(process_group_id) = i32::try_from(process_group_id) else {
        return;
    };
    unsafe {
        let _ = libc::kill(-process_group_id, signal);
    }
}

fn tunnel_process_group_exists(process_group_id: u32) -> bool {
    let Ok(process_group_id) = i32::try_from(process_group_id) else {
        return false;
    };
    let result = unsafe { libc::kill(-process_group_id, 0) };
    result == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_et_command_uses_tcp_tunnel_and_optional_port() {
        let command = tunnel_process_command("dev", Some(22022), None, 30001, 30002).unwrap();
        let args = command.get_argv();
        assert_eq!(
            args,
            ["et", "-N", "-p", "22022", "-t", "30001:30002", "dev"]
                .into_iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
                .as_slice()
        );
    }

    #[test]
    fn custom_tunnel_command_quotes_target_and_expands_ports() {
        let rendered = render_tunnel_command(
            "remote-forwarder --host {target} --port {et_port} --tunnel {tunnel}",
            "host name",
            22022,
            30001,
            30002,
        );
        assert_eq!(
            rendered,
            "remote-forwarder --host 'host name' --port 22022 --tunnel 30001:30002"
        );
    }

    #[test]
    fn direct_et_rejects_ssh_uri_target() {
        let err = validate_direct_et_target("ssh://user@host:22").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn tunnel_process_has_an_isolated_tty() {
        let directory = private_tunnel_dir().unwrap();
        let log_path = directory.join("tunnel.log");
        let log = File::create(&log_path).unwrap();
        let mut command = CommandBuilder::new("/bin/sh");
        command.args([
            "-c",
            "test -t 0 && test -t 1 && test -t 2 && printf private-tty",
        ]);
        let mut process = TunnelProcess::spawn(command, log).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = process.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "tunnel process did not exit");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success());

        let output = loop {
            let output = fs::read_to_string(&log_path).unwrap();
            if output.contains("private-tty") {
                break output;
            }
            assert!(Instant::now() < deadline, "tunnel output was not drained");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(output.contains("private-tty"));

        drop(process);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn local_bridge_carries_bytes_in_both_directions() {
        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let tcp_client = TcpStream::connect(tcp_listener.local_addr().unwrap()).unwrap();
        let (mut tcp_peer, _) = tcp_listener.accept().unwrap();
        let local_socket = crate::platform::remote_bridge_endpoint_path(
            &format!("herdr-et-bridge-test-{}.sock", std::process::id()),
            &format!("herdr-et-test-{}.sock", std::process::id()),
        );
        let bridge = LocalTcpBridge::start(local_socket.clone(), tcp_client).unwrap();
        let mut local = crate::ipc::connect_local_stream(&local_socket).unwrap();

        local.write_all(b"local-to-remote").unwrap();
        local.flush().unwrap();
        let mut upload = [0_u8; 15];
        tcp_peer.read_exact(&mut upload).unwrap();
        assert_eq!(&upload, b"local-to-remote");

        tcp_peer.write_all(b"remote-to-local").unwrap();
        tcp_peer.flush().unwrap();
        let mut download = [0_u8; 15];
        local.read_exact(&mut download).unwrap();
        assert_eq!(&download, b"remote-to-local");

        drop(local);
        drop(tcp_peer);
        drop(bridge);
    }
}
