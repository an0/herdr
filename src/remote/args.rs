pub(crate) const REATTACH_COMMAND_ENV_VAR: &str = "HERDR_REATTACH_COMMAND";
pub(crate) const REMOTE_KEYBINDINGS_ENV_VAR: &str = "HERDR_REMOTE_KEYBINDINGS";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteKeybindings {
    Local,
    Server,
}

impl RemoteKeybindings {
    pub(super) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "local" => Ok(Self::Local),
            "server" => Ok(Self::Server),
            _ => Err("--remote-keybindings must be 'local' or 'server'".to_string()),
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Server => "server",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteTransport {
    Ssh,
    Et,
}

impl RemoteTransport {
    pub(super) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "ssh" => Ok(Self::Ssh),
            "et" => Ok(Self::Et),
            _ => Err("--remote-transport must be 'ssh' or 'et'".to_string()),
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Et => "et",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteLaunch {
    pub(crate) target: String,
    pub(crate) keybindings: RemoteKeybindings,
    pub(crate) transport: RemoteTransport,
    pub(crate) et_port: Option<u16>,
    pub(crate) tunnel_command: Option<String>,
    pub(crate) live_handoff: bool,
}

pub(crate) fn extract_remote_args(
    args: &[String],
) -> Result<(Vec<String>, Option<RemoteLaunch>), String> {
    let mut cleaned = Vec::with_capacity(args.len());
    if let Some(program) = args.first() {
        cleaned.push(program.clone());
    }

    let mut remote_target = None;
    let mut keybindings = RemoteKeybindings::Local;
    let mut keybindings_seen = false;
    let mut transport = RemoteTransport::Ssh;
    let mut transport_seen = false;
    let mut et_port = None;
    let mut et_port_seen = false;
    let mut tunnel_command = None;
    let mut tunnel_command_seen = false;
    let mut live_handoff = false;
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            cleaned.extend_from_slice(&args[index..]);
            break;
        }
        if arg == "--handoff" {
            live_handoff = true;
            index += 1;
            continue;
        }
        if arg == "--remote" {
            if remote_target.is_some() {
                return Err("--remote can only be specified once".to_string());
            }
            let Some(value) = args.get(index + 1) else {
                return Err("missing value for --remote".to_string());
            };
            remote_target = Some(validate_remote_target(value)?.to_owned());
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--remote=") {
            if remote_target.is_some() {
                return Err("--remote can only be specified once".to_string());
            }
            remote_target = Some(validate_remote_target(value)?.to_owned());
            index += 1;
            continue;
        }
        if arg == "--remote-keybindings" {
            if keybindings_seen {
                return Err("--remote-keybindings can only be specified once".to_string());
            }
            let Some(value) = args.get(index + 1) else {
                return Err("missing value for --remote-keybindings".to_string());
            };
            keybindings = RemoteKeybindings::parse(value)?;
            keybindings_seen = true;
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--remote-keybindings=") {
            if keybindings_seen {
                return Err("--remote-keybindings can only be specified once".to_string());
            }
            keybindings = RemoteKeybindings::parse(value)?;
            keybindings_seen = true;
            index += 1;
            continue;
        }
        if arg == "--remote-transport" {
            if transport_seen {
                return Err("--remote-transport can only be specified once".to_string());
            }
            let Some(value) = args.get(index + 1) else {
                return Err("missing value for --remote-transport".to_string());
            };
            transport = RemoteTransport::parse(value)?;
            transport_seen = true;
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--remote-transport=") {
            if transport_seen {
                return Err("--remote-transport can only be specified once".to_string());
            }
            transport = RemoteTransport::parse(value)?;
            transport_seen = true;
            index += 1;
            continue;
        }
        if arg == "--remote-et-port" {
            if et_port_seen {
                return Err("--remote-et-port can only be specified once".to_string());
            }
            let Some(value) = args.get(index + 1) else {
                return Err("missing value for --remote-et-port".to_string());
            };
            et_port = Some(parse_remote_et_port(value)?);
            et_port_seen = true;
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--remote-et-port=") {
            if et_port_seen {
                return Err("--remote-et-port can only be specified once".to_string());
            }
            et_port = Some(parse_remote_et_port(value)?);
            et_port_seen = true;
            index += 1;
            continue;
        }
        if arg == "--remote-tunnel-command" {
            if tunnel_command_seen {
                return Err("--remote-tunnel-command can only be specified once".to_string());
            }
            let Some(value) = args.get(index + 1) else {
                return Err("missing value for --remote-tunnel-command".to_string());
            };
            tunnel_command = Some(validate_tunnel_command(value)?.to_owned());
            tunnel_command_seen = true;
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--remote-tunnel-command=") {
            if tunnel_command_seen {
                return Err("--remote-tunnel-command can only be specified once".to_string());
            }
            tunnel_command = Some(validate_tunnel_command(value)?.to_owned());
            tunnel_command_seen = true;
            index += 1;
            continue;
        }

        cleaned.push(arg.clone());
        index += 1;
    }

    let remote = remote_target.map(|target| RemoteLaunch {
        target,
        keybindings,
        transport,
        et_port,
        tunnel_command,
        live_handoff,
    });
    if remote.is_none() && keybindings_seen {
        return Err("--remote-keybindings requires --remote".to_string());
    }
    if remote.is_none() && transport_seen {
        return Err("--remote-transport requires --remote".to_string());
    }
    if remote.is_none() && et_port_seen {
        return Err("--remote-et-port requires --remote".to_string());
    }
    if remote.is_none() && tunnel_command_seen {
        return Err("--remote-tunnel-command requires --remote".to_string());
    }
    if remote.is_some() && transport != RemoteTransport::Et && et_port_seen {
        return Err("--remote-et-port requires --remote-transport et".to_string());
    }
    if remote.is_some() && transport != RemoteTransport::Et && tunnel_command_seen {
        return Err("--remote-tunnel-command requires --remote-transport et".to_string());
    }
    if remote.is_none() && live_handoff {
        cleaned.push("--handoff".to_string());
    }

    Ok((cleaned, remote))
}

fn parse_remote_et_port(value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| "--remote-et-port must be an integer from 1 to 65535".to_string())
}

fn validate_tunnel_command(command: &str) -> Result<&str, String> {
    if command.trim().is_empty() {
        return Err("--remote-tunnel-command must not be empty".to_string());
    }
    Ok(command)
}

pub(crate) fn validate_remote_target(target: &str) -> Result<&str, String> {
    if target.is_empty() {
        return Err("missing value for --remote".to_string());
    }
    if target.starts_with('-') {
        return Err("--remote target must not start with '-'".to_string());
    }
    Ok(target)
}
