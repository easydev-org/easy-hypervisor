//! Guest->host forwarding target (`[agent] forward`): where the host-side end of a forwarded
//! connection is dialled. The transport (TAP/vhost-user net, vsock, evio channel) is owned by the
//! respective device; this module only carries the shared `ForwardTarget` type and its parsing.

use std::net::SocketAddr;
use std::path::PathBuf;

/// Default host port the easyvm reverse-agent bridge listens on (`127.0.0.1:47590`).
pub const DEFAULT_REVERSE_PORT: u16 = 47590;

/// Where the host-side end of a guest->host connection is dialled. The guest still dials
/// `10.0.2.2:47590`; only the host destination changes, which lets each VM point at its own
/// control-daemon ingress (unix socket or dedicated TCP port) instead of the single shared
/// `127.0.0.1:47590`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardTarget {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl Default for ForwardTarget {
    fn default() -> Self {
        ForwardTarget::Tcp(SocketAddr::from(([127, 0, 0, 1], DEFAULT_REVERSE_PORT)))
    }
}

impl ForwardTarget {
    /// Parse `tcp:127.0.0.1:47590` or `unix:/run/ehyp/agent.sock`.
    pub fn parse(spec: &str) -> Result<ForwardTarget, String> {
        let spec = spec.trim();
        if let Some(path) = spec.strip_prefix("unix:") {
            if path.is_empty() {
                return Err("agent forward target `unix:` needs a path".into());
            }
            return Ok(ForwardTarget::Unix(PathBuf::from(path)));
        }
        let addr = spec
            .strip_prefix("tcp:")
            .ok_or_else(|| format!("agent forward target {spec:?}: expected `tcp:<ip:port>` or `unix:<path>`"))?;
        addr.parse::<SocketAddr>()
            .map(ForwardTarget::Tcp)
            .map_err(|e| format!("agent forward target {spec:?}: {e}"))
    }

    /// Parse a `[agent] forward` config string; the default target returns `None`.
    pub fn from_config_spec(spec: &str) -> Result<Option<ForwardTarget>, String> {
        let t = ForwardTarget::parse(spec)?;
        if t == ForwardTarget::default() {
            Ok(None)
        } else {
            Ok(Some(t))
        }
    }

    pub fn label(&self) -> String {
        match self {
            ForwardTarget::Tcp(a) => format!("tcp:{a}"),
            ForwardTarget::Unix(p) => format!("unix:{}", p.display()),
        }
    }
}
