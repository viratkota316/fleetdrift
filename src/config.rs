use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Linux,
    Macos,
    Windows,
    /// A WSL distribution reached through the Windows host's sshd (`wsl -u root`).
    Wsl,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Extra {
    pub name: String,
    /// Shell command run on the host; every output line becomes `extra <name> <line>`.
    pub command: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Host {
    pub name: String,
    pub kind: Kind,
    /// Alias or user@host passed to ssh. Absent = probe this machine locally.
    pub ssh: Option<String>,
    /// Extra ssh arguments for this host (e.g. ["-p", "2222"]).
    #[serde(default)]
    pub ssh_args: Vec<String>,
    /// Directories whose files must not be readable by group or others.
    #[serde(default)]
    pub secret_paths: Vec<String>,
    /// Only check files whose names match these globs (e.g. ["*.key", ".env"]). Empty = every file.
    #[serde(default)]
    pub secret_names: Vec<String>,
    /// Windows: regex on inbound firewall rule display names to track.
    pub firewall_rule_match: Option<String>,
    /// Substring that marks canary entries in authorized_keys; their count is tracked.
    pub canary_marker: Option<String>,
    #[serde(default)]
    pub extra: Vec<Extra>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Notify {
    /// Program and arguments; the alert text is appended as the last argument.
    #[serde(default)]
    pub command: Vec<String>,
    /// Only notify for findings at or above this severity (low|medium|high). Default: low.
    pub min_severity: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub baseline: Option<PathBuf>,
    pub log: Option<PathBuf>,
    #[serde(default)]
    pub notify: Notify,
    #[serde(rename = "host")]
    pub hosts: Vec<Host>,
    /// TLS endpoints (host or host:port) whose post-quantum readiness and certificate are tracked like a host.
    #[serde(default)]
    pub tls_targets: Vec<String>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.hosts.is_empty() {
            return Err("config has no [[host]] entries".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for h in &c.hosts {
            if !seen.insert(h.name.clone()) {
                return Err(format!("duplicate host name: {}", h.name));
            }
            if h.kind == Kind::Wsl && h.ssh.is_none() {
                return Err(format!(
                    "{}: kind = \"wsl\" needs ssh (the Windows host)",
                    h.name
                ));
            }
        }
        Ok(c)
    }
}

pub fn state_dir() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_STATE_HOME") {
        return PathBuf::from(x).join("fleetdrift");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".local/state/fleetdrift")
}

pub fn default_config_path() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("fleetdrift/config.toml");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config/fleetdrift/config.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config() {
        let c = Config::parse(
            r#"
            [[host]]
            name = "web1"
            kind = "linux"
            ssh = "web1"
            secret_paths = ["~/secrets"]
            "#,
        )
        .unwrap();
        assert_eq!(c.hosts.len(), 1);
        assert_eq!(c.hosts[0].kind, Kind::Linux);
        assert!(c.notify.command.is_empty());
    }

    #[test]
    fn rejects_duplicate_names_and_local_wsl() {
        let dup = r#"
            [[host]]
            name = "a"
            kind = "linux"
            [[host]]
            name = "a"
            kind = "macos"
        "#;
        assert!(Config::parse(dup).unwrap_err().contains("duplicate"));
        let wsl = r#"
            [[host]]
            name = "w"
            kind = "wsl"
        "#;
        assert!(Config::parse(wsl).unwrap_err().contains("needs ssh"));
    }

    #[test]
    fn rejects_empty_and_unknown_kind() {
        assert!(Config::parse("").is_err());
        assert!(Config::parse("[[host]]\nname=\"x\"\nkind=\"plan9\"\n").is_err());
    }
}
