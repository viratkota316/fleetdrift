use std::collections::{BTreeMap, BTreeSet};

pub type State = BTreeMap<String, BTreeSet<String>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Severity> {
        match s {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub host: String,
    pub change: &'static str, // NEW | GONE | PROBE-FAILED
    pub line: String,
    pub severity: Severity,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "[{}] {} {}: {}",
            self.severity.label(),
            self.change,
            self.host,
            self.line
        )
    }
}

/// (prefix, severity, what it means / how to investigate)
pub const PROBES: &[(&str, Severity, &str)] = &[
    ("authorized_keys", Severity::High, "The set of SSH keys allowed to log in changed. Read the file and confirm every key is yours; an unknown key is a backdoor."),
    ("admin-keys", Severity::High, "Windows administrators_authorized_keys changed: same meaning as authorized_keys, for admin logins."),
    ("admins", Severity::High, "Membership of the local Administrators group changed. A new admin is a classic persistence step."),
    ("sshd", Severity::High, "An sshd setting (password login, root login, keyboard-interactive) changed. Password login should stay off."),
    ("sudoers-nopasswd", Severity::High, "The number of NOPASSWD sudo rules changed. Check /etc/sudoers and /etc/sudoers.d/."),
    ("users-with-shell", Severity::High, "The number of accounts with a login shell changed. Look for a new user in /etc/passwd."),
    ("remote-tools", Severity::High, "A remote-control tool (AnyDesk, TeamViewer, VNC...) started or stopped. These are the most common way scammers and ransomware crews get in."),
    ("rdp-denied", Severity::High, "Remote Desktop was enabled or disabled (0 = allowed, 1 = denied)."),
    ("firewall", Severity::High, "A firewall profile, service or rule count changed. A firewall switched off is a red flag."),
    ("defender", Severity::High, "Windows Defender real-time protection changed state."),
    ("bitlocker", Severity::High, "Disk encryption status changed."),
    ("filevault", Severity::High, "macOS disk encryption status changed."),
    ("disk-encryption", Severity::High, "The number of encrypted (dm-crypt/LUKS) volumes changed. On cloud VMs the provider may encrypt at block level instead; what matters is a change."),
    ("screen-lock-delay", Severity::High, "How long the Mac waits before asking for a password after sleep or the screen saver changed."),
    ("screen-sharing", Severity::High, "macOS Screen Sharing (VNC) was switched on or off. Remote screen control is a common entry route."),
    ("remote-login", Severity::High, "macOS Remote Login (sshd) was switched on or off."),
    ("loose-secret", Severity::High, "A file or folder in a secrets path became readable by other users. Fix with chmod 600 (files) or 700 (folders)."),
    ("canary-entries", Severity::High, "The number of canary (decoy) keys in authorized_keys changed. Someone may have found and removed a tripwire."),
    ("PROBE-FAILED", Severity::High, "The probe could not run: the host is down, unreachable, or its SSH access changed. Treat as unknown until it runs again."),
    ("pq-kex", Severity::Medium, "The first post-quantum key exchange sshd offers changed (or it now offers none)."),
    ("host-key-types", Severity::High, "The set of SSH host key types changed. Unexpected new host keys can mean the server was replaced or tampered with."),
    ("tls-endpoint", Severity::High, "A tracked TLS endpoint changed: protocol, key exchange (including a downgrade from post-quantum), certificate key or issuing CA. An unexpected new CA or key type can mean interception or a mis-issued certificate; a routine renewal by the same CA usually keeps the line unchanged."),
    ("listen", Severity::Medium, "The set of listening TCP ports changed. Identify the new process (ss -tlnp / lsof -i / Get-NetTCPConnection)."),
    ("rule", Severity::Medium, "A tracked Windows firewall rule changed (enabled, action or allowed addresses)."),
    ("default-sshd-rule", Severity::Medium, "Windows' default allow-anyone OpenSSH firewall rule changed state."),
    ("extra", Severity::Medium, "A custom check from your config changed."),
    ("cron-lines", Severity::Low, "The number of crontab lines changed. Read crontab -l; scheduled jobs are a persistence method."),
    ("launch-agents", Severity::Low, "The number of LaunchAgents changed. Check ~/Library/LaunchAgents for anything you didn't install."),
    ("failed-logins-24h-over-50", Severity::Low, "Failed SSH logins in the last 24 hours crossed 50. Usually scanning; check sshd is key-only."),
    ("memory-available-under-120MB", Severity::Low, "Available memory crossed 120 MB. Health, not security; a miner can cause it."),
    ("disk-root-over-85pct", Severity::Low, "Root disk crossed 85%. Health, not security."),
];

pub fn classify(line: &str) -> Severity {
    let key = line.split_whitespace().next().unwrap_or("");
    PROBES
        .iter()
        .find(|(p, _, _)| *p == key)
        .map(|(_, s, _)| *s)
        .unwrap_or(Severity::Medium)
}

pub fn explain(line: &str) -> &'static str {
    let key = line.split_whitespace().next().unwrap_or("");
    PROBES
        .iter()
        .find(|(p, _, _)| *p == key)
        .map(|(_, _, e)| *e)
        .unwrap_or("Unrecognised probe line: compare it with the previous run.")
}

/// Hosts missing from the baseline are skipped (nothing to compare yet); hosts that failed are reported separately.
pub fn diff(base: &State, cur: &State) -> Vec<Finding> {
    let mut out = Vec::new();
    for (h, now) in cur {
        let Some(old) = base.get(h) else { continue };
        for (change, set) in [("NEW", now.difference(old)), ("GONE", old.difference(now))] {
            for l in set {
                out.push(Finding {
                    host: h.clone(),
                    change,
                    line: l.clone(),
                    severity: classify(l),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.host.cmp(&b.host))
            .then(a.line.cmp(&b.line))
    });
    out
}

/// Text safe to pass as a single argument to a notifier and over plain-text push services.
pub fn sanitise(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.:=[]".contains(c) {
                c
            } else {
                '-'
            }
        })
        .take(max)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(h: &str, l: &[&str]) -> State {
        let mut s = State::new();
        s.insert(h.into(), l.iter().map(|x| x.to_string()).collect());
        s
    }

    #[test]
    fn diff_reports_new_and_gone_ranked_by_severity() {
        let base = st(
            "web",
            &["listen 22", "cron-lines 4", "authorized_keys 2 aaaa"],
        );
        let cur = st(
            "web",
            &["listen 22 8080", "cron-lines 4", "authorized_keys 3 bbbb"],
        );
        let f = diff(&base, &cur);
        assert_eq!(f.len(), 4);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f
            .iter()
            .any(|x| x.change == "NEW" && x.line == "listen 22 8080"));
        assert!(f
            .iter()
            .any(|x| x.change == "GONE" && x.line == "listen 22"));
    }

    #[test]
    fn no_change_no_findings_and_new_host_is_skipped() {
        let base = st("a", &["x 1"]);
        assert!(diff(&base, &base).is_empty());
        let mut cur = base.clone();
        cur.insert("b".into(), ["y 1".to_string()].into());
        assert!(diff(&base, &cur).is_empty());
    }

    #[test]
    fn every_probe_prefix_has_an_explanation() {
        for (p, _, e) in PROBES {
            assert!(!e.is_empty(), "{p}");
            assert_eq!(explain(&format!("{p} x")), *e);
        }
        assert_eq!(classify("unknown-thing 1"), Severity::Medium);
    }

    #[test]
    fn sanitise_blocks_shell_and_markup() {
        assert_eq!(sanitise("a;b$(c)`d`<e>", 100), "a-b--c--d--e-");
        assert_eq!(sanitise("abcdef", 3), "abc");
    }
}

/// UTC timestamp like 2026-12-01T04:30:05Z, from the system clock (no date crate needed).
pub fn utc_now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    rfc3339(secs)
}

/// Civil-from-days (Howard Hinnant's algorithm).
pub fn rfc3339(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod time_tests {
    #[test]
    fn rfc3339_known_instants() {
        assert_eq!(super::rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(super::rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(super::rfc3339(1_796_099_591), "2026-12-01T04:33:11Z");
    }
}
