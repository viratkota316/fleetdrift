//! Posture rules: states that are risky on their own, whatever the baseline says.
//! Drift answers "what changed?"; posture answers "is this safe right now?" and works on the first run.

use crate::findings::{Severity, State};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub host: String,
    pub line: String,
    pub severity: Severity,
    pub rule: &'static str,
    pub advice: &'static str,
}

struct Rule {
    id: &'static str,
    severity: Severity,
    advice: &'static str,
    hit: fn(&str) -> bool,
}

fn rest<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let r = line.strip_prefix(prefix)?;
    if r.is_empty() || r.starts_with(' ') {
        Some(r.trim())
    } else {
        None
    }
}

fn num_after(line: &str, prefix: &str) -> Option<i64> {
    rest(line, prefix)?.split_whitespace().next()?.parse().ok()
}

const RULES: &[Rule] = &[
    Rule {
        id: "ssh-password-login",
        severity: Severity::High,
        advice: "Set `PasswordAuthentication no` in sshd_config and reload sshd. Use keys only.",
        hit: |l| rest(l, "sshd passwordauthentication") == Some("yes"),
    },
    Rule {
        id: "ssh-root-login",
        severity: Severity::High,
        advice: "Set `PermitRootLogin no` (or `prohibit-password` at most) and log in as a normal user.",
        hit: |l| rest(l, "sshd permitrootlogin") == Some("yes"),
    },
    Rule {
        id: "ssh-keyboard-interactive",
        severity: Severity::Medium,
        advice: "Set `KbdInteractiveAuthentication no` unless you deliberately use OTP through PAM.",
        hit: |l| rest(l, "sshd kbdinteractiveauthentication") == Some("yes"),
    },
    Rule {
        id: "firewall-off",
        severity: Severity::High,
        advice: "Turn the firewall back on for this profile (Windows: Set-NetFirewallProfile -Enabled True; macOS: System Settings > Network > Firewall).",
        hit: |l| {
            rest(l, "firewall").is_some_and(|r| r.ends_with("=False") || r.contains("is disabled"))
        },
    },
    Rule {
        id: "disk-unencrypted-macos",
        severity: Severity::High,
        advice: "Turn on FileVault (System Settings > Privacy & Security > FileVault). A lost laptop is otherwise a data breach.",
        hit: |l| rest(l, "filevault").is_some_and(|r| r.contains("is Off")),
    },
    Rule {
        id: "disk-unencrypted-windows",
        severity: Severity::High,
        advice: "Turn on BitLocker for the system drive and store the recovery key offline.",
        hit: |l| rest(l, "bitlocker").is_some_and(|r| r.contains("Protection Off")),
    },
    Rule {
        id: "defender-off",
        severity: Severity::High,
        advice: "Re-enable Microsoft Defender real-time protection, or confirm another antivirus replaced it.",
        hit: |l| rest(l, "defender") == Some("False"),
    },
    Rule {
        id: "remote-control-tool",
        severity: Severity::High,
        advice: "A remote-control tool is running. Confirm someone in your team installed it on purpose; otherwise uninstall it and change passwords used on this machine.",
        hit: |l| rest(l, "remote-tools").is_some_and(|r| !r.is_empty()),
    },
    Rule {
        id: "secret-readable",
        severity: Severity::High,
        advice: "Restrict the file: chmod 600 for files, 700 for folders. Rotate the secret if other users or services could have read it.",
        hit: |l| rest(l, "loose-secret").is_some(),
    },
    Rule {
        id: "screen-lock-slow",
        severity: Severity::High,
        advice: "The Mac does not ask for a password for more than 5 minutes after sleep or the screen saver, so anyone who opens the lid gets in. System Settings > Lock Screen > Require password ... > Immediately.",
        hit: |l| match rest(l, "screen-lock-delay") {
            Some("off") => true,
            Some(r) => r.parse::<u64>().is_ok_and(|n| n > 300),
            None => false,
        },
    },
    Rule {
        id: "ssh-no-post-quantum-kex",
        severity: Severity::Medium,
        advice: "sshd offers no post-quantum key exchange, so recorded sessions could be decrypted later by a quantum computer (\"harvest now, decrypt later\"). OpenSSH 9.0+ supports sntrup761x25519, 9.9+ mlkem768x25519; put one first in KexAlgorithms. The hybrids keep classical X25519, so nothing gets weaker.",
        hit: |l| rest(l, "pq-kex") == Some("none"),
    },
    Rule {
        id: "ssh-rsa-host-key",
        severity: Severity::Low,
        advice: "The server still presents an RSA host key. Ed25519 is smaller and faster; once clients trust the Ed25519 key, remove HostKey lines for RSA.",
        hit: |l| rest(l, "host-key-types").is_some_and(|r| r.split_whitespace().any(|t| t == "ssh-rsa")),
    },
    Rule {
        id: "tls-no-pq-kex",
        severity: Severity::Medium,
        advice: "This TLS endpoint does not negotiate hybrid X25519MLKEM768, so recorded sessions could be decrypted by a future quantum computer. If you run it, enable the group (OpenSSL 3.5+, BoringSSL, rustls/aws-lc-rs, Go 1.24+, current nginx/Caddy/CDN). If a vendor runs it, ask for their post-quantum timeline.",
        hit: |l| l.starts_with("tls-endpoint ") && l.contains(" pq=no "),
    },
    Rule {
        id: "tls-1-2-only",
        severity: Severity::Medium,
        advice: "Post-quantum key exchange exists only in TLS 1.3. Enable TLS 1.3 on this endpoint.",
        hit: |l| l.starts_with("tls-endpoint ") && (l.contains(" tls=1.2 ") || l.contains(" tls=1.1 ") || l.contains(" tls=1 ")),
    },
    Rule {
        id: "tls-unreachable",
        severity: Severity::Low,
        advice: "No TLS handshake completed. Check the host and port, or remove the target.",
        hit: |l| l.starts_with("tls-endpoint ") && l.ends_with(" unreachable"),
    },
    Rule {
        id: "rdp-enabled",
        severity: Severity::Medium,
        advice: "Remote Desktop is allowed. If you need it, restrict it to a VPN or tailnet address; otherwise turn it off.",
        hit: |l| rest(l, "rdp-denied") == Some("0"),
    },
    Rule {
        id: "ssh-open-to-any-address",
        severity: Severity::Medium,
        advice: "Windows' default OpenSSH rule accepts connections from any address. Replace it with a rule limited to your VPN or tailnet range.",
        hit: |l| rest(l, "default-sshd-rule") == Some("True"),
    },
    Rule {
        id: "ssh-brute-force",
        severity: Severity::Medium,
        advice: "More than 50 failed SSH logins in 24 hours. Confirm password login is off and consider closing port 22 to the internet.",
        hit: |l| rest(l, "failed-logins-24h-over-50") == Some("yes"),
    },
    Rule {
        id: "sudo-without-password",
        severity: Severity::Low,
        advice: "NOPASSWD sudo rules let anyone with this account's shell become root without a password. Common on cloud images; keep the list short and reviewed.",
        hit: |l| num_after(l, "sudoers-nopasswd").is_some_and(|n| n > 0),
    },
    Rule {
        id: "low-memory",
        severity: Severity::Low,
        advice: "Under 120 MB of memory available. Not a vulnerability, but an unexpected process (e.g. a miner) can cause it.",
        hit: |l| rest(l, "memory-available-under-120MB") == Some("yes"),
    },
    Rule {
        id: "disk-nearly-full",
        severity: Severity::Low,
        advice: "Root disk over 85% full. Logs stop being written when it fills, which hides what happened.",
        hit: |l| rest(l, "disk-root-over-85pct") == Some("yes"),
    },
];

pub fn audit(state: &State) -> Vec<Issue> {
    let mut out = Vec::new();
    for (host, lines) in state {
        for l in lines {
            for r in RULES {
                if (r.hit)(l) {
                    out.push(Issue {
                        host: host.clone(),
                        line: l.clone(),
                        severity: r.severity,
                        rule: r.id,
                        advice: r.advice,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.host.cmp(&b.host))
            .then(a.rule.cmp(b.rule))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(lines: &[&str]) -> State {
        let mut s = State::new();
        s.insert("h".into(), lines.iter().map(|x| x.to_string()).collect());
        s
    }

    #[test]
    fn flags_risky_states() {
        let issues = audit(&st(&[
            "sshd passwordauthentication yes",
            "sshd permitrootlogin prohibit-password",
            "firewall Public=False",
            "firewall Domain=True",
            "filevault FileVault is Off.",
            "remote-tools AnyDesk",
            "loose-secret /home/u/.env",
            "sudoers-nopasswd 2",
            "screen-lock-delay 28800",
            "pq-kex none",
            "host-key-types ssh-ed25519 ssh-rsa",
            "tls-endpoint a.com tls=1.2 kex=ECDH pq=no cert=rsa-2048 issuer=X",
        ]));
        let ids: Vec<_> = issues.iter().map(|i| i.rule).collect();
        assert!(ids.contains(&"ssh-password-login"));
        assert!(!ids.contains(&"ssh-root-login"));
        assert_eq!(ids.iter().filter(|x| **x == "firewall-off").count(), 1);
        assert!(ids.contains(&"disk-unencrypted-macos"));
        assert!(ids.contains(&"remote-control-tool"));
        assert!(ids.contains(&"secret-readable"));
        assert!(ids.contains(&"sudo-without-password"));
        assert!(ids.contains(&"screen-lock-slow"));
        assert!(ids.contains(&"ssh-no-post-quantum-kex"));
        assert!(ids.contains(&"ssh-rsa-host-key"));
        assert!(ids.contains(&"tls-no-pq-kex"));
        assert!(ids.contains(&"tls-1-2-only"));
        assert_eq!(issues[0].severity, Severity::High);
    }

    #[test]
    fn safe_states_pass() {
        let issues = audit(&st(&[
            "sshd passwordauthentication no",
            "firewall Firewall is enabled. (State = 1)",
            "filevault FileVault is On.",
            "bitlocker Protection Status: Protection On",
            "defender True",
            "remote-tools",
            "sudoers-nopasswd 0",
            "rdp-denied 1",
            "default-sshd-rule False",
            "remote-tools-extra something",
            "screen-lock-delay immediate",
            "screen-lock-delay 5",
            "pq-kex mlkem768x25519-sha256",
            "host-key-types ssh-ed25519",
            "tls-endpoint b.com tls=1.3 kex=X25519MLKEM768 pq=yes cert=ecdsa-256 issuer=Y",
        ]));
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn every_rule_has_advice() {
        for r in RULES {
            assert!(r.advice.len() > 20, "{}", r.id);
        }
    }
}
