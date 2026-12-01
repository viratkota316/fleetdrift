//! Probe scripts. Every probe is cheap on purpose: no package-manager queries, no large file reads.
//! Each output line is one fact; a line that appears or disappears between runs is a finding.

use crate::config::{Host, Kind};
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

/// POSIX single-quote a string. A leading `~/` is kept expandable as "$HOME"/...
pub fn sh_path(p: &str) -> String {
    match p.strip_prefix("~/") {
        Some(rest) => format!("\"$HOME\"/{}", sq(rest)),
        None if p == "~" => "\"$HOME\"".into(),
        None => sq(p),
    }
}

pub fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn ps_sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

const LINUX: &str = r#"
echo "listen $(ss -tlnH 2>/dev/null | awk '{print $4}' | grep -v -E '^(127\.|\[::1\]|localhost|10\.255\.255\.254:)' | grep -v -E '%tailscale0:[0-9]{5}$' | sort -u | tr '\n' ' ')"
echo "authorized_keys $(grep -c . ~/.ssh/authorized_keys 2>/dev/null) $(sha256sum < ~/.ssh/authorized_keys 2>/dev/null | cut -c1-16)"
(sudo -n sshd -T 2>/dev/null || sshd -T 2>/dev/null) | grep -E '^(passwordauthentication|permitrootlogin|kbdinteractiveauthentication) ' | sed 's/^/sshd /'
echo "firewall $(sudo -n firewall-cmd --list-services 2>/dev/null) ports[$(sudo -n firewall-cmd --list-ports 2>/dev/null)] $(sudo -n iptables -S INPUT 2>/dev/null | grep -c -- '-j ACCEPT') accept-rules"
echo "sudoers-nopasswd $(sudo -n sh -c 'cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null' | grep -v '^#' | grep -c NOPASSWD)"
echo "users-with-shell $(grep -c -E '(bash|zsh|sh)$' /etc/passwd)"
echo "cron-lines $(crontab -l 2>/dev/null | grep -v '^#' | grep -c .)"
echo "failed-logins-24h-over-50 $( [ "$(timeout 15 nice -n 19 sudo -n journalctl -q --no-pager -u sshd -u ssh --since '24 hours ago' 2>/dev/null | grep -c -E 'Failed|Invalid user')" -gt 50 ] && echo yes || echo no)"
echo "memory-available-under-120MB $(awk '/MemAvailable/{print ($2 < 122880) ? "yes" : "no"}' /proc/meminfo)"
echo "disk-root-over-85pct $(df -P / | awk 'NR==2{gsub("%","",$5); print ($5 > 85) ? "yes" : "no"}')"
echo "admins $(getent group sudo wheel admin 2>/dev/null | cut -d: -f4 | tr ',' '\n' | grep . | sort -u | tr '\n' ' ')"
echo "disk-encryption crypt-volumes=$(lsblk -rno TYPE 2>/dev/null | grep -c crypt)"
K=$( (sudo -n sshd -T 2>/dev/null || sshd -T 2>/dev/null) | awk '$1=="kexalgorithms"{print $2}'); [ -n "$K" ] && echo "pq-kex $(echo "$K" | tr ',' '\n' | grep -m1 -E '^(mlkem|sntrup)' || echo none)"
echo "host-key-types $(for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && awk '{print $1}' "$f"; done 2>/dev/null | sort -u | tr '\n' ' ')"
echo "remote-tools $(ps -eo comm= 2>/dev/null | grep -iE 'anydesk|teamviewer|rustdesk|x11vnc|vncserver|screenconnect|splashtop|meshagent' | sort -u | tr '\n' ' ')"
"#;

const MACOS: &str = r#"
echo "listen $(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $1":"$9}' | grep -v -E '127\.0\.0\.1|\[::1\]|localhost' | sed -E 's/:[0-9]{5}$/:ephemeral/' | sort -u | tr '\n' ' ')"
echo "firewall $(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)"
echo "filevault $(fdesetup status 2>/dev/null | head -1)"
echo "remote-login $(launchctl print-disabled system 2>/dev/null | grep -c '"com.openssh.sshd" => enabled')"
echo "authorized_keys $(grep -c . ~/.ssh/authorized_keys 2>/dev/null) $(shasum -a 256 < ~/.ssh/authorized_keys 2>/dev/null | cut -c1-16)"
echo "launch-agents $(ls ~/Library/LaunchAgents 2>/dev/null | wc -l | tr -d ' ')"
echo "admins $(dscl . -read /Groups/admin GroupMembership 2>/dev/null | cut -d: -f2 | tr ' ' '\n' | grep . | sort | tr '\n' ' ')"
echo "screen-sharing $(launchctl print-disabled system 2>/dev/null | grep -c '"com.apple.screensharing" => enabled')"
echo "screen-lock-delay $(sysadminctl -screenLock status 2>&1 | sed -nE 's/.*screenLock delay is ([0-9]+) seconds.*/\1/p; s/.*screenLock is (immediate|off).*/\1/p' | head -1)"
echo "remote-tools $(ps -axo comm= 2>/dev/null | grep -v '^/System/' | grep -iE 'anydesk|teamviewer|rustdesk|vnc|screenconnect|splashtop|logmein|parsec|meshagent' | sed 's#.*/##' | sort -u | tr '\n' ' ')"
"#;

const WINDOWS: &str = r#"
Get-NetFirewallProfile | ForEach-Object { "firewall " + $_.Name + "=" + $_.Enabled }
"listen " + ((Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch "^(127\.|::1)" -and $_.LocalPort -lt 49152 } | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object) -join " ")
"remote-tools " + ((Get-Process | Where-Object { $_.ProcessName -match "AnyDesk|TeamViewer|rustdesk|vnc|ScreenConnect|LogMeIn|remoting_host|parsec|Splashtop" } | Select-Object -ExpandProperty ProcessName -Unique | Sort-Object) -join " ")
"rdp-denied " + (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server").fDenyTSConnections
"default-sshd-rule " + ((Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue | ForEach-Object { $_.Enabled }) -join "")
"admins " + ((Get-LocalGroupMember Administrators | Select-Object -ExpandProperty Name | Sort-Object) -join ", ")
"defender " + (Get-MpComputerStatus).RealTimeProtectionEnabled
"bitlocker " + ((manage-bde -status C: | Select-String "Protection Status") -replace "\s+", " ")
$h = (Get-FileHash "$env:ProgramData\ssh\administrators_authorized_keys" -ErrorAction SilentlyContinue).Hash; if ($h) { "admin-keys " + $h.Substring(0,16) } else { "admin-keys none" }
"#;

/// Secret-file check, canary count and extras, appended to a POSIX probe.
fn posix_tail(h: &Host) -> String {
    let mut s = String::new();
    let names = if h.secret_names.is_empty() {
        String::new()
    } else {
        let alts: Vec<String> = h
            .secret_names
            .iter()
            .map(|n| format!("-name {}", sq(n)))
            .collect();
        format!("\\( {} \\) ", alts.join(" -o "))
    };
    for p in &h.secret_paths {
        let q = sh_path(p);
        s.push_str(&format!(
            "[ -e {q} ] && find {q} -maxdepth 2 \\( -type f -o -type d \\) {names}\\( -perm -g=r -o -perm -g=w -o -perm -o=r -o -perm -o=w \\) ! -name '*.pub' ! -name '*.log' ! -name '*.err' ! -name 'known_hosts*' ! -name 'authorized_keys' ! -name 'config' 2>/dev/null | sed 's/^/loose-secret /'\n"
        ));
    }
    if let Some(m) = &h.canary_marker {
        s.push_str(&format!(
            "echo \"canary-entries $(grep -c -F -- {} ~/.ssh/authorized_keys 2>/dev/null)\"\n",
            sq(m)
        ));
    }
    for e in &h.extra {
        s.push_str(&format!(
            "( {} ) 2>/dev/null | sed 's/^/extra {} /'\n",
            e.command,
            e.name.replace(
                |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_',
                "_"
            )
        ));
    }
    s
}

pub fn script(h: &Host) -> String {
    match h.kind {
        Kind::Linux | Kind::Wsl => format!("{LINUX}{}", posix_tail(h)),
        Kind::Macos => format!("{MACOS}{}", posix_tail(h)),
        Kind::Windows => {
            let mut s = WINDOWS.to_string();
            if let Some(re) = &h.firewall_rule_match {
                s.push_str(&format!(
                    "Get-NetFirewallRule | Where-Object {{ $_.DisplayName -match {} -and $_.Direction -eq 'Inbound' }} | ForEach-Object {{ 'rule ' + $_.DisplayName + ' enabled=' + $_.Enabled + ' action=' + $_.Action + ' from=' + (($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ',') }}\n",
                    ps_sq(re)
                ));
            }
            for e in &h.extra {
                s.push_str(&format!(
                    "& {{ {} }} 2>$null | ForEach-Object {{ {} + $_ }}\n",
                    e.command,
                    ps_sq(&format!("extra {} ", e.name))
                ));
            }
            s
        }
    }
}

pub fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Keep printable ASCII, collapse whitespace, drop PowerShell CLIXML noise.
pub fn lines(stdout: &[u8]) -> BTreeSet<String> {
    let txt: String = stdout
        .iter()
        .filter(|b| **b == b'\n' || (0x20..0x7f).contains(*b))
        .map(|b| *b as char)
        .collect();
    txt.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty() && !l.starts_with("#< CLIXML") && !l.starts_with("<Objs"))
        .collect()
}

fn run(mut cmd: Command, stdin: Option<&str>) -> Result<BTreeSet<String>, String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(s) = stdin {
        child
            .stdin
            .take()
            .ok_or("no stdin")?
            .write_all(s.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let o = child.wait_with_output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        let err: String = String::from_utf8_lossy(&o.stderr)
            .trim()
            .chars()
            .take(200)
            .collect();
        return Err(format!("exit {}: {}", o.status, err));
    }
    Ok(lines(&o.stdout))
}

fn ssh(h: &Host, target: &str) -> Command {
    let mut c = Command::new("ssh");
    c.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=20"]);
    c.args(&h.ssh_args);
    c.arg(target);
    c
}

pub fn probe(h: &Host) -> Result<BTreeSet<String>, String> {
    let s = script(h);
    match (h.kind, h.ssh.as_deref()) {
        (Kind::Windows, None) => Err("local Windows probing is not supported; use ssh".into()),
        (Kind::Linux | Kind::Macos, None) => {
            let mut c = Command::new("sh");
            c.arg("-s");
            run(c, Some(&s))
        }
        (Kind::Linux, Some(t)) => {
            let mut c = ssh(h, t);
            c.args(["bash", "-s"]);
            run(c, Some(&s))
        }
        (Kind::Macos, Some(t)) => {
            let mut c = ssh(h, t);
            c.args(["sh", "-s"]);
            run(c, Some(&s))
        }
        (Kind::Windows, Some(t)) => {
            let utf16: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let mut c = ssh(h, t);
            c.arg(format!(
                "powershell -NoProfile -EncodedCommand {}",
                b64(&utf16)
            ));
            run(c, None)
        }
        (Kind::Wsl, Some(t)) => {
            let mut c = ssh(h, t);
            c.arg(format!(
                "wsl -u root -e sh -c \"echo {} | base64 -d | sh\"",
                b64(s.as_bytes())
            ));
            run(c, None)
        }
        (Kind::Wsl, None) => unreachable!("rejected by config validation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64(i.as_bytes()), o);
        }
    }

    #[test]
    fn quoting_survives_hostile_paths() {
        assert_eq!(sq("a'b"), r"'a'\''b'");
        assert_eq!(sh_path("~/my secrets"), "\"$HOME\"/'my secrets'");
        assert_eq!(sh_path("/etc/x;rm -rf /"), "'/etc/x;rm -rf /'");
        assert_eq!(ps_sq("it's"), "'it''s'");
    }

    #[test]
    fn script_includes_configured_checks() {
        let c = Config::parse(
            r#"
            [[host]]
            name = "h"
            kind = "linux"
            ssh = "h"
            secret_paths = ["~/s"]
            canary_marker = "canary-"
            [[host.extra]]
            name = "nginx conf"
            command = "sha256sum /etc/nginx/nginx.conf"
            "#,
        )
        .unwrap();
        let s = script(&c.hosts[0]);
        assert!(s.contains("\"$HOME\"/'s'"));
        assert!(s.contains("canary-entries"));
        assert!(s.contains("extra nginx_conf"));
    }

    #[test]
    fn lines_strips_noise_and_normalises() {
        let out = b"listen  22   80\r\n#< CLIXML\n\x1b[0mfirewall on\n\n";
        let l = lines(out);
        assert!(l.contains("listen 22 80"));
        assert!(l.contains("[0mfirewall on"));
        assert_eq!(l.len(), 2);
    }
}
