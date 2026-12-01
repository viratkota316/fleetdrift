//! Canary (decoy) SSH keys: a key that exists only to be stolen. Nothing legitimate uses it, so any login
//! attempt with it is a signal. The server-side entry runs an alert and nothing else.

/// Build an authorized_keys line for a decoy public key.
/// `pubkey` is the content of the .pub file, `alert` a command run with one message argument,
/// `label` names where the decoy private key was planted.
pub fn authorized_keys_line(pubkey: &str, alert: &str, label: &str) -> Result<String, String> {
    let mut parts = pubkey.split_whitespace();
    let (kind, key) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !kind.starts_with("ssh-") && !kind.starts_with("ecdsa-") && !kind.starts_with("sk-") {
        return Err(format!("not an OpenSSH public key (type {kind:?})"));
    }
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
    {
        return Err("public key body is missing or malformed".into());
    }
    if alert.trim().is_empty() || alert.contains(['"', '\\', '\n', '`', '\'', ';', '&', '|', '$']) {
        return Err(
            "alert command must be non-empty and contain no quotes, backslashes, backticks, ; & | $ or newlines"
                .into(),
        );
    }
    if label.is_empty()
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("label must be letters, digits, - or _".into());
    }
    Ok(format!(
        "restrict,command=\"{alert} 'canary key ({label}) used from '$SSH_CLIENT >/dev/null 2>&1; exit 1\" {kind} {key} canary-{label}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    const PK: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0 user@host";

    #[test]
    fn builds_restricted_forced_command_line() {
        let l = authorized_keys_line(PK, "/usr/local/bin/alert", "laptop").unwrap();
        assert!(l.starts_with("restrict,command=\"/usr/local/bin/alert "));
        assert!(l.contains("exit 1\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0 canary-laptop"));
        assert!(!l.contains("user@host"));
    }

    #[test]
    fn rejects_injection_and_bad_keys() {
        assert!(authorized_keys_line(PK, "alert\"; touch /tmp/x", "x").is_err());
        assert!(authorized_keys_line(PK, "alert; id", "x").is_err());
        assert!(authorized_keys_line(PK, "alert", "a b").is_err());
        assert!(authorized_keys_line("-----BEGIN OPENSSH PRIVATE KEY-----", "alert", "x").is_err());
        assert!(authorized_keys_line("ssh-ed25519 AAA;evil", "alert", "x").is_err());
    }
}
