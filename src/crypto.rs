//! Post-quantum readiness and a cryptographic inventory (CBOM).
//!
//! Two different quantum questions, answered separately:
//! - **Key exchange (confidentiality).** Traffic recorded today can be decrypted once a large quantum computer
//!   exists ("harvest now, decrypt later"). Fixed by hybrid key exchange (X25519MLKEM768 in TLS,
//!   mlkem768x25519 / sntrup761x25519 in SSH), which is deployable now.
//! - **Authentication (signatures, certificates).** A future quantum computer could forge RSA/ECDSA signatures,
//!   but only after it exists; nothing recorded today helps. Fixed by ML-DSA/SLH-DSA certificates, which public
//!   CAs do not issue yet. Reported, not alarmed on.
//!
//! TLS is probed with the system `openssl` (3.5+ for ML-KEM). Nothing is sent but a normal handshake.

use crate::findings::Severity;
use crate::posture::Issue;
use std::io::Write;
use std::process::{Command, Stdio};

pub const HOST: &str = "crypto";

fn issue(line: String, severity: Severity, rule: &'static str, advice: &'static str) -> Issue {
    Issue {
        host: HOST.into(),
        line,
        severity,
        rule,
        advice,
    }
}

/// Quantum status of an algorithm name as it appears in OpenSSL / OpenSSH output.
pub fn quantum_class(alg: &str) -> &'static str {
    let a = alg.to_ascii_lowercase();
    if a.contains("mlkem")
        || a.contains("ml-kem")
        || a.contains("sntrup")
        || a.contains("ml-dsa")
        || a.contains("mldsa")
        || a.contains("slh-dsa")
        || a.contains("slhdsa")
    {
        "quantum-safe"
    } else if a.contains("rsa")
        || a.contains("ecdsa")
        || a.contains("ecdh")
        || a.contains("x25519")
        || a.contains("x448")
        || a.contains("ed25519")
        || a.contains("ed448")
        || a.contains("secp")
        || a.contains("prime256")
        || a.contains("nistp")
        || a.contains("ffdhe")
        || a.contains("diffie")
        || a.contains("curve25519")
    {
        "quantum-vulnerable"
    } else {
        "unknown"
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TlsResult {
    pub target: String,
    pub protocol: String,
    pub kex_group: String,
    pub signature: String,
    pub server_key_bits: String,
    pub cert_key_alg: String,
    pub issuer: String,
    pub not_after: String,
    pub error: Option<String>,
}

pub fn find_openssl() -> Option<(String, (u32, u32))> {
    let mut cands: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("FLEETDRIFT_OPENSSL") {
        cands.push(p);
    }
    cands.extend(
        [
            "/opt/homebrew/bin/openssl",
            "/usr/local/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "openssl",
        ]
        .map(String::from),
    );
    let mut best: Option<(String, (u32, u32))> = None;
    for c in cands {
        let Ok(o) = Command::new(&c).arg("version").output() else {
            continue;
        };
        let v = String::from_utf8_lossy(&o.stdout).to_string();
        if !v.starts_with("OpenSSL ") {
            continue; // LibreSSL has no ML-KEM
        }
        let ver = v.split_whitespace().nth(1).unwrap_or("0.0");
        let mut it = ver.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
        let mm = (it.next().unwrap_or(0), it.next().unwrap_or(0));
        if best.as_ref().is_none_or(|b| mm > b.1) {
            best = Some((c, mm));
        }
    }
    best
}

/// Parse `openssl s_client` stdout.
pub fn parse_s_client(target: &str, out: &str) -> TlsResult {
    let mut r = TlsResult {
        target: target.into(),
        ..Default::default()
    };
    for l in out.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("Protocol:") {
            r.protocol = v.trim().into();
        } else if let Some(v) = l.strip_prefix("Negotiated TLS1.3 group:") {
            r.kex_group = v.trim().into();
        } else if let Some(v) = l.strip_prefix("Peer Temp Key:") {
            if r.kex_group.is_empty() {
                r.kex_group = v.split(',').next().unwrap_or("").trim().into();
            }
        } else if let Some(v) = l.strip_prefix("Peer signature type:") {
            r.signature = v.trim().into();
        } else if let Some(v) = l.strip_prefix("Server public key is") {
            r.server_key_bits = v.trim().trim_end_matches(" bit").into();
        }
    }
    r
}

pub fn parse_x509_text(r: &mut TlsResult, text: &str) {
    for l in text.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("Public Key Algorithm:") {
            r.cert_key_alg = v.trim().into();
        } else if let Some(v) = l.strip_prefix("Issuer:") {
            r.issuer = v.trim().into();
        } else if let Some(v) = l.strip_prefix("Not After :") {
            r.not_after = v.trim().into();
        }
    }
}

fn first_pem(out: &str) -> Option<String> {
    let s = out.find("-----BEGIN CERTIFICATE-----")?;
    let e = out[s..].find("-----END CERTIFICATE-----")? + s + "-----END CERTIFICATE-----".len();
    Some(out[s..e].to_string() + "\n")
}

pub fn probe_tls(openssl: &str, target: &str) -> TlsResult {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.to_string()),
        _ => (target.to_string(), "443".to_string()),
    };
    let ok_host = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c));
    if !ok_host {
        return TlsResult {
            target: target.into(),
            error: Some("invalid host name".into()),
            ..Default::default()
        };
    }
    let child = Command::new(openssl)
        .args([
            "s_client",
            "-connect",
            &format!("{host}:{port}"),
            "-servername",
            &host,
            "-groups",
            "X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1",
            "-brief",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    // -brief prints the summary on stderr; run a second time without it for the certificate PEM.
    let summary = match child.and_then(|c| c.wait_with_output()) {
        Ok(o) => format!(
            "{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => {
            return TlsResult {
                target: target.into(),
                error: Some(e.to_string()),
                ..Default::default()
            }
        }
    };
    let mut r = parse_s_client(target, &summary);
    let full = Command::new(openssl)
        .args([
            "s_client",
            "-connect",
            &format!("{host}:{port}"),
            "-servername",
            &host,
            "-groups",
            "X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    let full_out = full
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let full_r = parse_s_client(target, &full_out);
    for (dst, src) in [
        (&mut r.kex_group, full_r.kex_group),
        (&mut r.signature, full_r.signature),
        (&mut r.server_key_bits, full_r.server_key_bits),
        (&mut r.protocol, full_r.protocol),
    ] {
        if dst.is_empty() {
            *dst = src;
        }
    }
    if let Some(pem) = first_pem(&full_out) {
        if let Ok(mut c) = Command::new(openssl)
            .args(["x509", "-noout", "-text"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut si) = c.stdin.take() {
                let _ = si.write_all(pem.as_bytes());
            }
            if let Ok(o) = c.wait_with_output() {
                parse_x509_text(&mut r, &String::from_utf8_lossy(&o.stdout));
            }
        }
    }
    if r.protocol.is_empty() && r.kex_group.is_empty() {
        r.error = Some("no TLS handshake (unreachable, or not TLS on this port)".into());
    }
    r
}

pub fn tls_issues(r: &TlsResult) -> Vec<Issue> {
    let mut out = Vec::new();
    if let Some(e) = &r.error {
        out.push(issue(
            format!("{}: {e}", r.target),
            Severity::Low,
            "tls-unreachable",
            "Could not complete a TLS handshake; check the host and port.",
        ));
        return out;
    }
    if quantum_class(&r.kex_group) != "quantum-safe" {
        out.push(issue(
            format!("{}: key exchange {} is not post-quantum", r.target, if r.kex_group.is_empty() { "?" } else { &r.kex_group }),
            Severity::Medium,
            "tls-no-pq-kex",
            "Recorded sessions to this endpoint could be decrypted later by a quantum computer. Enable the hybrid X25519MLKEM768 group (OpenSSL 3.5+, BoringSSL, rustls with aws-lc-rs, Go 1.24+, current nginx/Caddy/Cloudflare); it keeps X25519, so nothing gets weaker.",
        ));
    }
    if r.protocol.contains("TLSv1.2")
        || r.protocol.contains("TLSv1.1")
        || r.protocol.contains("TLSv1 ")
    {
        out.push(issue(
            format!("{}: negotiated {}", r.target, r.protocol),
            Severity::Medium,
            "tls-old-version",
            "Post-quantum key exchange exists only in TLS 1.3. Enable TLS 1.3.",
        ));
    }
    let bits: u32 = r.server_key_bits.parse().unwrap_or(0);
    if r.cert_key_alg.to_lowercase().contains("rsa") && bits > 0 && bits < 2048 {
        out.push(issue(
            format!("{}: RSA certificate key of {bits} bits", r.target),
            Severity::High,
            "tls-weak-rsa",
            "Below 2048 bits is breakable with classical computers today. Replace the certificate.",
        ));
    }
    out
}

/// OpenSSH client capability and the user's own key types.
pub fn local_ssh() -> (Vec<String>, Vec<(String, String)>) {
    let kex: Vec<String> = Command::new("ssh")
        .args(["-Q", "kex"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| quantum_class(l) == "quantum-safe")
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let mut keys = Vec::new();
    let home = std::env::var("HOME").unwrap_or_default();
    if let Ok(rd) = std::fs::read_dir(format!("{home}/.ssh")) {
        let mut names: Vec<_> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".pub"))
            .collect();
        names.sort();
        for n in names {
            if let Ok(t) = std::fs::read_to_string(format!("{home}/.ssh/{n}")) {
                if let Some(kind) = t.split_whitespace().next() {
                    keys.push((n, kind.to_string()));
                }
            }
        }
    }
    (kex, keys)
}

/// CycloneDX 1.6 CBOM: one cryptographic-asset component per protocol endpoint and per key.
pub fn cbom(
    tls: &[TlsResult],
    ssh_kex: &[String],
    ssh_keys: &[(String, String)],
    at: &str,
) -> serde_json::Value {
    let mut comps = Vec::new();
    for r in tls.iter().filter(|r| r.error.is_none()) {
        comps.push(serde_json::json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("tls:{}", r.target),
            "name": format!("TLS {}", r.target),
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": r.protocol.trim_start_matches("TLSv"),
                    "cipherSuites": [{"name": format!("key exchange {}", r.kex_group)}],
                },
            },
            "properties": [
                {"name": "fleetdrift:kex-group", "value": r.kex_group},
                {"name": "fleetdrift:kex-quantum", "value": quantum_class(&r.kex_group)},
                {"name": "fleetdrift:signature", "value": r.signature},
                {"name": "fleetdrift:signature-quantum", "value": quantum_class(&r.signature)},
                {"name": "fleetdrift:cert-key", "value": format!("{} {}", r.cert_key_alg, r.server_key_bits)},
                {"name": "fleetdrift:issuer", "value": r.issuer},
                {"name": "fleetdrift:not-after", "value": r.not_after},
            ],
        }));
    }
    comps.push(serde_json::json!({
        "type": "cryptographic-asset",
        "bom-ref": "ssh-client:kex",
        "name": "OpenSSH client key exchange (post-quantum algorithms supported)",
        "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "ssh"}},
        "properties": ssh_kex.iter().map(|k| serde_json::json!({"name": "fleetdrift:pq-kex", "value": k})).collect::<Vec<_>>(),
    }));
    for (file, kind) in ssh_keys {
        comps.push(serde_json::json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("ssh-key:{file}"),
            "name": format!("SSH key {file}"),
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": kind}},
            "properties": [{"name": "fleetdrift:quantum", "value": quantum_class(kind)}],
        }));
    }
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"timestamp": at, "tools": {"components": [{"type": "application", "name": "fleetdrift", "version": env!("CARGO_PKG_VERSION")}]}},
        "components": comps,
    })
}

/// Short organisation name from an OpenSSL issuer string ("C=US, O=Let's Encrypt, CN=R11" -> "Let's Encrypt").
pub fn issuer_org(issuer: &str) -> String {
    issuer
        .split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("O=").or_else(|| p.strip_prefix("O = ")))
        .or_else(|| {
            issuer
                .split(',')
                .map(str::trim)
                .find_map(|p| p.strip_prefix("CN=").or_else(|| p.strip_prefix("CN = ")))
        })
        .unwrap_or("?")
        .replace(' ', "_")
}

/// One drift-trackable line per endpoint. A downgrade, a new certificate key type or a new issuing CA
/// changes the line and becomes a finding.
pub fn fact_line(r: &TlsResult) -> String {
    match &r.error {
        Some(_) => format!("tls-endpoint {} unreachable", r.target),
        None => format!(
            "tls-endpoint {} tls={} kex={} pq={} cert={}-{} issuer={}",
            r.target,
            r.protocol.trim_start_matches("TLSv"),
            r.kex_group,
            if quantum_class(&r.kex_group) == "quantum-safe" {
                "yes"
            } else {
                "no"
            },
            r.cert_key_alg
                .replace("Encryption", "")
                .replace("id-ecPublicKey", "ecdsa")
                .replace(' ', ""),
            r.server_key_bits,
            issuer_org(&r.issuer)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_algorithms() {
        assert_eq!(quantum_class("X25519MLKEM768"), "quantum-safe");
        assert_eq!(
            quantum_class("sntrup761x25519-sha512@openssh.com"),
            "quantum-safe"
        );
        assert_eq!(quantum_class("mlkem768x25519-sha256"), "quantum-safe");
        assert_eq!(quantum_class("X25519"), "quantum-vulnerable");
        assert_eq!(
            quantum_class("ecdsa_secp256r1_sha256"),
            "quantum-vulnerable"
        );
        assert_eq!(quantum_class("rsa_pss_rsae_sha256"), "quantum-vulnerable");
        assert_eq!(quantum_class("ssh-ed25519"), "quantum-vulnerable");
        assert_eq!(quantum_class("aes256-gcm"), "unknown");
    }

    #[test]
    fn parses_handshake_and_flags_classical_kex() {
        let out = "Protocol: TLSv1.3\nPeer signature type: ecdsa_secp256r1_sha256\nPeer Temp Key: X25519, 253 bits\nServer public key is 256 bit\n";
        let r = parse_s_client("github.com", out);
        assert_eq!(r.kex_group, "X25519");
        let i = tls_issues(&r);
        assert!(i.iter().any(|x| x.rule == "tls-no-pq-kex"));
        let pq = parse_s_client(
            "cloudflare.com",
            "Protocol: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\n",
        );
        assert!(tls_issues(&pq).is_empty());
    }

    #[test]
    fn fact_line_and_issuer() {
        assert_eq!(issuer_org("C=US, O=Let's Encrypt, CN=R11"), "Let's_Encrypt");
        assert_eq!(issuer_org("CN=Some CA"), "Some_CA");
        let r = TlsResult {
            target: "a.com".into(),
            protocol: "TLSv1.3".into(),
            kex_group: "X25519".into(),
            cert_key_alg: "rsaEncryption".into(),
            server_key_bits: "2048".into(),
            issuer: "O=DigiCert Inc".into(),
            ..Default::default()
        };
        assert_eq!(
            fact_line(&r),
            "tls-endpoint a.com tls=1.3 kex=X25519 pq=no cert=rsa-2048 issuer=DigiCert_Inc"
        );
    }

    #[test]
    fn cbom_is_cyclonedx_1_6() {
        let r = TlsResult {
            target: "x:443".into(),
            protocol: "TLSv1.3".into(),
            kex_group: "X25519MLKEM768".into(),
            ..Default::default()
        };
        let b = cbom(
            &[r],
            &["mlkem768x25519-sha256".into()],
            &[("id.pub".into(), "ssh-ed25519".into())],
            "2026-12-01T00:00:00Z",
        );
        assert_eq!(b["specVersion"], "1.6");
        assert_eq!(b["components"].as_array().unwrap().len(), 3);
        assert_eq!(
            b["components"][0]["cryptoProperties"]["assetType"],
            "protocol"
        );
    }
}
