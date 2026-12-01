//! Markdown report: a posture summary per host, then every issue with what to do about it.
//! Written to be handed to the person who owns the machines, not only to the person who ran the tool.

use crate::findings::{explain, Finding, Severity, State};
use crate::posture::Issue;
use std::fmt::Write;

fn count(issues: &[Issue], host: &str, s: Severity) -> usize {
    issues
        .iter()
        .filter(|i| i.host == host && i.severity == s)
        .count()
}

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('`', "'")
}

pub fn markdown(
    state: &State,
    failed: &[Finding],
    posture: &[Issue],
    drift: Option<&[Finding]>,
    at: &str,
) -> String {
    let mut m = String::new();
    let _ = writeln!(m, "# Security posture report\n");
    let _ = writeln!(
        m,
        "Generated {at} by fleetdrift (read-only; nothing was changed on any machine).\n"
    );

    let highs = posture
        .iter()
        .filter(|i| i.severity == Severity::High)
        .count();
    let _ = writeln!(
        m,
        "**Summary:** {} machine(s) checked, {} could not be reached; {} high, {} medium and {} low posture issue(s).{}\n",
        state.len(),
        failed.len(),
        highs,
        posture.iter().filter(|i| i.severity == Severity::Medium).count(),
        posture.iter().filter(|i| i.severity == Severity::Low).count(),
        match drift {
            Some(d) => format!(" {} change(s) since the approved baseline.", d.len()),
            None => " No baseline was compared.".into(),
        }
    );

    let _ = writeln!(
        m,
        "## Machines\n\n| Machine | High | Medium | Low | Facts collected |\n|---|---|---|---|---|"
    );
    for (h, lines) in state {
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} | {} |",
            esc(h),
            count(posture, h, Severity::High),
            count(posture, h, Severity::Medium),
            count(posture, h, Severity::Low),
            lines.len()
        );
    }
    for f in failed {
        let _ = writeln!(
            m,
            "| {} | unreachable | | | {} |",
            esc(&f.host),
            esc(&f.line)
        );
    }

    let _ = writeln!(m, "\n## Posture issues\n");
    if posture.is_empty() {
        let _ = writeln!(m, "None found by the built-in rules.\n");
    }
    for (n, i) in posture.iter().enumerate() {
        let _ = writeln!(
            m,
            "{}. **[{}] {}** on `{}`  \n   Observed: `{}`  \n   What to do: {}\n",
            n + 1,
            i.severity.label(),
            i.rule,
            esc(&i.host),
            esc(&i.line),
            i.advice
        );
    }

    if let Some(d) = drift {
        let _ = writeln!(m, "## Changes since the approved baseline\n");
        if d.is_empty() {
            let _ = writeln!(m, "No changes.\n");
        }
        for f in d {
            let key = if f.change == "PROBE-FAILED" {
                "PROBE-FAILED"
            } else {
                &f.line
            };
            let _ = writeln!(
                m,
                "- **[{}] {}** `{}`: `{}`  \n  {}",
                f.severity.label(),
                f.change,
                esc(&f.host),
                esc(&f.line),
                explain(key)
            );
        }
        let _ = writeln!(m);
    }

    let _ = writeln!(
        m,
        "## Scope\n\nThis report covers configuration and drift on the machines listed. It is not a penetration test, \
         does not detect malware in memory, and a machine already controlled by an attacker can report false facts. \
         Treat a clean report as \"no known issues in what was checked\", not as \"secure\"."
    );
    m
}

/// Post-quantum readiness report for a set of TLS endpoints.
pub fn pq_markdown(results: &[crate::crypto::TlsResult], ssh_kex: &[String], at: &str) -> String {
    use crate::crypto::quantum_class;
    let ok: Vec<_> = results.iter().filter(|r| r.error.is_none()).collect();
    let pq = ok
        .iter()
        .filter(|r| quantum_class(&r.kex_group) == "quantum-safe")
        .count();
    let mut m = String::new();
    let _ = writeln!(m, "# Post-quantum readiness assessment\n");
    let _ = writeln!(m, "Generated {at} by fleetdrift. Each endpoint received one ordinary TLS handshake offering the hybrid post-quantum group X25519MLKEM768; nothing else was sent.\n");
    let _ = writeln!(m, "## Summary\n");
    let _ = writeln!(m, "- **Quantum-safe key exchange: {pq} of {} endpoints.** These are protected against \"harvest now, decrypt later\": traffic recorded today cannot be decrypted later with a quantum computer.", ok.len());
    let _ = writeln!(m, "- **Quantum-safe certificates: 0 of {}.** Expected: public certificate authorities do not issue ML-DSA certificates yet. Forging a certificate needs a quantum computer at the time of the attack, so this is a future migration item, not a current exposure.", ok.len());
    if !ssh_kex.is_empty() {
        let _ = writeln!(
            m,
            "- SSH client on the assessing machine supports: {}.",
            ssh_kex.join(", ")
        );
    }
    let unreachable = results.len() - ok.len();
    if unreachable > 0 {
        let _ = writeln!(
            m,
            "- {unreachable} endpoint(s) could not be reached and are listed at the end."
        );
    }
    let _ = writeln!(m, "\n## Endpoints\n\n| Endpoint | TLS | Key exchange | Quantum-safe key exchange | Certificate key | Issuer |\n|---|---|---|---|---|---|");
    for r in &ok {
        let safe = quantum_class(&r.kex_group) == "quantum-safe";
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} | {} {} | {} |",
            esc(&r.target),
            r.protocol.trim_start_matches("TLSv"),
            esc(&r.kex_group),
            if safe { "✅ yes" } else { "❌ no" },
            esc(&r
                .cert_key_alg
                .replace("Encryption", "")
                .replace("id-ecPublicKey", "ECDSA")),
            r.server_key_bits,
            esc(&crate::crypto::issuer_org(&r.issuer).replace('_', " "))
        );
    }
    for r in results.iter().filter(|r| r.error.is_some()) {
        let _ = writeln!(m, "| {} | unreachable | | | | |", esc(&r.target));
    }
    let _ = writeln!(m, "\n## What to do\n");
    let _ = writeln!(m, "1. **Endpoints you operate without quantum-safe key exchange:** enable X25519MLKEM768. It is a hybrid: X25519 stays in place, so security can only go up. Supported by OpenSSL 3.5+, BoringSSL, rustls with aws-lc-rs, Go 1.24+, current nginx, Caddy and the major CDNs.");
    let _ = writeln!(m, "2. **Endpoints on TLS 1.2:** move to TLS 1.3 first; post-quantum key exchange does not exist in TLS 1.2.");
    let _ = writeln!(m, "3. **Endpoints run by vendors:** ask for their post-quantum key-exchange date and track it; this report can be rerun to confirm.");
    let _ = writeln!(m, "4. **Certificates:** no action yet. Keep an inventory (the CBOM produced with `--cbom`) so the move to ML-DSA certificates is a planned change when CAs support it.");
    let _ = writeln!(m, "\n## Scope\n\nThis covers what each endpoint negotiates with a modern client. It does not test older clients, internal services not listed, data at rest, or the vendor's internal systems.");
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::audit;

    #[test]
    fn report_lists_machines_issues_and_scope() {
        let mut s = State::new();
        s.insert(
            "web1".into(),
            [
                "sshd passwordauthentication yes".to_string(),
                "listen 22".to_string(),
            ]
            .into(),
        );
        let p = audit(&s);
        let r = markdown(&s, &[], &p, None, "2026-12-01T00:00:00Z");
        assert!(r.contains("| web1 | 1 | 0 | 0 | 2 |"));
        assert!(r.contains("ssh-password-login"));
        assert!(r.contains("No baseline was compared"));
        assert!(r.contains("## Scope"));
    }
}
