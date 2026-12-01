//! fleetdrift: read-only security drift detection for a small fleet of machines.
//! It snapshots each host's security posture over SSH, compares it with an accepted baseline, and reports
//! anything that appeared or disappeared. It changes nothing on any host.

mod agents;
mod canary;
mod config;
mod crypto;
mod devbox;
mod findings;
mod posture;
mod probes;
mod report;

use config::Config;
use findings::{Finding, Severity, State};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

const HELP: &str = "fleetdrift: read-only security drift detection over SSH

USAGE:
    fleetdrift [OPTIONS]

OPTIONS:
    --config <PATH>   config file (default: $XDG_CONFIG_HOME/fleetdrift/config.toml)
    --accept          store the current state as the baseline (after you have reviewed the findings)
    --show            print the current state of every host
    --explain         print what each finding means and how to investigate it
    --audit           check current posture against built-in rules (no baseline needed)
    --report <FILE>   also write a Markdown report (posture issues, plus drift if a baseline exists)
    --json            print findings as JSON instead of text
    --no-notify       never run the notify command
    --agents [--online] [DIR...]
                      AI coding-agent posture on this machine: MCP servers (unpinned or missing
                      packages, plain-http, plaintext credentials), permission bypass, and hidden or
                      injected instructions in CLAUDE.md / AGENTS.md / .cursorrules under DIRs
    --crypto [--cbom FILE] [--report FILE] [--no-local] HOST[:PORT]...
                      post-quantum readiness of TLS endpoints (hybrid ML-KEM key exchange, TLS
                      version, certificate keys) and of this machine's SSH; --cbom writes a
                      CycloneDX 1.6 cryptographic bill of materials
    --devbox [--online] [DIR...]
                      developer-machine attack surface: plaintext token files (cloud, npm, GitHub,
                      registries), passphrase-less SSH keys, npm install scripts, known-malicious
                      locked packages (OSV, --online) and risky GitHub Actions workflows under DIRs
    --canary-line <PUBKEY_FILE> <ALERT_COMMAND> <LABEL>
                      print an authorized_keys entry for a decoy key: any login with it runs
                      ALERT_COMMAND with one message argument, then refuses the session
    -h, --help        this text

Exit status: 0 no change, 1 findings or a failed probe, 2 usage or config error.";

struct Opts {
    config: PathBuf,
    accept: bool,
    show: bool,
    explain: bool,
    no_notify: bool,
    audit: bool,
    json: bool,
    report: Option<PathBuf>,
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts {
        config: config::default_config_path(),
        accept: false,
        show: false,
        explain: false,
        no_notify: false,
        audit: false,
        json: false,
        report: None,
    };
    let mut a = std::env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--config" => o.config = PathBuf::from(a.next().ok_or("--config needs a path")?),
            "--accept" => o.accept = true,
            "--show" => o.show = true,
            "--explain" => o.explain = true,
            "--no-notify" => o.no_notify = true,
            "--audit" => o.audit = true,
            "--json" => o.json = true,
            "--report" => o.report = Some(PathBuf::from(a.next().ok_or("--report needs a path")?)),
            "-h" | "--help" => return Err(String::new()),
            _ => return Err(format!("unknown argument: {x}")),
        }
    }
    Ok(o)
}

/// `fleetdrift --agents [--online] [--json] [--explain] [DIR...]`: AI coding-agent posture on this machine.
fn agents_mode(rest: &[String]) -> ExitCode {
    let online = rest.iter().any(|a| a == "--online");
    let json = rest.iter().any(|a| a == "--json");
    let explain = rest.iter().any(|a| a == "--explain");
    if let Some(bad) = rest
        .iter()
        .find(|a| a.starts_with('-') && !["--online", "--json", "--explain"].contains(&a.as_str()))
    {
        eprintln!("unknown argument for --agents: {bad}");
        return ExitCode::from(2);
    }
    let dirs: Vec<PathBuf> = rest
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .collect();
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let (servers, issues) = agents::scan(&home, &dirs, online);
    if json {
        let v = serde_json::json!({
            "at": findings::utc_now_rfc3339(),
            "mcp_servers": servers.iter().map(|s| serde_json::json!({
                "source": s.source, "name": s.name, "command": s.command, "args": s.args, "url": s.url})).collect::<Vec<_>>(),
            "issues": issues.iter().map(|i| serde_json::json!({
                "severity": i.severity.label().to_lowercase(), "rule": i.rule, "observed": i.line, "advice": i.advice})).collect::<Vec<_>>(),
        });
        println!("{v}");
    } else {
        let mut by_src: std::collections::BTreeMap<&str, usize> = Default::default();
        for s in &servers {
            *by_src
                .entry(s.source.split(" (").next().unwrap_or(&s.source))
                .or_default() += 1;
        }
        println!(
            "MCP servers found: {} ({})",
            servers.len(),
            by_src
                .iter()
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if !online {
            println!("(run with --online to also check that every launched package exists in its registry)");
        }
        for i in &issues {
            println!("[{}] {}: {}", i.severity.label(), i.rule, i.line);
            if explain {
                println!("    {}", i.advice);
            }
        }
        if issues.is_empty() {
            println!("no agent posture issues found");
        }
    }
    if issues.iter().any(|i| i.severity >= Severity::Medium) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// `fleetdrift --devbox [--online] [--json] [--explain] [DIR...]`: the developer-machine attack surface behind
/// the current breach wave (token files, passphrase-less keys, npm install scripts, malicious locked packages,
/// risky CI workflows).
fn devbox_mode(rest: &[String]) -> ExitCode {
    let online = rest.iter().any(|a| a == "--online");
    let json = rest.iter().any(|a| a == "--json");
    let explain = rest.iter().any(|a| a == "--explain");
    if let Some(bad) = rest
        .iter()
        .find(|a| a.starts_with('-') && !["--online", "--json", "--explain"].contains(&a.as_str()))
    {
        eprintln!("unknown argument for --devbox: {bad}");
        return ExitCode::from(2);
    }
    let dirs: Vec<PathBuf> = rest
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .collect();
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let issues = devbox::scan(&home, &dirs, online);
    if json {
        let v = serde_json::json!({
            "at": findings::utc_now_rfc3339(),
            "issues": issues.iter().map(|i| serde_json::json!({
                "severity": i.severity.label().to_lowercase(), "rule": i.rule, "observed": i.line, "advice": i.advice})).collect::<Vec<_>>(),
        });
        println!("{v}");
    } else {
        if !online {
            println!("(lockfiles are checked against the OSV malicious-package database only with --online; that sends package names and versions to osv.dev)");
        }
        let vuln: Vec<_> = issues
            .iter()
            .filter(|i| i.rule == "vulnerable-packages-locked")
            .collect();
        if !vuln.is_empty() && !explain {
            println!(
                "[low] vulnerable-packages-locked: {} lockfile(s) pin versions with known vulnerabilities (--explain or --json lists them)",
                vuln.len()
            );
        }
        for i in issues
            .iter()
            .filter(|i| explain || i.rule != "vulnerable-packages-locked")
        {
            println!("[{}] {}: {}", i.severity.label(), i.rule, i.line);
            if explain {
                println!("    {}", i.advice);
            }
        }
        if issues.is_empty() {
            println!("no developer-machine issues found");
        }
    }
    if issues.iter().any(|i| i.severity >= Severity::Medium) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// `fleetdrift --crypto [--cbom FILE] [--json] [--explain] HOST[:PORT]...`: post-quantum readiness of TLS
/// endpoints and of this machine's SSH, plus a CycloneDX 1.6 cryptographic bill of materials.
fn crypto_mode(rest: &[String]) -> ExitCode {
    let mut cbom_path: Option<PathBuf> = None;
    let mut report_path: Option<PathBuf> = None;
    let mut no_local = false;
    let (mut json, mut explain) = (false, false);
    let mut targets: Vec<String> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--cbom" => match it.next() {
                Some(p) => cbom_path = Some(PathBuf::from(p)),
                None => {
                    eprintln!("--cbom needs a path");
                    return ExitCode::from(2);
                }
            },
            "--report" => match it.next() {
                Some(p) => report_path = Some(PathBuf::from(p)),
                None => {
                    eprintln!("--report needs a path");
                    return ExitCode::from(2);
                }
            },
            "--json" => json = true,
            "--explain" => explain = true,
            "--no-local" => no_local = true,
            x if x.starts_with('-') => {
                eprintln!("unknown argument for --crypto: {x}");
                return ExitCode::from(2);
            }
            x => targets.push(x.to_string()),
        }
    }
    let Some((openssl, ver)) = crypto::find_openssl() else {
        eprintln!("no OpenSSL found (LibreSSL cannot test ML-KEM); install OpenSSL 3.5+ or set FLEETDRIFT_OPENSSL");
        return ExitCode::from(2);
    };
    if ver < (3, 5) {
        eprintln!(
            "{openssl} is OpenSSL {}.{}; 3.5+ is needed to test post-quantum key exchange",
            ver.0, ver.1
        );
        return ExitCode::from(2);
    }
    let results: Vec<crypto::TlsResult> = std::thread::scope(|s| {
        let hs: Vec<_> = targets
            .iter()
            .map(|t| s.spawn(|| crypto::probe_tls(&openssl, t)))
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    // --no-local leaves this machine's SSH client and key files out (for reports shared with others).
    let (ssh_kex, ssh_keys) = if no_local {
        (Vec::new(), Vec::new())
    } else {
        crypto::local_ssh()
    };
    let mut issues: Vec<posture::Issue> = results.iter().flat_map(crypto::tls_issues).collect();
    if ssh_kex.is_empty() && !no_local {
        issues.push(posture::Issue {
            host: crypto::HOST.into(),
            line: "this machine's ssh client supports no post-quantum key exchange".into(),
            severity: Severity::Medium,
            rule: "ssh-client-no-pq",
            advice: "Upgrade OpenSSH to 9.0+ (sntrup761x25519) or 9.9+ (mlkem768x25519).",
        });
    }
    let now = findings::utc_now_rfc3339();
    if let Some(p) = &cbom_path {
        let b = crypto::cbom(&results, &ssh_kex, &ssh_keys, &now);
        if let Err(e) = std::fs::write(p, serde_json::to_string_pretty(&b).unwrap_or_default()) {
            eprintln!("{}: {e}", p.display());
            return ExitCode::from(2);
        }
        eprintln!("CBOM written: {}", p.display());
    }
    if let Some(p) = &report_path {
        if let Err(e) = std::fs::write(p, report::pq_markdown(&results, &ssh_kex, &now)) {
            eprintln!("{}: {e}", p.display());
            return ExitCode::from(2);
        }
        eprintln!("report written: {}", p.display());
    }
    if json {
        let v = serde_json::json!({
            "at": now,
            "tls": results.iter().map(|r| serde_json::json!({
                "target": r.target, "protocol": r.protocol, "kex": r.kex_group, "kex_quantum": crypto::quantum_class(&r.kex_group),
                "signature": r.signature, "cert_key": format!("{} {}", r.cert_key_alg, r.server_key_bits).trim(),
                "issuer": r.issuer, "not_after": r.not_after, "error": r.error})).collect::<Vec<_>>(),
            "ssh_client_pq_kex": ssh_kex,
            "issues": issues.iter().map(|i| serde_json::json!({"severity": i.severity.label().to_lowercase(), "rule": i.rule, "observed": i.line})).collect::<Vec<_>>(),
        });
        println!("{v}");
    } else {
        println!(
            "{:<34} {:<6} {:<22} {:<14} {:<28} quantum-safe key exchange?",
            "endpoint", "tls", "key exchange", "", "certificate / signature"
        );
        for r in &results {
            if let Some(e) = &r.error {
                println!("{:<34} {e}", r.target);
                continue;
            }
            let pq = crypto::quantum_class(&r.kex_group) == "quantum-safe";
            println!(
                "{:<34} {:<6} {:<37} {:<28} {}",
                r.target,
                r.protocol.trim_start_matches("TLSv"),
                r.kex_group,
                format!(
                    "{} {}",
                    r.cert_key_alg
                        .replace("Encryption", "")
                        .replace("id-ecPublicKey", "ECDSA"),
                    r.server_key_bits
                ),
                if pq { "YES" } else { "no" }
            );
        }
        let pq_n = results
            .iter()
            .filter(|r| r.error.is_none() && crypto::quantum_class(&r.kex_group) == "quantum-safe")
            .count();
        let ok_n = results.iter().filter(|r| r.error.is_none()).count();
        println!("\npost-quantum key exchange: {pq_n}/{ok_n} endpoints. Signatures/certificates: 0/{ok_n} (no public CA issues ML-DSA certificates yet).");
        println!(
            "ssh client post-quantum key exchange: {}",
            if ssh_kex.is_empty() {
                "none".into()
            } else {
                ssh_kex.join(", ")
            }
        );
        let classical_keys = ssh_keys
            .iter()
            .filter(|(_, k)| crypto::quantum_class(k) == "quantum-vulnerable")
            .count();
        println!("ssh keys: {} of {} use classical signatures (expected: OpenSSH has no post-quantum signature keys yet)", classical_keys, ssh_keys.len());
        for i in &issues {
            println!("[{}] {}: {}", i.severity.label(), i.rule, i.line);
            if explain {
                println!("    {}", i.advice);
            }
        }
    }
    if issues.iter().any(|i| i.severity >= Severity::Medium) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--canary-line") {
        let (Some(f), Some(alert), Some(label)) = (args.get(2), args.get(3), args.get(4)) else {
            eprintln!("usage: fleetdrift --canary-line <PUBKEY_FILE> <ALERT_COMMAND> <LABEL>");
            return ExitCode::from(2);
        };
        let r = std::fs::read_to_string(f)
            .map_err(|e| format!("{f}: {e}"))
            .and_then(|pk| canary::authorized_keys_line(&pk, alert, label));
        return match r {
            Ok(l) => {
                println!("{l}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
    }
    if args.get(1).map(String::as_str) == Some("--agents") {
        return agents_mode(&args[2..]);
    }
    if args.get(1).map(String::as_str) == Some("--crypto") {
        return crypto_mode(&args[2..]);
    }
    if args.get(1).map(String::as_str) == Some("--devbox") {
        return devbox_mode(&args[2..]);
    }
    let o = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{e}\n");
            }
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    };
    let cfg = match std::fs::read_to_string(&o.config)
        .map_err(|e| e.to_string())
        .and_then(|t| Config::parse(&t))
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}: {e}", o.config.display());
            return ExitCode::from(2);
        }
    };
    let dir = config::state_dir();
    let base_path = cfg
        .baseline
        .clone()
        .unwrap_or_else(|| dir.join("baseline.json"));
    let log_path = cfg
        .log
        .clone()
        .unwrap_or_else(|| dir.join("findings.jsonl"));
    let sent_path = dir.join("last_notified.txt");

    // Probe every host in parallel; each is one SSH round trip.
    let results: Vec<(String, Result<_, String>)> = std::thread::scope(|s| {
        let hs: Vec<_> = cfg
            .hosts
            .iter()
            .map(|h| {
                (
                    h.name.clone(),
                    s.spawn(move || {
                        probes::probe(h).or_else(|_| {
                            std::thread::sleep(std::time::Duration::from_secs(3));
                            probes::probe(h)
                        })
                    }),
                )
            })
            .collect();
        hs.into_iter()
            .map(|(n, j)| {
                (
                    n,
                    j.join()
                        .unwrap_or_else(|_| Err("probe thread panicked".into())),
                )
            })
            .collect()
    });
    let mut state = State::new();
    let mut failed: Vec<Finding> = Vec::new();
    for (name, r) in results {
        match r {
            Ok(l) if !l.is_empty() => {
                state.insert(name, l);
            }
            Ok(_) => failed.push(Finding {
                host: name,
                change: "PROBE-FAILED",
                line: "probe returned nothing".into(),
                severity: Severity::High,
            }),
            Err(e) => failed.push(Finding {
                host: name,
                change: "PROBE-FAILED",
                line: e,
                severity: Severity::High,
            }),
        }
    }

    if !cfg.tls_targets.is_empty() {
        match crypto::find_openssl() {
            Some((ossl, v)) if v >= (3, 5) => {
                let lines: std::collections::BTreeSet<String> = std::thread::scope(|s| {
                    let hs: Vec<_> = cfg
                        .tls_targets
                        .iter()
                        .map(|t| s.spawn(|| crypto::fact_line(&crypto::probe_tls(&ossl, t))))
                        .collect();
                    hs.into_iter().filter_map(|h| h.join().ok()).collect()
                });
                state.insert("tls".into(), lines);
            }
            _ => failed.push(Finding {
                host: "tls".into(),
                change: "PROBE-FAILED",
                line: "OpenSSL 3.5+ not found; set FLEETDRIFT_OPENSSL".into(),
                severity: Severity::High,
            }),
        }
    }

    if o.show {
        for (h, l) in &state {
            for x in l {
                println!("{h}: {x}");
            }
        }
    }
    if o.accept {
        if !failed.is_empty() {
            for f in &failed {
                eprintln!("{f}");
            }
            eprintln!("not accepted: every probe must succeed first");
            return ExitCode::from(1);
        }
        if let Some(p) = base_path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        return match std::fs::write(
            &base_path,
            serde_json::to_string_pretty(&state).unwrap_or_default(),
        ) {
            Ok(()) => {
                println!(
                    "baseline stored: {} ({} hosts)",
                    base_path.display(),
                    state.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{}: {e}", base_path.display());
                ExitCode::from(1)
            }
        };
    }

    let base: State = std::fs::read_to_string(&base_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let now = findings::utc_now_rfc3339();
    if o.audit || o.report.is_some() {
        let issues = posture::audit(&state);
        let drift: Option<Vec<Finding>> = (!base.is_empty()).then(|| findings::diff(&base, &state));
        if let Some(path) = &o.report {
            let md = report::markdown(&state, &failed, &issues, drift.as_deref(), &now);
            if let Err(e) = std::fs::write(path, md) {
                eprintln!("{}: {e}", path.display());
                return ExitCode::from(2);
            }
            eprintln!("report written: {}", path.display());
        }
        if o.audit {
            if o.json {
                let v = serde_json::json!({
                    "at": now,
                    "unreachable": failed.iter().map(|f| serde_json::json!({"host": f.host, "error": f.line})).collect::<Vec<_>>(),
                    "issues": issues.iter().map(|i| serde_json::json!({
                        "host": i.host, "severity": i.severity.label().to_lowercase(), "rule": i.rule,
                        "observed": i.line, "advice": i.advice})).collect::<Vec<_>>(),
                });
                println!("{v}");
            } else {
                for f in &failed {
                    println!("{f}");
                }
                for i in &issues {
                    println!("[{}] {} {}: {}", i.severity.label(), i.rule, i.host, i.line);
                    if o.explain {
                        println!("    {}", i.advice);
                    }
                }
                if issues.is_empty() && failed.is_empty() {
                    println!(
                        "fleetdrift: no posture issues found ({} hosts)",
                        state.len()
                    );
                }
            }
            let bad = !failed.is_empty() || issues.iter().any(|i| i.severity >= Severity::Medium);
            return if bad {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            };
        }
    }
    if base.is_empty() {
        eprintln!(
            "no baseline at {}: review `fleetdrift --show`, then run `fleetdrift --accept`",
            base_path.display()
        );
        return ExitCode::from(1);
    }
    let mut all = failed;
    all.extend(findings::diff(&base, &state));
    for h in cfg
        .hosts
        .iter()
        .filter(|h| !base.contains_key(&h.name) && state.contains_key(&h.name))
    {
        eprintln!(
            "note: {} is not in the baseline yet; run --accept to start tracking it",
            h.name
        );
    }

    if let Some(p) = log_path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let rec = serde_json::json!({
            "at": now,
            "findings": all.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
        });
        let _ = writeln!(f, "{rec}");
    }

    if all.is_empty() {
        println!(
            "fleetdrift: no change from the baseline ({} hosts)",
            state.len()
        );
        let _ = std::fs::remove_file(&sent_path);
        return ExitCode::SUCCESS;
    }
    if o.json {
        let v = serde_json::json!({
            "at": now,
            "findings": all.iter().map(|f| serde_json::json!({
                "host": f.host, "change": f.change, "severity": f.severity.label().to_lowercase(),
                "line": f.line})).collect::<Vec<_>>(),
        });
        println!("{v}");
    }
    for f in all.iter().filter(|_| !o.json) {
        println!("{f}");
        if o.explain {
            println!(
                "    {}",
                findings::explain(if f.change == "PROBE-FAILED" {
                    "PROBE-FAILED"
                } else {
                    &f.line
                })
            );
        }
    }

    // Notify once per distinct set of findings: a scheduled rerun must not repeat the same alert.
    let min = cfg
        .notify
        .min_severity
        .as_deref()
        .and_then(Severity::parse)
        .unwrap_or(Severity::Low);
    let to_send: Vec<&Finding> = all.iter().filter(|f| f.severity >= min).collect();
    let joined = to_send
        .iter()
        .map(|f| f.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let repeat = std::fs::read_to_string(&sent_path)
        .map(|t| t == joined)
        .unwrap_or(false);
    if !o.no_notify && !o.show && !repeat && !to_send.is_empty() && !cfg.notify.command.is_empty() {
        let msg = findings::sanitise(
            &format!("fleetdrift {} change(s): {}", to_send.len(), to_send[0]),
            180,
        );
        let st = Command::new(&cfg.notify.command[0])
            .args(&cfg.notify.command[1..])
            .arg(&msg)
            .status();
        match st {
            Ok(s) if s.success() => {
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(&sent_path, &joined);
            }
            Ok(s) => eprintln!("notify command failed: {s}"),
            Err(e) => eprintln!("notify command failed: {e}"),
        }
    } else if repeat {
        println!("(same findings as the last notification; not sent again)");
    }
    ExitCode::from(1)
}
