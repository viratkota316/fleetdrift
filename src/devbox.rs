//! Developer-machine posture, aimed at how the current wave of breaches actually starts:
//!
//! - **Token theft.** Supply-chain worms (the 2025 npm "Shai-Hulud" waves, the GitHub Actions secret stealers)
//!   don't break crypto; they read credential files from developer laptops and CI and replay the tokens.
//! - **Install scripts.** npm runs package `preinstall`/`postinstall` scripts by default; that is how those worms
//!   spread from one compromised package to every machine that installed it.
//! - **Known-malicious package versions** already pinned in lockfiles (OSV `MAL-` advisories).
//! - **CI workflows** that hand secrets to mutable third-party actions (the tj-actions/changed-files compromise)
//!   or interpolate attacker-controlled text into shell steps.
//!
//! Nothing here prints a secret value. Credential files are reported by path and by what kind of secret they hold.

use crate::findings::Severity;
use crate::posture::Issue;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const HOST: &str = "local-devbox";

fn issue(line: String, severity: Severity, rule: &'static str, advice: &'static str) -> Issue {
    Issue {
        host: HOST.into(),
        line,
        severity,
        rule,
        advice,
    }
}

/// (path relative to $HOME, what it is, marker that means a long-lived secret is stored in the file)
const CRED_FILES: &[(&str, &str, &[&str])] = &[
    (
        ".aws/credentials",
        "AWS access keys",
        &["aws_secret_access_key"],
    ),
    (
        ".config/gcloud/application_default_credentials.json",
        "Google Cloud credentials",
        &["refresh_token", "private_key"],
    ),
    (
        ".azure/msal_token_cache.json",
        "Azure CLI tokens",
        &["refresh_token", "secret"],
    ),
    (
        ".kube/config",
        "Kubernetes credentials",
        &["token:", "client-key-data", "password:"],
    ),
    (
        ".docker/config.json",
        "Docker registry login",
        &["\"auth\""],
    ),
    (".npmrc", "npm token", &["_authtoken", "_auth="]),
    (".pypirc", "PyPI upload password/token", &["password"]),
    (".cargo/credentials.toml", "crates.io token", &["token"]),
    (".cargo/credentials", "crates.io token", &["token"]),
    (".config/gh/hosts.yml", "GitHub CLI token", &["oauth_token"]),
    (".git-credentials", "git HTTPS credentials", &["@"]),
    (".netrc", "netrc passwords", &["password"]),
    (
        ".terraform.d/credentials.tfrc.json",
        "Terraform Cloud token",
        &["token"],
    ),
    (".config/hub", "GitHub hub token", &["oauth_token"]),
];

pub fn check_credential_files(home: &Path) -> Vec<Issue> {
    let mut out = Vec::new();
    for (rel, what, markers) in CRED_FILES {
        let p = home.join(rel);
        let Ok(meta) = std::fs::metadata(&p) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let lower = text.to_lowercase();
        let holds_secret = markers.iter().any(|m| lower.contains(m));
        if !holds_secret {
            continue;
        }
        let shown = format!("~/{rel}");
        if meta.permissions().mode() & 0o077 != 0 {
            out.push(issue(
                format!("{shown}: {what}, readable by other users"),
                Severity::High,
                "credential-file-readable",
                "Other accounts on this machine can read this secret. chmod 600 the file now and rotate the secret.",
            ));
        }
        out.push(issue(
            format!("{shown}: {what} stored in plain text"),
            Severity::Medium,
            "credential-file-plaintext",
            "This is exactly what supply-chain worms read and exfiltrate. Prefer the tool's keychain or credential-helper mode, short-lived tokens (SSO / OIDC) and the narrowest scope; delete tokens you no longer use.",
        ));
    }
    out
}

/// Private SSH keys with no passphrase, found by asking ssh-keygen to load them with an empty one.
pub fn check_ssh_keys(home: &Path) -> Vec<Issue> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(home.join(".ssh")) else {
        return out;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    for n in names {
        let p = home.join(".ssh").join(&n);
        if n.ends_with(".pub")
            || n.starts_with("known_hosts")
            || n == "config"
            || n == "authorized_keys"
        {
            continue;
        }
        let Ok(head) = std::fs::read_to_string(&p).map(|t| t.chars().take(64).collect::<String>())
        else {
            continue;
        };
        if !head.contains("PRIVATE KEY") {
            continue;
        }
        let unencrypted = Command::new("ssh-keygen")
            .args(["-y", "-P", "", "-f"])
            .arg(&p)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if unencrypted {
            out.push(issue(
                format!("~/.ssh/{n}: private key without a passphrase"),
                Severity::Medium,
                "ssh-key-no-passphrase",
                "Anything that can read this file can use the key. Add a passphrase (ssh-keygen -p) and let the OS keychain/agent unlock it, or move the key into hardware (Secure Enclave, TPM, FIDO2 security key). For automation keys, restrict them on the server with from=\"...\" and command=\"...\".",
            ));
        }
    }
    out
}

/// npm install scripts: enabled unless ignore-scripts=true in ~/.npmrc or the environment.
pub fn check_npm_scripts(home: &Path) -> Vec<Issue> {
    let npm_used = home.join(".npm").exists() || home.join(".nvm").exists();
    if !npm_used {
        return vec![];
    }
    let rc = std::fs::read_to_string(home.join(".npmrc"))
        .unwrap_or_default()
        .to_lowercase();
    let env = std::env::var("npm_config_ignore_scripts").unwrap_or_default();
    let off = rc
        .lines()
        .any(|l| l.replace(' ', "") == "ignore-scripts=true")
        || env == "true";
    if off {
        return vec![];
    }
    vec![issue(
        "npm runs package install scripts (ignore-scripts is not set)".into(),
        Severity::Medium,
        "npm-install-scripts-on",
        "Every npm install runs arbitrary preinstall/postinstall code from every dependency; the 2025 npm worms spread exactly this way. Add `ignore-scripts=true` to ~/.npmrc and allow scripts only for the few packages that need them (pnpm: onlyBuiltDependencies; bun: trustedDependencies).",
    )]
}

// ---------- lockfiles ----------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dep {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
}

pub fn parse_package_lock(text: &str) -> Vec<Dep> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![];
    };
    let mut out = Vec::new();
    if let Some(pk) = v.get("packages").and_then(|x| x.as_object()) {
        for (path, meta) in pk {
            let Some(idx) = path.rfind("node_modules/") else {
                continue;
            };
            let name = &path[idx + "node_modules/".len()..];
            if let Some(ver) = meta.get("version").and_then(|x| x.as_str()) {
                out.push(Dep {
                    ecosystem: "npm",
                    name: name.into(),
                    version: ver.into(),
                });
            }
        }
    } else if let Some(deps) = v.get("dependencies").and_then(|x| x.as_object()) {
        for (name, meta) in deps {
            if let Some(ver) = meta.get("version").and_then(|x| x.as_str()) {
                out.push(Dep {
                    ecosystem: "npm",
                    name: name.clone(),
                    version: ver.into(),
                });
            }
        }
    }
    out
}

pub fn parse_cargo_lock(text: &str) -> Vec<Dep> {
    let Ok(v) = toml::from_str::<toml::Value>(text) else {
        return vec![];
    };
    v.get("package")
        .and_then(|p| p.as_array())
        .map(|a| {
            a.iter()
                .filter(|p| {
                    p.get("source")
                        .and_then(|s| s.as_str())
                        .is_some_and(|s| s.contains("crates.io"))
                })
                .filter_map(|p| {
                    Some(Dep {
                        ecosystem: "crates.io",
                        name: p.get("name")?.as_str()?.into(),
                        version: p.get("version")?.as_str()?.into(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// requirements.txt style `name==version` lines (other specifiers are not exact and are skipped).
pub fn parse_requirements(text: &str) -> Vec<Dep> {
    text.lines()
        .filter_map(|l| {
            let l = l.split('#').next()?.trim();
            let (n, v) = l.split_once("==")?;
            let n = n.split('[').next()?.trim();
            let v = v.split(';').next()?.trim();
            (!n.is_empty() && !v.is_empty()).then(|| Dep {
                ecosystem: "PyPI",
                name: n.into(),
                version: v.into(),
            })
        })
        .collect()
}

/// Query OSV in batches. Returns, per dep, the advisory IDs.
fn osv_batch(deps: &[Dep]) -> Result<Vec<Vec<String>>, String> {
    let mut all = Vec::new();
    for chunk in deps.chunks(500) {
        let body = serde_json::json!({
            "queries": chunk.iter().map(|d| serde_json::json!({
                "package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version})).collect::<Vec<_>>()
        });
        let mut c = Command::new("curl")
            .args([
                "-s",
                "--max-time",
                "60",
                "-A",
                "fleetdrift",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                "https://api.osv.dev/v1/querybatch",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        c.stdin
            .take()
            .ok_or("stdin")?
            .write_all(body.to_string().as_bytes())
            .map_err(|e| e.to_string())?;
        let o = c.wait_with_output().map_err(|e| e.to_string())?;
        let v: serde_json::Value =
            serde_json::from_slice(&o.stdout).map_err(|e| format!("osv.dev reply: {e}"))?;
        let results = v
            .get("results")
            .and_then(|r| r.as_array())
            .ok_or("osv.dev reply has no results")?;
        for r in results {
            all.push(
                r.get("vulns")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.get("id")?.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
            );
        }
    }
    Ok(all)
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, want: fn(&Path, &str) -> bool) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if !matches!(
                name.as_str(),
                "node_modules"
                    | ".git"
                    | "target"
                    | "dist"
                    | ".venv"
                    | "venv"
                    | "worktrees"
                    | "Library"
                    | ".next"
                    | "build"
            ) {
                walk(&p, depth + 1, out, want);
            }
        } else if want(&p, &name) {
            out.push(p);
        }
    }
}

fn is_lockfile(_: &Path, n: &str) -> bool {
    matches!(n, "package-lock.json" | "Cargo.lock" | "requirements.txt")
}

pub fn check_lockfiles(dirs: &[PathBuf], online: bool) -> Vec<Issue> {
    let mut files = Vec::new();
    for d in dirs {
        walk(d, 0, &mut files, is_lockfile);
    }
    if files.is_empty() || !online {
        return vec![];
    }
    let mut per_file: Vec<(PathBuf, Vec<Dep>)> = Vec::new();
    let mut uniq = std::collections::BTreeSet::new();
    for f in files {
        let t = std::fs::read_to_string(&f).unwrap_or_default();
        let deps = match f.file_name().and_then(|n| n.to_str()) {
            Some("package-lock.json") => parse_package_lock(&t),
            Some("Cargo.lock") => parse_cargo_lock(&t),
            _ => parse_requirements(&t),
        };
        uniq.extend(deps.iter().cloned());
        per_file.push((f, deps));
    }
    let uniq: Vec<Dep> = uniq.into_iter().collect();
    let ids = match osv_batch(&uniq) {
        Ok(x) => x,
        Err(e) => {
            return vec![issue(
            format!("osv.dev lookup failed: {e}"),
            Severity::Low,
            "osv-unavailable",
            "Could not check lockfiles against the OSV database; run again with network access.",
        )]
        }
    };
    let hits: std::collections::BTreeMap<&Dep, &Vec<String>> = uniq
        .iter()
        .zip(ids.iter())
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let mut out = Vec::new();
    for (f, deps) in &per_file {
        let shown = f.display().to_string();
        let mut vuln_pkgs = 0;
        for d in deps {
            let Some(v) = hits.get(d) else { continue };
            let mal: Vec<&String> = v.iter().filter(|i| i.starts_with("MAL-")).collect();
            if !mal.is_empty() {
                out.push(issue(
                    format!("{shown}: {} {}@{} is a known MALICIOUS release ({})", d.ecosystem, d.name, d.version, mal.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")),
                    Severity::High,
                    "malicious-package-locked",
                    "This exact version was published by an attacker. Assume any machine that installed it is compromised: remove it, rotate every token the machine or CI could read (npm, GitHub, cloud), and check for persistence before anything else.",
                ));
            } else {
                vuln_pkgs += 1;
            }
        }
        if vuln_pkgs > 0 {
            out.push(issue(
                format!("{shown}: {vuln_pkgs} locked package version(s) with known vulnerabilities"),
                Severity::Low,
                "vulnerable-packages-locked",
                "Run the ecosystem's audit tool for details (cargo audit, npm audit, pip-audit) and upgrade the affected packages.",
            ));
        }
    }
    out
}

// ---------- GitHub Actions ----------

fn is_workflow(p: &Path, n: &str) -> bool {
    (n.ends_with(".yml") || n.ends_with(".yaml"))
        && p.parent().is_some_and(|d| d.ends_with(".github/workflows"))
}

/// Text checks on one workflow file: (rule, severity, detail).
pub fn scan_workflow(text: &str) -> Vec<(&'static str, Severity, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    // Shell (run:) and JavaScript (github-script script:) bodies, where an interpolated value becomes code.
    // A value assigned to an env: variable is the safe pattern and is not flagged.
    let mut code_indent: Option<usize> = None;
    for l in text.lines() {
        let indent = l.len() - l.trim_start().len();
        let t = l.trim().trim_start_matches("- ").trim();
        if let Some(ci) = code_indent {
            if !t.is_empty() && indent <= ci {
                code_indent = None;
            }
        }
        let starts_code = t.starts_with("run:") || t.starts_with("script:");
        if starts_code {
            let after = t.split_once(':').map(|x| x.1.trim()).unwrap_or("");
            if after.starts_with('|') || after.starts_with('>') || after.is_empty() {
                code_indent = Some(indent);
            }
        }
        let in_code = starts_code || code_indent.is_some_and(|ci| indent > ci);
        if let Some(spec) = t
            .strip_prefix("uses:")
            .map(|s| s.trim().trim_matches(['"', '\'']))
        {
            if spec.starts_with("./") || spec.starts_with("docker://") {
                continue;
            }
            let spec = spec.split_whitespace().next().unwrap_or(spec);
            let (repo, r#ref) = spec.split_once('@').unwrap_or((spec, ""));
            let owner = repo.split('/').next().unwrap_or("");
            let sha = r#ref.len() == 40 && r#ref.chars().all(|c| c.is_ascii_hexdigit());
            if !sha && !matches!(owner, "actions" | "github") && seen.insert(spec.to_string()) {
                out.push((
                    "action-not-pinned",
                    Severity::Medium,
                    format!("third-party action {spec} is not pinned to a commit"),
                ));
            }
        }
        let lower = t.to_lowercase();
        for field in [
            "github.event.issue.title",
            "github.event.issue.body",
            "github.event.pull_request.title",
            "github.event.pull_request.body",
            "github.event.comment.body",
            "github.event.review.body",
            "github.head_ref",
            "github.event.pull_request.head.ref",
            "github.event.head_commit.message",
        ] {
            let used = in_code
                && (lower.contains(&format!("${{{{ {field}"))
                    || lower.contains(&format!("${{{{{field}")));
            if used && seen.insert(format!("inj:{field}")) {
                out.push((
                    "expression-injection",
                    Severity::High,
                    format!("attacker-controlled `{field}` interpolated into the workflow"),
                ));
            }
        }
    }
    let lower = text.to_lowercase();
    if lower.contains("pull_request_target") && lower.contains("github.event.pull_request.head") {
        out.push((
            "pwn-request",
            Severity::High,
            "pull_request_target checks out or uses the PR's head code".into(),
        ));
    }
    if lower.contains("permissions: write-all") {
        out.push((
            "workflow-write-all",
            Severity::Medium,
            "token granted write-all permissions".into(),
        ));
    }
    out
}

pub fn check_workflows(dirs: &[PathBuf]) -> Vec<Issue> {
    let mut files = Vec::new();
    for d in dirs {
        walk(d, 0, &mut files, is_workflow);
    }
    let mut out = Vec::new();
    for f in files {
        let Ok(t) = std::fs::read_to_string(&f) else {
            continue;
        };
        let shown = f.display().to_string();
        for (rule, sev, detail) in scan_workflow(&t) {
            let advice: &'static str = match rule {
                "action-not-pinned" => "A tag can be moved to malicious code at any time; that is how the tj-actions/changed-files compromise leaked CI secrets from thousands of repositories. Pin to a full commit SHA (keep the tag in a comment) and update with Dependabot/Renovate.",
                "expression-injection" => "Text from an issue, PR or commit is pasted into the script before it runs, so anyone who can open a PR or issue can run commands in your CI with its secrets. Pass the value through an env: variable and quote it in the shell.",
                "pwn-request" => "pull_request_target runs with secrets and a write token; running the PR's own code there hands both to any outside contributor. Use pull_request for untrusted code, or never check out the head ref in this trigger.",
                _ => "Give the workflow token only the permissions it needs (permissions: contents: read, plus specific writes).",
            };
            out.push(issue(format!("{shown}: {detail}"), sev, rule, advice));
        }
    }
    out
}

pub fn scan(home: &Path, dirs: &[PathBuf], online: bool) -> Vec<Issue> {
    let mut v = check_credential_files(home);
    v.extend(check_ssh_keys(home));
    v.extend(check_npm_scripts(home));
    v.extend(check_workflows(dirs));
    v.extend(check_lockfiles(dirs, online));
    v.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.line.cmp(&b.line)));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_rules() {
        let wf = r#"
on: pull_request_target
permissions: write-all
jobs:
  t:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: tj-actions/changed-files@v45
      - uses: some/action@0123456789abcdef0123456789abcdef01234567
      - uses: other/action@0123456789abcdef0123456789abcdef01234567 # v1.2.3
      - run: echo "${{ github.event.issue.title }}"
      - name: safe
        env:
          BODY: ${{ github.event.issue.body }}
        run: |
          echo "$BODY"
      - uses: actions/github-script@v7
        with:
          script: |
            const t = "${{ github.event.pull_request.title }}";
"#;
        let r: Vec<_> = scan_workflow(wf).into_iter().map(|x| x.0).collect();
        assert_eq!(
            r.iter().filter(|x| **x == "action-not-pinned").count(),
            1,
            "{r:?}"
        );
        assert_eq!(
            r.iter().filter(|x| **x == "expression-injection").count(),
            2,
            "{r:?}"
        );
        assert!(r.contains(&"pwn-request"));
        assert!(r.contains(&"workflow-write-all"));
        let clean = "on: push\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n";
        assert!(scan_workflow(clean).is_empty());
    }

    #[test]
    fn lockfile_parsers() {
        let pl = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/left-pad":{"version":"1.3.0"},"node_modules/@s/x/node_modules/y":{"version":"2.0.0"}}}"#;
        let d = parse_package_lock(pl);
        assert!(d.contains(&Dep {
            ecosystem: "npm",
            name: "left-pad".into(),
            version: "1.3.0".into()
        }));
        assert!(d.contains(&Dep {
            ecosystem: "npm",
            name: "y".into(),
            version: "2.0.0".into()
        }));
        let cl = "version = 3\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\n";
        assert_eq!(
            parse_cargo_lock(cl),
            vec![Dep {
                ecosystem: "crates.io",
                name: "serde".into(),
                version: "1.0.0".into()
            }]
        );
        let rq = "requests==2.31.0  # http\nnumpy>=1.0\nuvicorn[standard]==0.30.0; python_version>'3.8'\n";
        let r = parse_requirements(rq);
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].name, "uvicorn");
    }

    #[test]
    fn credential_files_reported_without_values() {
        let dir = std::env::temp_dir().join(format!("fd-cred-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".aws")).unwrap();
        let p = dir.join(".aws/credentials");
        std::fs::write(
            &p,
            "[default]\naws_access_key_id=AKIAEXAMPLE\naws_secret_access_key=SECRETVALUE123\n",
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let issues = check_credential_files(&dir);
        assert!(issues.iter().any(|i| i.rule == "credential-file-readable"));
        assert!(issues.iter().any(|i| i.rule == "credential-file-plaintext"));
        assert!(issues.iter().all(|i| !i.line.contains("SECRETVALUE")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
