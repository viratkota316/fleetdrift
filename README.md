# fleetdrift

Read-only security drift detection for a small fleet of machines: a few Linux servers, Macs and Windows PCs (with or
without WSL), reached over plain SSH from one admin machine. No agent to install, nothing written on the hosts.

Each run takes a snapshot of every host's security posture, compares it with a baseline you accepted earlier, and
reports every line that appeared or disappeared:

```
[HIGH] NEW web1: authorized_keys 3 9f2c41aa07d3e1b2
[HIGH] GONE office-pc: firewall Public=True
[medium] NEW web1: listen 0.0.0.0:22 0.0.0.0:8080
[low] NEW web1: cron-lines 7
```

It is built for the gap between "nothing" and a full EDR/SIEM: a two-person company, a home lab, a small office or
research setup. The attacks that hit these setups (stolen SSH keys, a remote-control tool installed by a scammer, a
firewall switched off, a new admin account, a secrets file left world-readable) all leave exactly this kind of trace.

## What it checks

| Platform | Probes |
|---|---|
| Linux / WSL | listening ports, `authorized_keys` (count + hash), sshd password/root/keyboard-interactive login, firewall summary, admin (sudo/wheel) members, NOPASSWD sudo rules, users with a shell, encrypted volumes, remote-control tools, crontab size, failed-login bursts, memory and disk pressure |
| macOS | listening ports, application firewall, FileVault, Remote Login, Screen Sharing, admin group, remote-control tools, `authorized_keys`, LaunchAgents |
| Windows | firewall profiles, listening ports, remote-control tools running (AnyDesk, TeamViewer, VNC, ...), RDP, default sshd rule, Administrators group, Defender, BitLocker, `administrators_authorized_keys` |
| All (optional) | secret files readable by group/others, canary (decoy) key count, your own extra commands |

`fleetdrift --explain` prints what each finding means and how to investigate it. Findings are ranked HIGH / medium / low.

Every probe is deliberately cheap: no package-manager queries, no large file reads. It runs fine against a 1 GB VM.

## Use

```sh
cargo install --path .
mkdir -p ~/.config/fleetdrift && cp examples/config.toml ~/.config/fleetdrift/config.toml   # then edit
fleetdrift --show        # look at the current state of every host
fleetdrift --accept      # store it as the baseline once you are happy with it
fleetdrift               # compare; exit 1 if anything changed or a probe failed
fleetdrift --explain     # same, with an explanation under each finding
fleetdrift --audit       # is anything risky right now? built-in rules, no baseline needed
fleetdrift --audit --report posture.md   # a Markdown report you can hand to whoever owns the machines
fleetdrift --audit --json                # machine-readable, for scripts and dashboards
```

## Two questions, two modes

- **Drift** (default): *what changed since we last looked?* Every new or vanished fact is a finding.
- **Posture** (`--audit`): *is this risky on its own?* Rules flag password SSH login, root login, a firewall
  that is off, unencrypted disks, Defender off, remote-control tools running, readable secret files, RDP open,
  Windows' allow-anyone SSH rule, a slow macOS screen lock, SSH brute-force bursts and more, each with a
  plain-language fix. It works on the very first run, before you have a baseline.

Run it from cron or launchd (every few hours is plenty). `[notify] command` runs once per distinct set of findings,
so a scheduled rerun does not repeat the same alert. After you have reviewed and accepted a change, run `--accept`.

Probes run over your normal ssh configuration, so aliases, keys, ports, jump hosts and hardware-backed keys all work.
Use a dedicated key, and pin it with `from="..."` in each host's `authorized_keys`.

## AI coding-agent posture

`fleetdrift --agents [--online] [DIR...]` checks the machine it runs on for the newest intrusion route: the
coding agents themselves. Claude Code, Codex, Cursor, Gemini CLI, VS Code and Claude Desktop start MCP servers
with your full rights, run hooks on every prompt, and follow instruction files committed to repositories.

- **MCP servers** from every agent's config: package launches (`npx`, `bunx`, `pnpm dlx`, `uvx`, `pipx run`)
  that are not pinned to an exact version; with `--online`, packages that **do not exist** in their registry (an
  open slot for whoever registers the name); remote servers over plain http; credentials stored in plain text
  (reported by variable name only, never the value).
- **Permission bypass** set as the default, and auto-enabling of MCP servers declared by any project.
- **Repositories under DIR:** project hooks in `.claude/settings.json`, servers in `.mcp.json`, and instruction
  files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, Cursor rules, Copilot instructions) checked for
  invisible Unicode tag characters ("ASCII smuggling"), zero-width and bidirectional controls, known injection
  phrases, pipe-to-shell installs and long encoded blobs.

## Developer-machine posture

`fleetdrift --devbox [--online] [DIR...]` looks where the current wave of breaches starts: developer laptops and
CI. Supply-chain worms read token files and replay them; they spread through package install scripts; CI
pipelines leak secrets through mutable actions and injected expressions.

- **Token files** stored in plain text or readable by others: AWS, Google Cloud, Azure, Kubernetes, Docker,
  npm, PyPI, crates.io, GitHub CLI, git credentials, `.netrc`, Terraform (path and kind only, never the value).
- **SSH private keys without a passphrase.**
- **npm install scripts** left on (`ignore-scripts` not set).
- **Lockfiles** under DIR (`package-lock.json`, `Cargo.lock`, `requirements.txt`) checked against OSV with
  `--online`: known-**malicious** releases (OSV `MAL-` advisories) are HIGH; known-vulnerable versions are summarised.
- **GitHub Actions** workflows under DIR: third-party actions not pinned to a commit, attacker-controlled
  expressions interpolated into `run:` or `github-script` bodies (values passed through `env:` are not flagged),
  `pull_request_target` workflows that use the PR's head code, and `write-all` tokens.

## Post-quantum readiness

> No install needed for a single website: the free web check at https://www.vbottechnologies.com/check tests one
> public domain's key exchange, and https://www.vbottechnologies.com/pq-tracker benchmarks 2,200+ Indian organisations.

`fleetdrift --crypto [--cbom FILE] HOST[:PORT]...` answers the two quantum questions separately:

- **Key exchange (confidentiality, urgent):** does the endpoint negotiate hybrid **X25519MLKEM768**? If not,
  traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later").
  This is fixable today with a current TLS stack.
- **Signatures and certificates (authentication, later):** RSA/ECDSA certificates could be forged by a future
  quantum computer, but only after it exists. Public CAs do not issue ML-DSA certificates yet, so this is
  reported, not alarmed on.

It also reports TLS 1.2 endpoints (post-quantum key exchange exists only in TLS 1.3), weak RSA keys, this
machine's SSH client post-quantum support and its key types, and with `--cbom` writes a **CycloneDX 1.6
cryptographic bill of materials** — the inventory format post-quantum migration programmes ask for. Needs
OpenSSL 3.5+ for the ML-KEM handshake (set `FLEETDRIFT_OPENSSL` if it is not on the usual paths).

```
endpoint                 tls  key exchange     certificate  quantum-safe key exchange?
cloudflare.com           1.3  X25519MLKEM768   ECDSA 256    YES
github.com               1.3  X25519           ECDSA 256    no
```

`--report FILE` writes a client-ready Markdown assessment (see `docs/sample-pq-readiness.md`); `--no-local`
leaves this machine's SSH details out of anything you share. Put endpoints in the config as
`tls_targets = ["api.example.com", "vpn.example.com:8443"]` and every scheduled run tracks them like a host:
a downgrade from post-quantum, a new certificate key type or a new issuing CA becomes a HIGH finding.

For servers in the fleet config, Linux hosts also report the first post-quantum key exchange sshd offers (`mlkem768x25519`, `sntrup761x25519`) and
the host key types it presents. `--audit` flags servers with no post-quantum key exchange ("harvest now, decrypt
later") and leftover RSA host keys.

## Canary keys

Put a decoy private key somewhere an intruder would look (`~/.ssh/`), and add its public key to a server's
`authorized_keys` with a forced command that raises an alarm and nothing else:

```
restrict,command="/usr/local/bin/alert 'decoy key used from $SSH_CLIENT'; exit 1" ssh-ed25519 AAAA... canary-laptop
```

Nothing legitimate ever uses that key, so any use means someone is going through your SSH files. Set
`canary_marker = "canary-"` on that host and fleetdrift also reports if the tripwire entry is removed.

fleetdrift writes the entry for you, refusing any alert command or key that could inject shell:

```sh
ssh-keygen -t ed25519 -N "" -C "admin@db1" -f ~/.ssh/db1_admin_ed25519     # the decoy; leave it where an intruder looks
fleetdrift --canary-line ~/.ssh/db1_admin_ed25519.pub /usr/local/bin/alert laptop  # append the output to the server's authorized_keys
```

## Threat model: what this is and is not

- It detects **drift**: a change from a state you reviewed. It does not judge whether the baseline itself is safe.
- It does not prevent anything. It tells you something changed, typically within one run interval.
- An attacker with root on a host can make that host's probe lie. fleetdrift raises the cost of staying hidden; it
  is not tamper-proof. A probe that suddenly fails is itself reported as HIGH.
- The admin machine that runs fleetdrift holds SSH access to every host. Protect it accordingly: disk encryption,
  hardware-backed SSH keys if you can, `from=` pinning on the hosts.
- It reads only small, non-secret facts (counts, hashes, settings). It never copies secret file contents.

## Licence

MIT OR Apache-2.0.
