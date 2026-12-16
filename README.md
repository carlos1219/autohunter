<div align="center">

# AutoHunter

**Rules-aware bug bounty automation.**
Continuous recon, n-day matching, mobile analysis and client audits —
where *every* packet is gated by the target program's own rules.

[![CI](https://github.com/carlos1219/autohunter/actions/workflows/ci.yml/badge.svg)](https://github.com/carlos1219/autohunter/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/tests-278%20passing-brightgreen)
![Lint](https://img.shields.io/badge/lint-ruff-D7FF64)
![License](https://img.shields.io/badge/license-MIT-blue)
![LLM](https://img.shields.io/badge/LLM-Claude-D97757)

<img src="docs/img/demo.gif" alt="AutoHunter control panel (demo data)" width="900">

</div>

---

> **TL;DR for reviewers** — ~15k lines of Python, 278 tests, CI (ruff + pytest), a hardened local web UI
> (127.0.0.1 only, session token, Host/Origin checks) and a design where *deterministic code enforces
> what an LLM interpreted*. Demo with fictitious data: `python demo/seed_demo.py`, or Docker below.

## Why

Most bug bounty automation is a loop of `subfinder | httpx | nuclei` pointed at a scope list.
That gets researchers banned: many programs forbid scanners outright, others cap requests per
second, require a custom `User-Agent`, exclude login-protected areas in free-text, or don't pay for
CVEs younger than 30 days.

**AutoHunter treats the program's rules as the source of truth.** An LLM (Claude) reads each
program's rules *once* and writes a machine-readable policy; deterministic code enforces it on every
request. When in doubt, it falls back to passive.

| Layer | What it can do |
|---|---|
| Local regex over the rules | Only **forbid** things and pick up obvious mandatory headers. Never enables anything. |
| Policy written by Claude (`source=claude`) | The **only** thing that can enable HTTP probing or active scanning. |
| Ambiguity | `forbidden` / `unknown` → passive only. |

## Highlights

- 🛰️ **Program watcher** — diffs YesWeHack's public API (plus HackerOne / Intigriti adapters and
  manual platforms) and reacts to new programs or changed scope/rules within one cycle.
- 🧭 **Scope engine** — wildcard specificity, free-text out-of-scope, per-program rate limits and
  mandatory headers; `Scope.allows()` sits in front of every target, with its own test suite.
- 🔎 **Recon pipeline** — subfinder → dnsx → httpx fingerprinting, passive Wayback/CommonCrawl/OTX
  mining, archived-JS analysis, and nuclei *only* when the policy says `allowed`/`limited`.
- 🧬 **n-day engine** — a live technology inventory of every in-scope host; new nuclei templates and
  CISA KEV entries are matched daily ("who runs Grafana 10.2 across all my programs?"), with
  per-program embargo windows.
- 📱 **Mobile** — downloads in-scope Android apps from Google Play (apkeep, own account only) and
  runs static analysis with jadx: endpoints, secrets, Firebase, exported components, WebView bridges.
- 🧹 **False-positive reduction** — automatic re-verification, noise learned per template, library
  code filtering and a score (severity × exploitability × bounty × freshness − noise).
- 🏢 **Client audits** — for your own customers: a signed authorization letter (self-hosted
  DocuSeal), validity windows enforced on every run, an active audit profile (katana, nuclei DAST,
  ffuf, naabu) and a **PDF pentest report** generated from the evidence.
- 🛡️ **Egress guard** — every tool's outbound traffic goes through a local proxy that only lets
  in-scope hosts through and logs each connection.
- 🖥️ **Control panel** — a zero-dependency local web UI with live scan progress, scan history,
  job queue, triage workflow and per-program dossiers.
- 💸 **Token-frugal LLM use** — the pipeline itself never calls an LLM. Claude only sees small
  digests (≈20 relevant sentences of rules, ≤7k-char triage queues), on a schedule.

## Architecture

```mermaid
flowchart LR
    subgraph Platforms
      YWH[YesWeHack API]
      H1[HackerOne API]
      INT[Intigriti API]
      MAN[Manual programs<br/>& own clients]
    end
    YWH & H1 & INT & MAN --> W[watch<br/>diff in SQLite]
    W -->|rules| Q[(LLM queue)]
    Q --> C{{Claude<br/>scheduled task}}
    C -->|policy.json| P[Policy gate<br/>+ Scope.allows]
    W --> R[recon<br/>subfinder · dnsx · httpx]
    R --> P
    P -->|passive / probe| PV[passive mining<br/>Wayback · JS · OTX]
    P -->|allowed / limited| A[active<br/>nuclei · katana · ffuf]
    P --> M[mobile<br/>apkeep · jadx]
    P --> N[n-day<br/>KEV · new templates]
    A & PV & M & N --> E[[egress proxy<br/>scope-checked]]
    E --> F[(findings · inventory<br/>SQLite)]
    F --> V[re-verify · FP scoring]
    V -->|triage digest| Q
    F --> UI[Control panel]
    F --> RP[PDF report]
```

More detail and the reasoning behind each decision: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Screenshots

| Platforms home | Findings triage |
|---|---|
| <img src="docs/img/home.png" width="440"> | <img src="docs/img/findings.png" width="440"> |
| **Program page (live)** | **Inventory · "who runs X?" · replicate a CVE** |
| <img src="docs/img/program.png" width="440"> | <img src="docs/img/inventory.png" width="440"> |

**Client report** — generated from the evidence, following a fixed pentest template
([sample PDF](docs/sample-report.pdf)):

<img src="docs/img/report-1.png" width="380"> <img src="docs/img/report-2.png" width="380">

> All screenshots use the built-in demo dataset: fictitious companies on `.example` domains.

## Try it in 30 seconds (no scanning)

```bash
pip install -r requirements.txt
python demo/seed_demo.py                 # fictitious programs, findings and a client
```

```powershell
$env:AH_HOME="demo\home"; python dashboard.py 8765
```

Open <http://127.0.0.1:8765>. The demo never sends a packet anywhere.

Or with Docker (published on loopback only):

```bash
docker build -t autohunter-demo . && docker run --rm -p 127.0.0.1:8765:8765 autohunter-demo
```

## Real setup

AutoHunter runs on Windows 11 with the security tooling inside WSL (Ubuntu).

```bash
wsl bash install_wsl_tools.sh            # subfinder, dnsx, httpx, nuclei, katana, ffuf, naabu, apkeep…
pip install -r requirements.txt
cp config.example.yaml config.yaml       # platform handle, Telegram, auditor name…
python hunter.py baseline                # register current programs without scanning any
powershell -ExecutionPolicy Bypass -File register_task.ps1   # every 2 h
```

Then schedule a Claude task with [CLAUDE_TASK.md](CLAUDE_TASK.md) (rules → policy, triage).
Full usage guide: [docs/USAGE.md](docs/USAGE.md) (en español: [docs/GUIA.md](docs/GUIA.md)).

### CLI cheatsheet

```text
python hunter.py run [auto|pf:<platform>|<slug>]   one round, optionally scoped
python hunter.py who-runs grafana                  every in-scope host running it
python hunter.py replicate CVE-2021-40438          affected programs, KEV, template, allowed?
python hunter.py rules-digest 10                   compact rules for the LLM
python hunter.py finding-status 12,13 descartado "reason"
```

## Engineering decisions worth a look

- **LLM proposes, code disposes.** Claude never executes anything: it writes a JSON policy that a
  small, tested gate (`ah/policy.py`, `ah/scope.py`) enforces. A failed or ambiguous read degrades to passive.
- **Fail closed everywhere.** Unknown platform, expired client letter, 429/WAF challenge, missing
  header → the run stops instead of continuing.
- **Egress guard.** Even if a tool misbehaves, a local proxy refuses out-of-scope hosts (`ah/egress.py`).
- **Tests target the dangerous parts first**: scope matching, policy parsing, CSRF/DNS-rebinding on
  the panel, client authorization windows, report generation.
- **Cheap by design**: the pipeline is plain Python + Go tools; the LLM sees compact digests only.

## Safety by design

- Nothing active without a policy derived from the program's rules; doubt → passive.
- nuclei always excludes `dos, fuzz, intrusive, bruteforce, default-login` plus per-program tags.
- Per-program `max_rps` (global ceiling 5) with a **canary**: a 429 or WAF challenge stops the run.
- Client work requires a signed letter *and* a valid date window, checked on every use.
- The panel binds to `127.0.0.1`, uses a per-session token and checks Host/Origin
  (CSRF and DNS-rebinding safe) — covered by tests.
- Reports are **never** submitted automatically: a human validates and submits.
- `data/` and `config.yaml` never leave the machine.

## Project layout

```text
ah/            pipeline modules (scope, policy, stages, passive, nday, mobile, verify, report…)
ah/scans/      extra scans: CDN bypass, API discovery, client active audit
dashboard/     single-file control panel (vanilla JS)
demo/          fictitious dataset for screenshots and demos
tests/         pytest suite (scope, policy, panel security, reports, signing…)
docs/          architecture, roadmap, Spanish usage guide
```

## Tech

Python 3.11 · SQLite · reportlab · requests · Go security tooling (ProjectDiscovery suite, ffuf)
· jadx / apkeep · DocuSeal · Claude for rule reading and triage · GitHub Actions (ruff + pytest).

## Built with an AI pair

Development followed a strict loop with Claude Code as a pair programmer: one `feat/*` branch per
improvement → PR to `dev` → CI → `main`. The rules Claude follows in this repo are in
[CLAUDE.md](CLAUDE.md); the scheduled task it runs is in [CLAUDE_TASK.md](CLAUDE_TASK.md).

## Contributing & security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Disclaimer

For authorized security testing only: public bug bounty programs within their published rules, or
systems whose owner has given written permission. You are responsible for how you use it.

## Author

**Carlos León Arjona** — security researcher & pentester · [GitHub](https://github.com/carlos1219)

Licensed under the [MIT License](LICENSE).
