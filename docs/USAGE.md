# AutoHunter — usage guide

> Versión en español: [GUIA.md](GUIA.md).

AutoHunter watches bug bounty platforms and, when a program appears (or its scope/rules change),
runs the pipeline **within that program's rules**. Claude only works on small digests, so LLM cost
stays low.

```
Windows Task Scheduler (every 2 h, no LLM, zero cost)
  watch ── platform APIs → diff in SQLite → Telegram "🆕 program"
    │      rules heuristic (can only FORBID) + rules queued for Claude
  recon ── subfinder (passive) → scope/OOS filter → dnsx → httpx -td (versions/technology)
  mobile ─ in-scope Android apps (Google Play via apkeep, or an APK you drop in
           data/programs/<slug>/apk/) → jadx (static only) → endpoints, secrets, Firebase, manifest
  repos ── in-scope GitHub repos → osv-scanner (vulnerable deps) + gitleaks
  active ─ nuclei (no dos/fuzz/intrusive/bruteforce; program rate limit and headers)
           ⚠ ONLY if Claude has read the rules and they say allowed/limited
  nday ─── daily: nuclei -ut and ONLY the new templates against the allowed inventory
           + new CISA KEV entries × technologies detected across all programs
  triage ─ medium+ findings → data/llm_queue/triage_*.md (≤7k characters)

Claude scheduled task (CLAUDE_TASK.md)
  rules_*.json  → data/programs/<slug>/policy.json  (unlocks active scanning)
  triage_*.md   → drops false positives, verifies ≤5 by hand, Telegram for the good ones
```

## Control panel

Double-click `AutoHunter.vbs` → starts the hidden server if needed and opens the panel in a Chrome
app window. By hand: `python dashboard.py` → <http://127.0.0.1:8765> (local only).

You get the live pipeline, programs with their policy and scope, findings with a triage workflow,
the "who runs X?" inventory, Claude's queue and the activity log.

Panel actions: **Run round**, **+ Enroll** (Programs → All), **Pause/Resume** a program,
**Prepare hunt** (manual plan written by Claude) and **Settings** (Telegram, MobSF, Google Play,
DocuSeal). Every action needs a session token embedded in the page and a local Host/Origin.

### Company dossier

Program page → **⬇ Dossier** (everything) or **⬇ What's new** (only what changed since the last
download), or `python hunter.py export <slug> [--novedades]`. Also saved in `data/exports/`.

### Own clients

**My companies** tab: add a client with its scope, contact and validity dates. AutoHunter generates
an authorization letter (PDF), sends it for signature through a self-hosted DocuSeal and only allows
probing once the signed document is stored *and* today's date is inside the window. Active audits
use katana, nuclei DAST, ffuf and naabu at the agreed rate; **Generate report** produces a PDF
following a fixed pentest template.

### Telegram

Settings → paste the @BotFather token, send `/start` to the bot and press Connect.
Commands: `/estado`, `/hallazgos`, `/quien <technology>`, `/ronda`, `/ayuda`. The bot only answers
your chat; pipeline alerts always arrive.

## Replicating n-days / open-source bugs

```
python hunter.py replicate CVE-2021-40438
```

tells which programs run the affected product **in the vulnerable range** (NVD), whether it's in
KEV, whether a nuclei template exists and whether the program allows checking it (also from
Inventory → Replicate CVE). Daily, detected versions are matched against NVD (DoS excluded) and
retire.js reviews archived JavaScript.

When a bug drops in an open-source project:

```
python hunter.py who-runs grafana
```

lists every in-scope host, across all enrolled programs, running it (with the version when httpx
detects it). To build inventory for programs that already existed: `python hunter.py enroll <slug>`.

## Setup

1. `config.yaml` (from `config.example.yaml`): platform handle, Telegram, auditor name, optional
   MobSF and DocuSeal.
2. `python hunter.py baseline` — registers the current programs without scanning any.
3. `powershell -ExecutionPolicy Bypass -File register_task.ps1`
4. A Claude scheduled task every 4 h with the contents of `CLAUDE_TASK.md`.

## Development

Same checks GitHub Actions runs on every PR:

```
pip install -r requirements-dev.txt
ruff check . && pytest
```

Branch per change (`feat/<x>`) → PR to `dev` → CI → `main`. `run_dev_panel.cmd` serves a branch's
panel on port 8766.

## Deliberate limits

- Nothing active without a policy written from the rules; when in doubt → passive.
- No brute force, DoS, intrusive fuzzing, or testing outside scope/OOS.
- Never submits reports: a human validates and reports.
- Scopes with a path (`host/app/*`) or unusual `other` types go to manual review, not scanning.
