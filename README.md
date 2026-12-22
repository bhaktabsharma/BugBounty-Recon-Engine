<div align="center">

# 🛰️ Bug Bounty Recon Engine

**A 10-phase Bash reconnaissance pipeline for bug bounty & authorized pentesting**

Subdomain enumeration → HTTP probing → port scanning → URL/JS collection → fuzzing → parameter discovery → CI/CD exposure → Nuclei sweep → subdomain takeover checks — all in one script, with resumable checkpoints.

[![Shell](https://img.shields.io/badge/Shell-Bash%203.2%2B-4EAA25?logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-blue)](#-requirements)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](#-license)
[![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#-contributing)
[![Maintained](https://img.shields.io/badge/Maintained-yes-success.svg)](#)

<img src="docs/screenshot-banner.png" alt="Bug Bounty Recon Engine startup banner" width="740">

</div>

---

## ⚠️ Legal Notice

> **Only run this tool against targets you are explicitly authorized to test** — your own infrastructure, or a target covered by a bug bounty / pentest scope agreement. Unauthorized scanning may be illegal in your jurisdiction. The author accepts no liability for misuse. See [License & Disclaimer](#-license).

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Screenshot](#-screenshot)
- [Features](#-features)
- [The Pipeline](#-the-pipeline)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Usage](#-usage)
- [Target Formats](#-target-formats)
- [Authenticated Scanning](#-authenticated-scanning)
- [Optional AI Triage](#-optional-ai-triage)
- [Environment Variables](#-environment-variables)
- [Output Structure](#-output-structure)
- [Resume & Checkpoints](#-resume--checkpoints)
- [Companion Scripts](#-companion-scripts-not-included)
- [Tests](#-tests)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🔭 Overview

**Bug Bounty Recon Engine** (`recon_engine.sh`) automates the repetitive first mile of a bug bounty engagement: turning a single domain (or a list of them) into a structured, deduplicated attack-surface map — subdomains, live hosts, open ports, crawled URLs, JS-extracted endpoints, fuzzed directories, parameters, and preliminary vulnerability findings.

It's built as a single self-contained Bash script that wraps well-known industry tools (`subfinder`, `httpx`, `nmap`, `katana`, `ffuf`, `gf`, `nuclei`, etc.) into one coherent, checkpointed workflow — so a scan can be safely killed and resumed without redoing work that already finished.

---

## 📸 Screenshot

A `--quick` scan of a single target. Missing optional tools are skipped with a warning instead of aborting the run, and every phase that finishes saves a checkpoint:

```bash
./recon_engine.sh example.com --quick
```

<img src="docs/screenshot.png" alt="Bug Bounty Recon Engine running a quick scan, showing the banner, each phase, and the run summary" width="740">

---

## ✨ Features

- 🔗 **10 recon phases + optional AI phase** — from passive subdomain enum to Nuclei triage and a final AI report when requested
- 💾 **Resumable checkpoints** — every phase is checkpointed; `--resume` skips what's already done
- 🗂️ **Multi-target support** — single domain, single IP, CIDR range, or a newline-delimited target list
- 🔐 **Authenticated recon** — inject session cookies/headers into every downstream tool call (`httpx`, `katana`, `nuclei`, `ffuf`) via env vars, never logged in plaintext
- ⚡ **Quick mode** — a faster, lower-coverage pass for time-boxed recon
- 🚀 **RustScan + Nmap** — bounded fast port discovery followed by Nmap service detection; Nmap-only fallback
- 🎯 **Scope-aware outputs** — separate run folders for each target/list, with inputs and auth context checked before resume
- 🧠 **Optional AI triage** — provider-backed, redacted post-scan summaries with separate domain reports; ordinary scans work without AI keys
- 🧯 **Interrupt-safe** — `Ctrl+C` saves resume state instead of losing progress
- 🌐 **Wildcard DNS detection** — pre-checks for wildcard zones before burning time brute-forcing dead subdomains
- 🧩 **Graceful degradation** — missing optional tools (e.g. `amass`, `nmap`) are skipped with a warning, not a crash
- 🍎 **Cross-platform** — Bash 3.2+ compatible, works on stock macOS Bash and Linux
- 🎯 **Config exposure & takeover checks** — flags exposed config files and CNAME-based subdomain takeover candidates
- 🐙 **CI/CD exposure scan** — auto-detects GitHub orgs from recon data and can scan their workflow files

---

## 🧬 The Pipeline

```
 01  DISCOVER    Subdomain enumeration (subfinder, amass, DNS wildcard pre-check)
 02  PROBE       HTTP probing for live hosts (httpx)
 03  ENUMERATE   Fast port discovery (rustscan when present) + Nmap service/version scan
 04  CRAWL       URL collection (gau, katana)
 05  ANALYZE     JS endpoint extraction
 06  DETECT      Directory fuzzing (ffuf) + config file exposure check
 07  REPORT      Parameter discovery, GF pattern classification, attack-surface report
 08  CHECKPOINT  CI/CD workflow scan (auto-detected GitHub orgs)
 09  COMPLETE    Nuclei vulnerability sweep (severity-filtered)
 10             Subdomain takeover quick-check (CNAME fingerprinting)
 11  OPTIONAL    Evidence-grounded AI triage and per-domain reports (`--ai`)
```

Each phase writes its own checkpoint file, so a scan interrupted at Phase 7 resumes there — it won't re-run subdomain enumeration from scratch.

---

## 📦 Requirements

**Core:**

| Requirement | Notes |
|---|---|
| Bash | 3.2+ (works on stock macOS Bash, no upgrade needed) |
| Python 3 | Target validation and CIDR target expansion |

**External tools** — the engine detects each at runtime and **skips the phase gracefully** if a tool is missing, so nothing is strictly mandatory, but coverage drops without them:

| Tool | Used for | Phase | Install |
|---|---|---|---|
| [`subfinder`](https://github.com/projectdiscovery/subfinder) | Passive subdomain enum | 1 | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| [`amass`](https://github.com/owasp-amass/amass) | Passive/active subdomain enum | 1 | `go install github.com/owasp-amass/amass/v4/...@master` |
| `dig` | DNS/CNAME resolution, wildcard check | 1, 10 | usually preinstalled (`dnsutils`/`bind-tools`) |
| [`httpx`](https://github.com/projectdiscovery/httpx) (ProjectDiscovery) | Live host probing | 2 | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| [`nmap`](https://nmap.org/) | Port scanning | 3 | `apt install nmap` / `brew install nmap` |
| [`rustscan`](https://github.com/RustScan/RustScan) | Fast TCP port discovery; Nmap handoff | 3 | `cargo install rustscan` or see project releases |
| [`gau`](https://github.com/lc/gau) | Historical URL collection | 4 | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| [`katana`](https://github.com/projectdiscovery/katana) | Active web crawling | 4 | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| [`ffuf`](https://github.com/ffuf/ffuf) | Directory fuzzing | 6 | `go install github.com/ffuf/ffuf/v2@latest` |
| [`gf`](https://github.com/tomnomnom/gf) | Pattern-based URL classification | 7.6 | `go install github.com/tomnomnom/gf@latest` |
| [`sisakulint`](https://github.com/ultra-supara/sisakulint) | GitHub Actions workflow scanning | 8 | see project docs |
| [`nuclei`](https://github.com/projectdiscovery/nuclei) | Vulnerability template scanning | 9 | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |

> ⚠️ **Important:** on macOS, Homebrew's `httpx` is an unrelated Python package that silently rejects ProjectDiscovery's flags. The script auto-detects and prefers the real ProjectDiscovery binary from `~/go/bin` — just make sure it's installed via `go install`, not `brew install httpx`.

**Wordlist for Phase 6 (directory fuzzing)** — checked in this order:
1. `wordlists/common.txt` (repo-local)
2. `tools/wordlists/common.txt`
3. `/usr/share/seclists/Discovery/Web-Content/common.txt`
4. `/usr/share/wordlists/dirb/common.txt`

**Nuclei templates** — expected by default at `~/payloads/nuclei-templates`, overridable with `NUCLEI_TEMPLATES=/path/to/templates`.

---

## 🚀 Installation

```bash
# 1. Clone the repo
git clone https://github.com/bhaktabsharma/BugBounty-Recon-Engine.git
cd BugBounty-Recon-Engine

# 2. Make the scripts executable
chmod +x recon_engine.sh banner.sh _auth_helper.sh

# 3. Install the external tools you want (see Requirements table above)
#    At minimum: subfinder + httpx + katana get you a solid recon pass

# 4. Run it
./recon_engine.sh example.com
```

> `banner.sh` and `_auth_helper.sh` must stay in the **same directory** as `recon_engine.sh` — they're auto-sourced on startup. If either is missing, the engine still runs, just with a plain fallback banner and no auth-header injection.

---

## 🕹️ Usage

```
./recon_engine.sh <target> [options]
```

Run `./recon_engine.sh --help` any time to see this in your terminal:

```
╔══════════════════════════════════════════════════════════════════════╗
║                       HE3CHAN RECON ENGINE                          ║
║            Automated Reconnaissance & Attack-Surface Mapping        ║
╚══════════════════════════════════════════════════════════════════════╝

Usage:
    ./recon_engine.sh <target> [options]

TARGETS
    domain.com              Single domain / FQDN
    192.168.1.10            Single IP
    192.168.1.0/24          CIDR / network range
    targets.txt             Multiple domains

OPTIONS
    --quick                 Faster scan with reduced coverage
    --resume                Resume interrupted multi-domain scan
    --ai                    Add optional AI evidence triage/report phase
    -h | -help | --help     Show this help

EXAMPLES
    ./recon_engine.sh example.com
    ./recon_engine.sh example.com --quick
    ./recon_engine.sh example.com --ai
    ./recon_engine.sh targets.txt
    ./recon_engine.sh targets.txt --quick
    ./recon_engine.sh targets.txt --resume
    ./recon_engine.sh targets.txt --quick --resume
    ./recon_engine.sh targets.txt --quick --ai
    ./recon_engine.sh 192.168.1.10
    ./recon_engine.sh 192.168.1.0/24

TARGET FILE
    One authorized domain per line.
    Blank lines and # comments are ignored.

    Example:
        example.com
        example.org
        example.net

WORKFLOW
    Subdomains → HTTP → Ports → URLs → JS → Fuzzing
    → Parameters → GF → Attack Surface → GitHub
    → Nuclei → Takeover

OUTPUT
    Results are stored in the configured output directory.
    Each target is kept in a separate directory.

    Resume checkpoints are stored with the scan state.

NOTES
    • Only scan targets you are authorized to test.
    • --quick prioritizes speed over coverage.
    • --resume skips completed phases when checkpoints exist.
    • Large target lists may take considerable time.
```

### Quick examples

```bash
# Full scan of one domain
./recon_engine.sh example.com

# Fast, lower-coverage scan (fewer hosts fuzzed, tighter Nuclei severity/timeout)
./recon_engine.sh example.com --quick
./recon_engine.sh example.com --ai
./recon_engine.sh example.com --output-dir ./runs/example

# Scan a list of authorized domains, one per line
./recon_engine.sh targets.txt

# Resume an interrupted multi-domain scan
./recon_engine.sh targets.txt --resume
./recon_engine.sh targets.txt --ai

# Scan a single IP or a CIDR range (subdomain enum is skipped — scope-locked)
./recon_engine.sh 192.168.1.10
./recon_engine.sh 192.168.1.0/24
```

`--output-dir DIR` selects an explicit output folder. By default, output is stored under this repository's `recon/<target>/` directory. Quote wildcard apex input so your shell does not expand it first: `./recon_engine.sh '*.example.com'` normalizes to `example.com` for scoped enumeration.

---

## 🎯 Target Formats

| Format | Example | Behavior |
|---|---|---|
| Domain | `example.com` | Full pipeline — passive subdomain enum through Nuclei |
| IP address | `192.168.1.10` | Scope-locked, subdomain enum skipped |
| CIDR range | `192.168.1.0/24` | Expanded to individual hosts (max 254), scope-locked |
| Target file | `targets.txt` | Each line treated as an apex domain, enumerated independently, results merged |

---

## 🔐 Authenticated Scanning

For targets that require a logged-in session, export headers **before** running the script — they're threaded through `httpx`, `katana`, `ffuf`, and `nuclei` automatically via `_auth_helper.sh`:

```bash
export BBHUNT_AUTH_HEADERS="Cookie: session=abc123
Authorization: Bearer eyJhbGciOi..."

./recon_engine.sh app.example.com
```

- Headers are newline-separated `Name: value` pairs; blank lines and `#`-comments are ignored.
- A stable `session_id` is auto-derived (SHA-256, first 12 hex chars) for logging — **raw header values are never printed**, only the session hash and header count.
- Leave `BBHUNT_AUTH_HEADERS` unset for anonymous/unauthenticated recon (the default).

---

## 🧠 Optional AI Triage

AI is **off by default**. Existing recon phases run without an AI provider or key. Add `--ai` to run Phase 11 after recon; it analyzes saved evidence and writes per-domain JSON and Markdown reports. This phase does not perform active scanning.

Choose one provider and set its key plus a model ID supported by your account. Keep the key in your shell environment, not in the project or command line:

```bash
# OpenRouter
read -s OPENROUTER_API_KEY
export OPENROUTER_API_KEY AI_PROVIDER=openrouter AI_MODEL='your-provider-model-id'
./recon_engine.sh targets.txt --ai

# Or Gemini
read -s GEMINI_API_KEY
export GEMINI_API_KEY AI_PROVIDER=gemini AI_MODEL='your-gemini-model-id'
./recon_engine.sh targets.txt --ai
```

If `AI_PROVIDER` is omitted, the engine selects OpenRouter when its key is set, otherwise Gemini when its key is set. `AI_MODEL` is required so you choose a model available to your account. OpenRouter uses its chat completions API and Gemini uses `generateContent`; both support JSON responses ([OpenRouter API](https://openrouter.ai/docs/quickstart), [Gemini API](https://ai.google.dev/gemini-api/docs/get-started)).

The AI phase sends bounded summaries of hostnames, ports, URLs/endpoints, and selected Nuclei template metadata. It strips URL query values and redacts common token/secret patterns. It does not send auth headers or raw Nuclei finding lines. Review the provider and model's current data-retention terms before sending any program data; some bounty programs prohibit external processing. AI output is advisory, evidence-linked, and unverified.

Reports are written under `ai/report.json` and `ai/domains/<domain>.json` / `.md`. Re-running the same evidence with the same provider/model reuses the saved report. If the API call fails, regular recon output remains available and the command exits with status 2; rerun with `--resume --ai` to retry.

## ⚙️ Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `RECON_OUT_DIR` | `<repo>/recon/<target>` | Override where results are written |
| `BB_THREADS` | `50` | Thread count passed to `ffuf` |
| `BB_RATE_LIMIT` | `150` | Requests/sec passed to `ffuf` |
| `RUSTSCAN_PORT_RANGE` | `1-65535` | TCP port range RustScan checks before Nmap service detection |
| `RUSTSCAN_TIMEOUT` | `180` | Per-host RustScan/Nmap timeout in seconds |
| `RUSTSCAN_ULIMIT` | `5000` | RustScan descriptor limit |
| `NMAP_TIMEOUT` | `180` | Nmap-only fallback timeout in seconds |
| `AI_PROVIDER` | inferred from available key | `openrouter` or `gemini`, used only with `--ai` |
| `AI_MODEL` | *(required with `--ai`)* | Provider model ID |
| `OPENROUTER_API_KEY` | *(unset)* | OpenRouter key; only read with `--ai` and OpenRouter selected |
| `GEMINI_API_KEY` | *(unset)* | Gemini key; only read with `--ai` and Gemini selected |
| `AI_MAX_INPUT_BYTES` | `100000` | Maximum redacted evidence payload sent to the model |
| `AI_TIMEOUT_SECONDS` | `75` | AI request timeout |
| `NUCLEI_TEMPLATES` | `~/payloads/nuclei-templates` | Path to Nuclei template directory |
| `NUC_RATE_LIMIT` | `300` | Nuclei requests/sec |
| `NUC_CONCURRENCY` | `50` | Nuclei concurrent templates |
| `NUC_BULK_SIZE` | `50` | Nuclei hosts per bulk batch |
| `BBHUNT_AUTH_HEADERS` | *(unset)* | Newline-separated auth headers (see above) |
| `BBHUNT_SESSION_ID` | *(auto-derived)* | Override the auto-generated session hash |
| `NO_COLOR` | *(unset)* | Disable ANSI colors in the banner/output |
| `BBHUNT_NO_BANNER` | *(unset)* | Suppress the startup banner entirely |

---

## 📁 Output Structure

```
recon/<target>/
├── subdomains/
│   └── all.txt              # Deduplicated subdomain list
├── live/
│   ├── urls.txt              # Live hosts (probed by httpx)
│   └── httpx_full.txt        # Full httpx metadata
├── ports/
│   ├── nmap_<host>.txt        # Per-host Nmap output, reused on resume
│   ├── nmap_results.txt       # Aggregated Nmap output
│   ├── nmap_greppable.txt     # Host-prefixed open service records
│   └── open_ports.txt         # Same records in a compact review file
├── urls/
│   ├── all.txt                # All collected URLs
│   ├── with_params.txt        # Parameterized URLs
│   └── api_endpoints.txt      # Likely API endpoints
├── js/
│   └── endpoints.txt          # Endpoints extracted from JS files
├── dirs/
│   └── ffuf_<host>.json       # Per-host directory fuzzing results
├── params/
│   └── unique_params.txt      # Discovered parameter names
├── cicd/
│   └── <github-org>/          # CI/CD workflow scan results
├── nuclei/
│   ├── findings.jsonl          # All Nuclei findings
│   ├── critical.jsonl / high.jsonl / medium.jsonl / low.jsonl / info.jsonl
│   └── template-validation.log
├── ai/
│   ├── report.json              # Aggregate structured AI triage
│   └── domains/                 # One JSON and Markdown report per domain
├── takeover_candidates.txt    # CNAME-based takeover candidates
└── .resume/
    ├── phases/                 # Phase checkpoint markers
    ├── domains/                # Per-domain resume state
    └── signature               # Input/mode/auth guard
```

A run summary (subdomain/URL/finding counts) prints at the end of every scan.

---

## 🔁 Resume & Checkpoints

Every phase writes a checkpoint on success. If a scan is interrupted:

- `Ctrl+C` triggers a safe shutdown — the current domain and completed phases are saved, and partial subdomain results are merged so nothing is lost.
- Re-run the **exact same command** with `--resume` appended:
  ```bash
  ./recon_engine.sh targets.txt --resume
  ```
- Completed phases are skipped; interrupted or failed phases are retried.
- Phases that fail, error, or time out (e.g. a Nuclei timeout) **do not** save a checkpoint, so `--resume` will always retry them.
- Resume verifies the target/list contents, quick/full mode and auth session identifier. If any differ, it stops with a clear message; run without `--resume` to start a new pass.
- RustScan defaults to all TCP ports `1-65535`; set `RUSTSCAN_PORT_RANGE` to a smaller range when speed and scan load matter more. Nmap service detection runs after discovery; Nmap top-1000 is used when RustScan is unavailable or fails.
- Port phase targets the apex domains and every discovered in-scope hostname, including hosts that did not respond to HTTP probing. Completed per-host Nmap files are reused if the overall phase is interrupted.

---

## 🧩 Companion Scripts (not included)

This repo currently ships the core engine (`recon_engine.sh`, `banner.sh`, `_auth_helper.sh`), the optional AI reporter (`ai_report.py`), and the offline tests under `tests/`. The engine optionally calls out to a few companion scripts if they're present alongside it — all fail gracefully (log a warning and skip) if absent:

| Script | Referenced for |
|---|---|
| `cicd_scanner.sh` | Deep GitHub Actions workflow scanning in Phase 8 |
| `tools/takeover_scanner.sh` | Confirming subdomain takeover candidates flagged in Phase 10 |
| `tools/hunt.py` | Wordlist bootstrap (`--setup-wordlists`) |

You can safely run the engine without these — the relevant phases just log a warning and continue.

---

## 🧪 Tests

Both suites run offline — no real target is scanned and no AI provider is contacted:

```bash
# AI reporter unit tests (mocked provider responses)
python3 tests/test_ai_report.py

# Mocked quick-scan / resume smoke test (stub tools on PATH)
bash tests/test_recon_smoke.sh
```

---

## 🤝 Contributing

Issues and pull requests are welcome — bug fixes, new tool integrations, additional Nuclei/GF pattern support, or general robustness improvements.

1. Fork the repo
2. Create a feature branch (`git checkout -b feature/thing`)
3. Commit your changes
4. Open a PR describing what changed and why

---

## 📄 License

Released under the **MIT License** — free to use, modify, and distribute, including commercially, with attribution. See [`LICENSE`](LICENSE) for the full text.

**Disclaimer:** this tool is provided for authorized security testing and educational purposes only. You are solely responsible for ensuring you have explicit permission to scan any target. The author is not liable for misuse or damage caused by this tool.

---

<div align="center">

Built for bug bounty hunters, by a bug bounty hunter. 🐛💰

</div>
