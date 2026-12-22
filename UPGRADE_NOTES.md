# Upgrade and audit notes

## Changes in this package

- Corrected the default project root used for companion scripts and `recon/` output.
- Added `--output-dir`, wildcard apex normalization, target checks, and safe output-folder names.
- Added resume signatures for the target/list contents, quick/full mode, and authenticated session identifier. A mismatched resume now stops with an explanation.
- Reused completed Phase 1 enumeration on resume.
- Expanded port targets to the apexes and all discovered in-scope hosts, not only HTTP responders.
- Added RustScan full TCP-range discovery with Nmap service/version detection, per-host timeout and result files, Nmap top-1000 fallback, and per-host resume reuse.
- Added bounded timeout behavior where `timeout`/`gtimeout` is absent but Perl is available; if neither exists, timed operations fail instead of running unbounded.
- Added optional `--ai` Phase 11 with OpenRouter/Gemini environment-key support, bounded/redacted inputs, evidence-linked per-domain JSON/Markdown, and a local cache signature.
- Updated the README for installation, options, outputs, resume behavior, and scan limits.

## Audit findings retained as limits

- RustScan covers TCP. UDP coverage is not included because comprehensive UDP scans have a different cost and need explicit tuning.
- When RustScan is absent or fails, the fallback checks Nmap's top 1,000 ports. Install RustScan or configure a separate Nmap pass for broader fallback coverage.
- External tools and public data sources can fail, rate-limit, or change their CLI/output formats. Their results cannot be guaranteed complete by the wrapper.
- AI reports are model-generated triage only. They do not add scanner coverage or confirm vulnerabilities; provider/model data handling must be reviewed before sending program evidence.
- Nuclei, ffuf, and active crawling remain potentially noisy. Tune their documented rate/concurrency settings to the program's written scope and rules.
- This is an automated recon pipeline. It does not replace manual authorization/scope review or manual application security testing, and it cannot prove that an application has no vulnerabilities.

## Verification

- Reviewed the phase flow, resume markers, target handling, tool invocation, output paths, and README against the implementation.
- `bash -n` passed for `recon_engine.sh`, `_auth_helper.sh`, and `banner.sh` in Kali WSL after normalizing their line endings to LF.
- `bash recon_engine.sh --help` passed in Kali WSL.
- Local mocked quick-scan/resume tests passed, including port result creation, no-AI mode, checkpoint reuse, rejection of changed resume settings, and `--ai` phase wiring. Stub tools were used, so no real target scans were made.
- Three offline AI unit tests passed for per-domain report output, URL query redaction, evidence references, caching, and both provider request formats. CLI AI-key guard/help checks passed. No provider API requests were made.
- `git diff --check` passed.
- ShellCheck was not installed in the WSL environment; no real-target or provider API scan was run.
- The offline AI unit tests passed for per-domain output, query-secret redaction, evidence-ref validation, and report caching. The CLI missing-key validation also passed. No AI provider request was made.
