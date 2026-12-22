#!/usr/bin/env bash
set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/home"
real_python3="$(command -v python3)"

cat > "$tmp/bin/httpx" <<'MOCK'
#!/usr/bin/env bash
if [ "${1:-}" = "-version" ]; then echo 'httpx ProjectDiscovery smoke'; exit 0; fi
out=''
while [ "$#" -gt 0 ]; do if [ "$1" = '-o' ]; then shift; out="$1"; fi; shift; done
printf 'https://127.0.0.1 [200] [smoke]\n' > "$out"
MOCK
cat > "$tmp/bin/nmap" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
cat > "$tmp/bin/rustscan" <<'MOCK'
#!/usr/bin/env bash
out=''
while [ "$#" -gt 0 ]; do if [ "$1" = '-oN' ]; then shift; out="$1"; fi; shift; done
cat > "$out" <<'RESULT'
Nmap scan report for 127.0.0.1
PORT     STATE SERVICE VERSION
80/tcp   open  http    smoke-test
Nmap done: 1 IP address (1 host up)
RESULT
MOCK
cat > "$tmp/bin/curl" <<'MOCK'
#!/usr/bin/env bash
for arg in "$@"; do if [ "$arg" = '%{http_code}' ]; then printf '404'; exit 0; fi; done
exit 0
MOCK
cat > "$tmp/bin/python3" <<'MOCK'
#!/usr/bin/env bash
if [[ "${1:-}" == *"ai_report.py" ]]; then
    shift
    out=''
    while [ "$#" -gt 0 ]; do if [ "$1" = '--recon-dir' ]; then shift; out="$1/ai"; fi; shift; done
    mkdir -p "$out"
    printf '{"domains":[]}' > "$out/report.json"
    exit 0
fi
exec "$REAL_PYTHON3" "$@"
MOCK
chmod +x "$tmp/bin/"*
export HOME="$tmp/home"
export PATH="$tmp/bin:$PATH"
export REAL_PYTHON3="$real_python3"
out="$tmp/results"

bash "$repo/recon_engine.sh" 127.0.0.1 --quick --output-dir "$out" > "$tmp/first.log" 2>&1
test -s "$out/ports/nmap_127.0.0.1.txt"
test -s "$out/ports/open_ports.txt"
test -f "$out/.resume/phases/phase_3.done"
! grep -q 'Phase 11' "$tmp/first.log"

bash "$repo/recon_engine.sh" 127.0.0.1 --quick --output-dir "$out" --resume > "$tmp/resume.log" 2>&1
grep -q 'Phase 3 already completed' "$tmp/resume.log"

if bash "$repo/recon_engine.sh" 127.0.0.1 --output-dir "$out" --resume > "$tmp/mismatch.log" 2>&1; then
    echo 'Resume signature mismatch was not rejected' >&2
    exit 1
fi
grep -q 'Resume settings do not match' "$tmp/mismatch.log"
AI_PROVIDER=openrouter OPENROUTER_API_KEY=mock-key AI_MODEL=mock/model \
    bash "$repo/recon_engine.sh" 127.0.0.1 --quick --ai --output-dir "$tmp/ai-results" \
    >/dev/null 2>&1
test -f "$tmp/ai-results/.resume/phases/phase_11.done"
test -f "$tmp/ai-results/ai/report.json"
echo 'Recon mocked quick scan, no-AI mode, port output, and resume checks: PASS'
echo 'Optional AI phase wiring: PASS (provider HTTP is stubbed)'
