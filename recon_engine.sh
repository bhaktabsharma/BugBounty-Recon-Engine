#!/bin/bash
# =============================================================================
# Enhanced Recon Engine
# Full reconnaissance pipeline for bug bounty targets
# Usage: ./recon_engine.sh <target> [--quick] [--resume] [--ai]
# =============================================================================

set -o pipefail

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_ok()    { echo -e "${GREEN}[+]${NC} $1"; }
log_err()   { echo -e "${RED}[-]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
log_info()  { echo -e "${CYAN}[*]${NC} $1"; }
log_step()  { echo -e "    ${CYAN}[>]${NC} $1"; }
log_done()  { echo -e "    ${GREEN}[✓]${NC} $1"; }
log_vuln()  { echo -e "    ${RED}[VULN]${NC} $1"; }

case "${1:-}" in
    -h|--help|-help)
        cat <<'EOF'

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
    --output-dir DIR        Store this run's results in DIR
    -h | -help | --help     Show this help

EXAMPLES
    ./recon_engine.sh example.com
    ./recon_engine.sh example.com --quick
    ./recon_engine.sh example.com --ai
    ./recon_engine.sh targets.txt
    ./recon_engine.sh targets.txt --quick
    ./recon_engine.sh targets.txt --resume
    ./recon_engine.sh targets.txt --quick --resume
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

EOF
        exit 0
        ;;
esac

TARGET="${1:?Usage: $0 <target> [--quick] [--resume] [--ai]}"

QUICK_MODE=""
RESUME_MODE=0
AI_MODE=0
CLI_OUT_DIR=""

shift
while [ "$#" -gt 0 ]; do
    arg="$1"
    shift
    case "$arg" in
        --quick)
            QUICK_MODE="--quick"
            ;;
        --resume)
            RESUME_MODE=1
            ;;
        --ai)
            AI_MODE=1
            ;;
        --output-dir)
            [ "$#" -gt 0 ] || { echo "[-] --output-dir requires a path" >&2; exit 2; }
            CLI_OUT_DIR="$1"
            shift
            ;;
        *)
            echo "[-] Unknown option: $arg"
            echo "Usage: $0 <target> [--quick] [--resume] [--ai]"
            exit 1
            ;;
    esac
done

if [ "$AI_MODE" -eq 1 ]; then
    if [ -z "${AI_PROVIDER:-}" ]; then
        if [ -n "${OPENROUTER_API_KEY:-}" ]; then AI_PROVIDER="openrouter"
        elif [ -n "${GEMINI_API_KEY:-}" ]; then AI_PROVIDER="gemini"
        else AI_PROVIDER="openrouter"
        fi
    fi
    case "$AI_PROVIDER" in openrouter|gemini) ;; *) echo "[-] AI_PROVIDER must be openrouter or gemini" >&2; exit 2 ;; esac
    [ -n "${AI_MODEL:-}" ] || { echo "[-] --ai requires AI_MODEL to be set" >&2; exit 2; }
    if [ "$AI_PROVIDER" = "openrouter" ] && [ -z "${OPENROUTER_API_KEY:-}" ]; then
        echo "[-] --ai with OpenRouter requires OPENROUTER_API_KEY" >&2; exit 2
    fi
    if [ "$AI_PROVIDER" = "gemini" ] && [ -z "${GEMINI_API_KEY:-}" ]; then
        echo "[-] --ai with Gemini requires GEMINI_API_KEY" >&2; exit 2
    fi
fi

ORIGINAL_TARGET="$TARGET"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$SCRIPT_DIR"

# Auth-aware hunting: load BBHUNT_AUTH_HEADERS / BBHUNT_SESSION_ID into
# BB_AUTH_ARGS=(-H 'Name: val' ...). Empty session = no-op.
# shellcheck source=tools/_auth_helper.sh
if [ -f "$(dirname "$0")/_auth_helper.sh" ]; then
    . "$(dirname "$0")/_auth_helper.sh"
else
    echo "[!] WARNING: _auth_helper.sh not found next to $0 — auth headers DISABLED for this run." >&2
    BB_AUTH_ARGS=()
    bb_auth_active() { return 1; }
    bb_auth_banner() { :; }
fi

# Domain-list mode: a readable file is treated as a list of apex/root
# domains. Each domain is enumerated independently, then all discovered
# hosts are merged and deduplicated before downstream phases.
# Output dir is derived from the file basename so multiple lists don't collide.
if [ -f "$TARGET" ] && [ -r "$TARGET" ]; then
    TARGET_TYPE="list"
    LIST_FILE="$TARGET"
    TARGET="$(basename "$LIST_FILE")"
    TARGET="${TARGET%.*}"
fi

# Accept wildcard apexes as an apex input; discovered hosts remain scoped to it.
case "$TARGET" in \*.*) TARGET="${TARGET#\*.}" ;; esac

SAFE_TARGET="$(printf '%s' "$TARGET" | tr -c 'A-Za-z0-9._-' '_')"
RECON_DIR="${CLI_OUT_DIR:-${RECON_OUT_DIR:-$BASE_DIR/recon/$SAFE_TARGET}}"
THREADS="${BB_THREADS:-50}"
RATE_LIMIT="${BB_RATE_LIMIT:-150}"  # requests per second

# ============================================================
# Resume support
# ============================================================

RESUME_DIR="$RECON_DIR/.resume"
RESUME_DOMAIN_DIR="$RESUME_DIR/domains"

mkdir -p "$RESUME_DOMAIN_DIR"

CURRENT_DOMAIN=""

# Phase-level resume checkpoints.
PHASE_DIR="$RESUME_DIR/phases"
mkdir -p "$PHASE_DIR"

phase_done() {
    [ -f "$PHASE_DIR/phase_$1.done" ]
}

mark_phase_done() {
    local phase="$1"
    printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$PHASE_DIR/phase_${phase}.done"
}

clear_phase_checkpoints() {
    rm -f "$PHASE_DIR"/phase_*.done
}

# Refuse to reuse checkpoints with changed inputs, quick/full mode, or auth
# context. This prevents a quick anonymous run from masquerading as a full
# authenticated run when the same output directory is resumed.
RUN_MODE="full"
[ "$QUICK_MODE" = "--quick" ] && RUN_MODE="quick"
INPUT_FINGERPRINT="$TARGET"
if [ "${TARGET_TYPE:-}" = "list" ] && [ -r "$LIST_FILE" ]; then
    if command -v shasum >/dev/null 2>&1; then
        INPUT_FINGERPRINT="$(shasum -a 256 "$LIST_FILE" | awk '{print $1}')"
    elif command -v sha256sum >/dev/null 2>&1; then
        INPUT_FINGERPRINT="$(sha256sum "$LIST_FILE" | awk '{print $1}')"
    fi
fi
RUN_SIGNATURE="$RUN_MODE|$TARGET_TYPE|$INPUT_FINGERPRINT|${BB_AUTH_SESSION_ID:-anonymous}"
if [ "$RESUME_MODE" -eq 1 ] && [ -s "$RESUME_DIR/signature" ]; then
    if [ "$(cat "$RESUME_DIR/signature")" != "$RUN_SIGNATURE" ]; then
        echo "[-] Resume settings do not match the saved run. Keep the original target list, mode and auth session, or start a fresh run without --resume." >&2
        exit 2
    fi
elif [ "$RESUME_MODE" -eq 0 ]; then
    printf '%s\n' "$RUN_SIGNATURE" > "$RESUME_DIR/signature"
fi

# ============================================================
# Resume-safe interrupt handler
# ============================================================

handle_interrupt() {
    echo ""
    log_warn "Ctrl+C received."

    if [ -n "${CURRENT_DOMAIN:-}" ]; then
        printf '%s\n' "$CURRENT_DOMAIN" > "$RESUME_DIR/current_domain"
        log_warn "Interrupted domain: $CURRENT_DOMAIN"
    fi

    log_info "Resume state saved."
    log_info "Completed phases:"
    for _phase in 1 2 3 4 5 6 7 7.5 7.6 7.7 8 9 10 11; do
        if phase_done "$_phase"; then
            log_info "  Phase $_phase: complete"
        fi
    done
    _resume_hint="$0 \"$ORIGINAL_TARGET\""
    [ "$QUICK_MODE" = "--quick" ] && _resume_hint="$_resume_hint --quick"
    [ "$AI_MODE" -eq 1 ] && _resume_hint="$_resume_hint --ai"
    [ -n "$CLI_OUT_DIR" ] && _resume_hint="$_resume_hint --output-dir \"$CLI_OUT_DIR\""
    log_info "Run: $_resume_hint --resume"

    exit 130
}

trap handle_interrupt INT TERM

# shellcheck source=tools/banner.sh
if [ -f "$(dirname "$0")/banner.sh" ]; then
    . "$(dirname "$0")/banner.sh"
else
    echo "[!] WARNING: banner.sh not found next to $0 — using a plain fallback banner." >&2
fi

# ─────────────────────────────────────────────────────────────────────
# HE3CHAN terminal banner
# ─────────────────────────────────────────────────────────────────────

SCAN_MODE="FULL"

if [ "$QUICK_MODE" = "--quick" ]; then
    SCAN_MODE="QUICK"
fi

SCAN_STATE="NEW"

if [ "$RESUME_MODE" -eq 1 ]; then
    SCAN_STATE="RESUME"
fi

AUTH_STATE="ANONYMOUS"

if bb_auth_active 2>/dev/null; then
    AUTH_STATE="ENABLED"
fi

if command -v he3chan_banner >/dev/null 2>&1; then
    he3chan_banner "$TARGET" "$SCAN_MODE" "$SCAN_STATE" "$AUTH_STATE"
fi

# Prefer Go/Homebrew tool dirs, but keep the caller's PATH ahead of the
# generic system dirs so explicit PATH entries still win.
export PATH="$HOME/go/bin:/opt/homebrew/bin:$PATH"

# macOS compatibility: GNU timeout may not exist; use gtimeout or passthrough
if ! command -v timeout &>/dev/null; then
    if command -v gtimeout &>/dev/null; then
        timeout() { gtimeout "$@"; }
        export -f timeout
    else
        if command -v perl >/dev/null 2>&1; then
            timeout() { local _limit="$1"; shift; perl -e 'my $t=shift; alarm $t; exec @ARGV or die $!;' "$_limit" "$@"; }
        else
            timeout() { echo "timeout unavailable (install coreutils or perl)" >&2; return 125; }
        fi
    fi
fi

# ── Detect target type (passed from hunt.py or auto-detected here) ────────────
_detect_target_type() {
    local t="$1"
    if [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then echo "cidr"
    elif [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]];        then echo "ip"
    else echo "domain"; fi
}

_expand_cidr_hosts() {
    local target="$1"
    python3 - "$target" <<'PY'
import ipaddress
import itertools
import sys

network = ipaddress.ip_network(sys.argv[1], strict=False)
hosts = [str(host) for host in itertools.islice(network.hosts(), 254)]
if not hosts:
    hosts = [str(network.network_address)]
print("\n".join(hosts))
PY
}
TARGET_TYPE="${TARGET_TYPE:-$(_detect_target_type "$TARGET")}"

if [ "$TARGET_TYPE" != "list" ]; then
    case "$TARGET_TYPE" in
        domain)
            if ! printf '%s\n' "$TARGET" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,63}$' || printf '%s' "$TARGET" | grep -q '\.\.'; then
                echo "[-] Invalid domain target: $TARGET" >&2; exit 2
            fi
            ;;
        ip)
            if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$TARGET" >/dev/null 2>&1; then
                echo "[-] Invalid IP target or python3 unavailable: $TARGET" >&2; exit 2
            fi
            ;;
        cidr)
            if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$TARGET" >/dev/null 2>&1; then
                echo "[-] Invalid CIDR target or python3 unavailable: $TARGET" >&2; exit 2
            fi
            ;;
    esac
fi

# For IP/CIDR: always scope-lock — no subdomain enum needed
if [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "cidr" ]; then
    SCOPE_LOCK=1
fi

# Resolve an absolute path to the *ProjectDiscovery* httpx, NOT the unrelated
# Python httpx CLI which Brew installs at /opt/homebrew/bin/httpx and which
# silently rejects PD flags like -silent / -tech-detect with "No such option"
# — producing 0 live hosts on macs where Brew's bin precedes ~/go/bin on PATH
# despite the export above.
#
# The PD binary's `-version` output contains the literal substring
# "projectdiscovery"; the Python httpx CLI doesn't. Fall back to the bare
# `httpx` token when no PD binary is found anywhere so the existing
# command-not-found error path still fires with a clear message.
_resolve_pd_httpx() {
    local cand
    for cand in \
        "$HOME/go/bin/httpx" \
        "/opt/homebrew/bin/httpx" \
        "/usr/local/bin/httpx" \
        "$(command -v httpx 2>/dev/null)"; do
        [ -z "$cand" ] && continue
        [ -x "$cand" ] || continue
        if "$cand" -version 2>&1 | grep -qi "projectdiscovery"; then
            echo "$cand"; return 0
        fi
    done
    echo "httpx"
    return 1
}
HTTPX_BIN="$(_resolve_pd_httpx || true)"
if ! "$HTTPX_BIN" -version 2>&1 | grep -qi "projectdiscovery"; then
    echo "[!] WARNING: ProjectDiscovery httpx not found on PATH. Live-host probing will fail." >&2
    echo "    Install with:  GOBIN=\"\$HOME/go/bin\" go install github.com/projectdiscovery/httpx/cmd/httpx@latest" >&2
fi
export HTTPX_BIN

mkdir -p "$RECON_DIR"/{subdomains,live,ports,urls,js,dirs,params,hosts}

# Safety net: merge partial subdomain results on early exit (watchdog kill, etc.)
_emergency_merge_subs() {
    if [ ! -s "$RECON_DIR/subdomains/all.txt" ] && \
       ls "$RECON_DIR/subdomains/"*.txt &>/dev/null; then
        cat "$RECON_DIR/subdomains/"*.txt 2>/dev/null \
            | tr '[:upper:]' '[:lower:]' \
            | sed 's/^\*\.//' \
            | grep -E "^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$" \
            | sort -u > "$RECON_DIR/subdomains/all.txt" 2>/dev/null || true
    fi
}
trap _emergency_merge_subs EXIT
# Runtime scan context
echo "  Output: $RECON_DIR/"
echo "  Started: $(date)"
echo
echo""

# ============================================================
# DNS wildcard pre-check — surfaces wildcard zones BEFORE Phase 1
# brute-forces 5,000+ candidates that all collapse to a single IP.
# Three random labels are queried under the apex; if 2+ resolve, the
# zone has a wildcard A record. Persists `subdomains/wildcard_dns.json`
# so a downstream pass can filter brute-forced subs whose A record
# matches `WILDCARD_DNS_IP`, saving 10+ min of dead-host probing on
# CDN-fronted brands and parked-domain marketing zones.
# Skipped for IP/CIDR/list targets (no apex to dork) and when `dig`
# isn't on PATH.
# ============================================================
_detect_dns_wildcard() {
    local apex="$1"
    local output_dir="${2:-$RECON_DIR/subdomains}"
    local hits=0
    local r1 r2 r3

    [ -z "$apex" ] && return 0

    # IP targets are not DNS wildcard domains.
    [[ "$apex" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && return 0

    if ! command -v dig &>/dev/null; then
        return 0
    fi

    mkdir -p "$output_dir"

    r1=$(dig +short +time=2 +tries=1 \
        "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)

    r2=$(dig +short +time=2 +tries=1 \
        "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)

    r3=$(dig +short +time=2 +tries=1 \
        "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)

    [ -n "$r1" ] && hits=$((hits + 1))
    [ -n "$r2" ] && hits=$((hits + 1))
    [ -n "$r3" ] && hits=$((hits + 1))

    if [ "$hits" -ge 2 ]; then
        log_warn "DNS wildcard detected on $apex (random labels resolved to $r1)"

        cat > "$output_dir/wildcard_dns.json" <<EOF
{
  "target": "$apex",
  "wildcard": true,
  "wildcard_ip": "$r1",
  "detected_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "note": "Random labels resolved under this apex."
}
EOF

        return 0
    fi

    cat > "$output_dir/wildcard_dns.json" <<EOF
{
  "target": "$apex",
  "wildcard": false,
  "wildcard_ip": "",
  "detected_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "note": "No wildcard DNS detected."
}
EOF
}

# ============================================================
# Phase 1: Subdomain Enumeration / Host Discovery
# ============================================================
log_info "Phase 1: Subdomain Enumeration"
if [ "$RESUME_MODE" -eq 1 ] && phase_done 1; then
    log_info "Phase 1 already completed — reusing saved subdomains"
else

# ------------------------------------------------------------
# Domain-list target
#
# IMPORTANT:
# A file containing domains is NOT a pre-resolved host list.
# Every apex domain in the file gets its own full passive
# subdomain-enumeration pass.
#
# Example:
#   ./recon_engine.sh targets.txt
#
# targets.txt:
#   adminml.com
#   mercadolibre.com
#   mercadopago.com
#   trip.com
#
# Each domain is enumerated separately, then all results are
# merged and deduplicated before Phase 2.
# ------------------------------------------------------------
if [ "$TARGET_TYPE" = "list" ]; then

    log_info "Domain-list target — enumerating every apex domain from $LIST_FILE"

    DOMAIN_LIST="$RECON_DIR/subdomains/domains.txt"

    # Normalize input.
    grep -vE '^[[:space:]]*(#|$)' "$LIST_FILE" \
        | tr -d '\r' \
        | tr '[:upper:]' '[:lower:]' \
        | sed 's/^\*\.//' \
        | sed 's/\.$//' \
        | awk 'NF && $0 ~ /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}$/ && $0 !~ /\.\./' \
        | sort -u \
        > "$DOMAIN_LIST"

    LIST_COUNT=$(wc -l < "$DOMAIN_LIST" 2>/dev/null || echo 0)

    if [ "$LIST_COUNT" -eq 0 ]; then
        log_err "Domain list $LIST_FILE has no usable domains — aborting"
        exit 1
    fi

    log_ok "Loaded $LIST_COUNT apex domain(s) for subdomain enumeration"

    ENUM_ROOT="$RECON_DIR/subdomains/per-domain"
    mkdir -p "$ENUM_ROOT"

    if [ "$RESUME_MODE" -eq 0 ]; then
        : > "$RECON_DIR/subdomains/all.txt"
    fi

    while IFS= read -r apex; do

        [ -z "$apex" ] && continue

        CURRENT_DOMAIN="$apex"

        # --------------------------------------------------------
        # Resume: skip domains already completed
        # --------------------------------------------------------
        if [ "$RESUME_MODE" -eq 1 ] &&
        [ -f "$RESUME_DOMAIN_DIR/${apex}.complete" ]; then

            log_info "[$apex] already completed — skipping"
            continue
        fi

        log_info "Enumerating subdomains for $apex"


        domain_dir="$ENUM_ROOT/$apex"
        mkdir -p "$domain_dir"

        # Detect wildcard DNS independently for this apex.
        _detect_dns_wildcard "$apex" "$domain_dir"

        # --------------------------------------------------------
        # Subfinder
        # --------------------------------------------------------
        if command -v subfinder &>/dev/null; then

            log_step "[$apex] Running subfinder..."

            subfinder \
                -d "$apex" \
                -silent \
                -all \
                -t 50 \
                -o "$domain_dir/subfinder.txt" \
                2>/dev/null || true

        else

            log_warn "[$apex] subfinder not installed — skipping"
            : > "$domain_dir/subfinder.txt"

        fi

        # --------------------------------------------------------
        # Amass
        # --------------------------------------------------------
        if command -v amass &>/dev/null && [ "$QUICK_MODE" != "--quick" ]; then

            log_step "[$apex] Running amass..."

            timeout 300 \
                amass enum \
                -passive \
                -d "$apex" \
                -o "$domain_dir/amass.txt" \
                2>/dev/null || true

            [ -f "$domain_dir/amass.txt" ] ||
                : > "$domain_dir/amass.txt"

        else

            [ "$QUICK_MODE" = "--quick" ] &&
                log_warn "[$apex] Skipping amass (quick mode)"

            : > "$domain_dir/amass.txt"

        fi

        # --------------------------------------------------------
        # crt.sh
        # --------------------------------------------------------
        log_step "[$apex] Querying crt.sh..."

        curl -s \
            --max-time 30 \
            "https://crt.sh/?q=%25.$apex&output=json" \
            2>/dev/null |
        python3 -c "
import sys
import json

try:
    data = json.load(sys.stdin)
    names = set()

    for entry in data:
        for name in entry.get('name_value', '').split('\n'):
            name = name.strip().lower()

            if (
                name
                and '*' not in name
                and (
                    name == '$apex'
                    or name.endswith('.$apex')
                )
            ):
                names.add(name)

    for name in sorted(names):
        print(name)

except Exception:
    pass
" > "$domain_dir/crtsh.txt" 2>/dev/null || true

        # --------------------------------------------------------
        # Wayback subdomains
        # --------------------------------------------------------
        log_step "[$apex] Querying Wayback..."

        curl -s \
            --max-time 30 \
            "https://web.archive.org/cdx/search/cdx?url=*.$apex/*&output=text&fl=original&collapse=urlkey" \
            2>/dev/null |
        sed -nE "s|.*://([a-zA-Z0-9._-]+\.$apex).*|\1|p" |
        sort -u \
            > "$domain_dir/wayback_subs.txt" 2>/dev/null || true

        # --------------------------------------------------------
        # Merge this apex only
        # --------------------------------------------------------
        cat \
            "$domain_dir/subfinder.txt" \
            "$domain_dir/amass.txt" \
            "$domain_dir/crtsh.txt" \
            "$domain_dir/wayback_subs.txt" \
            2>/dev/null |
        tr -d '\r' |
        tr '[:upper:]' '[:lower:]' |
        sed 's/\.$//' |
        grep -E "(^|\.)${apex//./\\.}$" |
        sort -u \
            > "$domain_dir/all.txt"

        DOMAIN_COUNT=$(
            wc -l < "$domain_dir/all.txt" 2>/dev/null |
            tr -d ' '
        )

        log_ok "[$apex] Unique enumerated hosts: $DOMAIN_COUNT"

        # Add this apex to global result.
        cat "$domain_dir/all.txt" \
            >> "$RECON_DIR/subdomains/all.txt"

        # Mark this apex domain complete only after ALL
        # enumeration sources for this domain have finished.
        printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
            > "$RESUME_DOMAIN_DIR/${apex}.complete"

        log_done "[$apex] enumeration complete — resume checkpoint saved"

        done < "$DOMAIN_LIST"

        rm -f "$RESUME_DIR/current_domain"
        CURRENT_DOMAIN=""

    # Final global deduplication.
    sort -u \
        "$RECON_DIR/subdomains/all.txt" \
        -o "$RECON_DIR/subdomains/all.txt"

    TOTAL_SUBS=$(
        wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null |
        tr -d ' '
    )

    log_ok "Total unique enumerated hosts: $TOTAL_SUBS"

# ------------------------------------------------------------
# CIDR
# ------------------------------------------------------------
elif [ "$TARGET_TYPE" = "cidr" ]; then

    log_info "CIDR target — discovering live hosts"

    if command -v nmap &>/dev/null; then

        timeout "${NMAP_TIMEOUT:-180}" nmap -sn "$TARGET" -oG - 2>/dev/null |
            awk '/Up$/{print $2}' |
            sort -u \
            > "$RECON_DIR/subdomains/all.txt" || true

        LIVE_COUNT=$(
            wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null |
            tr -d ' '
        )

        if [ "$LIVE_COUNT" -eq 0 ]; then

            log_warn "nmap found no live hosts — expanding CIDR"

            _expand_cidr_hosts "$TARGET" |
                sort -u \
                > "$RECON_DIR/subdomains/all.txt"

        fi

    else

        log_warn "nmap not installed — expanding CIDR"

        _expand_cidr_hosts "$TARGET" |
            sort -u \
            > "$RECON_DIR/subdomains/all.txt"

    fi

# ------------------------------------------------------------
# Single IP
# ------------------------------------------------------------
elif [ "$TARGET_TYPE" = "ip" ]; then

    log_info "Single IP target — skipping subdomain enumeration"

    printf '%s\n' "$TARGET" \
        > "$RECON_DIR/subdomains/all.txt"

# ------------------------------------------------------------
# Single domain
# ------------------------------------------------------------
else

    # Detect wildcard DNS for single apex.
    _detect_dns_wildcard "$TARGET"

    log_info "Enumerating subdomains for $TARGET"

    # Subfinder
    if command -v subfinder &>/dev/null; then

        log_step "Running subfinder..."

        subfinder \
            -d "$TARGET" \
            -silent \
            -all \
            -t 50 \
            -o "$RECON_DIR/subdomains/subfinder.txt" \
            2>/dev/null || true

    else

        log_warn "subfinder not installed — skipping"
        : > "$RECON_DIR/subdomains/subfinder.txt"

    fi

    # Amass
    if command -v amass &>/dev/null && [ "$QUICK_MODE" != "--quick" ]; then

        log_step "Running amass..."

        timeout 300 \
            amass enum \
            -passive \
            -d "$TARGET" \
            -o "$RECON_DIR/subdomains/amass.txt" \
            2>/dev/null || true

        [ -f "$RECON_DIR/subdomains/amass.txt" ] ||
            : > "$RECON_DIR/subdomains/amass.txt"

    else

        [ "$QUICK_MODE" = "--quick" ] &&
            log_warn "Skipping amass (quick mode)"

        : > "$RECON_DIR/subdomains/amass.txt"

    fi

    # crt.sh
    log_step "Querying crt.sh..."

    curl -s \
        --max-time 30 \
        "https://crt.sh/?q=%25.$TARGET&output=json" \
        2>/dev/null |
    python3 -c "
import sys
import json

try:
    data = json.load(sys.stdin)
    names = set()

    for entry in data:
        for name in entry.get('name_value', '').split('\n'):
            name = name.strip().lower()

            if (
                name
                and '*' not in name
                and (
                    name == '$TARGET'
                    or name.endswith('.$TARGET')
                )
            ):
                names.add(name)

    for name in sorted(names):
        print(name)

except Exception:
    pass
" > "$RECON_DIR/subdomains/crtsh.txt" 2>/dev/null || true

    # Wayback
    log_step "Querying Wayback..."

    curl -s \
        --max-time 30 \
        "https://web.archive.org/cdx/search/cdx?url=*.$TARGET/*&output=text&fl=original&collapse=urlkey" \
        2>/dev/null |
    sed -nE "s|.*://([a-zA-Z0-9._-]+\.$TARGET).*|\1|p" |
    sort -u \
        > "$RECON_DIR/subdomains/wayback_subs.txt" 2>/dev/null || true

    # Merge only valid target-domain hosts.
    cat \
        "$RECON_DIR/subdomains/subfinder.txt" \
        "$RECON_DIR/subdomains/amass.txt" \
        "$RECON_DIR/subdomains/crtsh.txt" \
        "$RECON_DIR/subdomains/wayback_subs.txt" \
        2>/dev/null |
    tr -d '\r' |
    tr '[:upper:]' '[:lower:]' |
    sed 's/\.$//' |
    grep -E "(^|\.)${TARGET//./\\.}$" |
    sort -u \
        > "$RECON_DIR/subdomains/all.txt"

    TOTAL_SUBS=$(
        wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null |
        tr -d ' '
    )

    log_ok "Total unique enumerated hosts: $TOTAL_SUBS"

fi

    mark_phase_done 1
    log_done "Phase 1 complete — checkpoint saved"
fi

# ============================================================
# Phase 2: HTTP Probing
# ============================================================
echo ""
log_info "Phase 2: HTTP Probing"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 2; then
    log_info "Phase 2 already completed — skipping HTTP probing"
elif [ -x "$HTTPX_BIN" ] && [ -s "$RECON_DIR/subdomains/all.txt" ]; then
    log_step "Probing with httpx (status, title, tech, content-length)..."
    "$HTTPX_BIN" -l "$RECON_DIR/subdomains/all.txt" \
        -silent \
        -status-code \
        -title \
        -tech-detect \
        -content-length \
        -follow-redirects \
        -threads "$THREADS" \
        -rate-limit "$RATE_LIMIT" \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        -o "$RECON_DIR/live/httpx_full.txt" 2>/dev/null || true

    # Extract just the URLs for other tools
    awk '{print $1}' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/urls.txt" 2>/dev/null || true

    LIVE_COUNT=$(wc -l < "$RECON_DIR/live/urls.txt" 2>/dev/null || echo 0)
    log_done "Live hosts: $LIVE_COUNT"

    # Separate by status code
    grep '\[200\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_200.txt" 2>/dev/null || true
    grep -E '\[(301|302|303|307|308)\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_3xx.txt" 2>/dev/null || true
    grep '\[403\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_403.txt" 2>/dev/null || true
    grep '\[401\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_401.txt" 2>/dev/null || true

    log_done "200 OK: $(wc -l < "$RECON_DIR/live/status_200.txt" 2>/dev/null || echo 0)"
    log_done "3xx Redirect: $(wc -l < "$RECON_DIR/live/status_3xx.txt" 2>/dev/null || echo 0)"
    log_done "403 Forbidden: $(wc -l < "$RECON_DIR/live/status_403.txt" 2>/dev/null || echo 0)"
    log_done "401 Auth Required: $(wc -l < "$RECON_DIR/live/status_401.txt" 2>/dev/null || echo 0)"
else
    log_warn "httpx not installed or no subdomains found — skipping"
fi

if ! phase_done 2 && [ -s "$RECON_DIR/live/urls.txt" ]; then
    mark_phase_done 2
    log_done "Phase 2 complete — checkpoint saved"
fi

# ============================================================
# Phase 3: Port Scanning
# ============================================================
echo ""
log_info "Phase 3: Port Scanning"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 3; then
    log_info "Phase 3 already completed — skipping port scanning"
else

# Build the actual nmap target list. For ip/cidr targets $TARGET is already
# a scannable value. For domain/list targets, $TARGET may not even be a real
# hostname (list mode overwrites it with the list's basename) — scan the
# hosts httpx already confirmed live instead.
NMAP_TARGETS="$RECON_DIR/ports/nmap_targets.txt"
if [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "cidr" ]; then
    echo "$TARGET" > "$NMAP_TARGETS"
elif [ "$TARGET_TYPE" = "list" ]; then
    cat "$RECON_DIR/subdomains/domains.txt" "$RECON_DIR/subdomains/all.txt" 2>/dev/null | sort -u > "$NMAP_TARGETS"
elif [ -s "$RECON_DIR/subdomains/all.txt" ]; then
    { printf '%s\n' "$TARGET"; cat "$RECON_DIR/subdomains/all.txt"; } | sort -u > "$NMAP_TARGETS"
else
    : > "$NMAP_TARGETS"
fi

if command -v nmap &>/dev/null && [ -s "$NMAP_TARGETS" ]; then
    PORT_PHASE_SUCCESS=1
    NMAP_HOST_COUNT=$(wc -l < "$NMAP_TARGETS" | tr -d ' ')
    PORT_TIMEOUT="${RUSTSCAN_TIMEOUT:-180}"
    NMAP_FALLBACK_TIMEOUT="${NMAP_TIMEOUT:-180}"
    PORT_ULIMIT="${RUSTSCAN_ULIMIT:-5000}"
    PORT_RANGE="${RUSTSCAN_PORT_RANGE:-1-65535}"
    if command -v rustscan >/dev/null 2>&1; then
        log_step "RustScan ($PORT_RANGE) + Nmap services on $NMAP_HOST_COUNT in-scope host(s)..."
    else
        log_step "RustScan unavailable; bounded Nmap top-1000 service scans on $NMAP_HOST_COUNT in-scope host(s)..."
    fi
    while IFS= read -r host; do
        [ -n "$host" ] || continue
        host_file="$(printf '%s' "$host" | tr -c 'A-Za-z0-9._-' '_')"
        host_result="$RECON_DIR/ports/nmap_${host_file}.txt"
        host_tmp="$host_result.tmp.$$"
        if [ "$RESUME_MODE" -eq 1 ] && [ -s "$host_result" ]; then
            continue
        fi
        [ "$RESUME_MODE" -eq 1 ] || rm -f "$host_result"
        rm -f "$host_tmp"
        if command -v rustscan >/dev/null 2>&1; then
            timeout "$PORT_TIMEOUT" rustscan -a "$host" --ulimit "$PORT_ULIMIT" --range "$PORT_RANGE" -- -sV --version-light -oN "$host_tmp" >/dev/null 2>&1 || true
        fi
        if [ ! -s "$host_tmp" ]; then
            rm -f "$host_tmp"
            timeout "$NMAP_FALLBACK_TIMEOUT" nmap -sV --version-light --top-ports 1000 -T4 --open "$host" -oN "$host_tmp" >/dev/null 2>&1 || true
        fi
        if [ -s "$host_tmp" ]; then
            mv -f "$host_tmp" "$host_result"
        else
            rm -f "$host_tmp"
            PORT_PHASE_SUCCESS=0
            log_warn "No completed port scan output for $host; it will be retried on --resume"
        fi
    done < "$NMAP_TARGETS"

    : > "$RECON_DIR/ports/nmap_results.txt.tmp.$$"
    : > "$RECON_DIR/ports/nmap_greppable.txt.tmp.$$"
    while IFS= read -r host; do
        [ -n "$host" ] || continue
        host_file="$(printf '%s' "$host" | tr -c 'A-Za-z0-9._-' '_')"
        host_result="$RECON_DIR/ports/nmap_${host_file}.txt"
        if [ -s "$host_result" ]; then
            cat "$host_result" >> "$RECON_DIR/ports/nmap_results.txt.tmp.$$"
            grep -E '^[0-9]+/(tcp|udp)[[:space:]]+open' "$host_result" | sed "s|^|$host |" >> "$RECON_DIR/ports/nmap_greppable.txt.tmp.$$" || true
        fi
    done < "$NMAP_TARGETS"
    mv -f "$RECON_DIR/ports/nmap_results.txt.tmp.$$" "$RECON_DIR/ports/nmap_results.txt"
    mv -f "$RECON_DIR/ports/nmap_greppable.txt.tmp.$$" "$RECON_DIR/ports/nmap_greppable.txt"
    cp "$RECON_DIR/ports/nmap_greppable.txt" "$RECON_DIR/ports/open_ports.txt"
    log_done "Port scan phase finished"
    log_done "Open ports: $(wc -l < "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || echo 0)"
else
    if ! command -v nmap &>/dev/null; then
        log_warn "nmap not installed — skipping"
    else
        log_warn "No scannable hosts found — skipping port scan"
    fi
fi

if ! phase_done 3 && [ "${PORT_PHASE_SUCCESS:-0}" -eq 1 ] && [ -s "$RECON_DIR/ports/nmap_results.txt" ]; then
    mark_phase_done 3
    log_done "Phase 3 complete — checkpoint saved"
fi

fi


# ============================================================
# Phase 4: URL Collection
# ============================================================
echo ""
log_info "Phase 4: URL Collection"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 4; then
    log_info "Phase 4 already completed — skipping url collection"
else

# GAU - Get All URLs (wayback, commoncrawl, otx, urlscan)
if command -v gau &>/dev/null; then
    log_step "Running gau (historical URLs)..."
    echo "$TARGET" | gau --threads 20 --o "$RECON_DIR/urls/gau.txt" 2>/dev/null || \
    echo "$TARGET" | gau > "$RECON_DIR/urls/gau.txt" 2>/dev/null || true
    log_done "gau: $(wc -l < "$RECON_DIR/urls/gau.txt" 2>/dev/null || echo 0) URLs"
else
    log_warn "gau not installed — using wayback fallback"
    curl -s --max-time 30 "https://web.archive.org/cdx/search/cdx?url=*.$TARGET/*&output=text&fl=original&collapse=urlkey&limit=5000" \
        > "$RECON_DIR/urls/wayback.txt" 2>/dev/null || true
    log_done "wayback: $(wc -l < "$RECON_DIR/urls/wayback.txt" 2>/dev/null || echo 0) URLs"
fi

# katana — active crawl on live hosts (5 min cap prevents infinite crawl on
# content-heavy sites like news/video portals)
if command -v katana &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "Running katana (active crawl, 5min cap, top 50 hosts)..."
    head -50 "$RECON_DIR/live/urls.txt" > "$RECON_DIR/urls/katana_targets.txt"
    timeout 300 katana \
        -list "$RECON_DIR/urls/katana_targets.txt" \
        -d 3 -jc -kf all -silent \
        -c 50 -p 20 \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        -o "$RECON_DIR/urls/katana.txt" 2>/dev/null || true
    log_done "katana: $(wc -l < "$RECON_DIR/urls/katana.txt" 2>/dev/null || echo 0) URLs"
fi

# Merge all collected URLs
cat "$RECON_DIR/urls/"*.txt 2>/dev/null | sort -u > "$RECON_DIR/urls/all.txt" 2>/dev/null || true
log_done "Total unique URLs: $(wc -l < "$RECON_DIR/urls/all.txt" 2>/dev/null || echo 0)"

# Filter interesting URLs
if [ -s "$RECON_DIR/urls/all.txt" ]; then
    # URLs with parameters (potential injection points)
    grep '?' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/with_params.txt" 2>/dev/null || true
    log_done "URLs with parameters: $(wc -l < "$RECON_DIR/urls/with_params.txt" 2>/dev/null || echo 0)"

    # JS files
    grep -iE '\.js(\?|$)' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/js_files.txt" 2>/dev/null || true
    log_done "JS files: $(wc -l < "$RECON_DIR/urls/js_files.txt" 2>/dev/null || echo 0)"

    # API endpoints
    grep -iE '(/api/|/v[0-9]+/|/graphql|/rest/)' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || true
    log_done "API endpoints: $(wc -l < "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || echo 0)"

    # Potentially sensitive paths
    grep -iE '\.(env|config|xml|json|yaml|yml|bak|backup|old|orig|sql|db|log|txt|conf|ini|htaccess|htpasswd|git)' \
        "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/sensitive_paths.txt" 2>/dev/null || true
    log_done "Sensitive paths: $(wc -l < "$RECON_DIR/urls/sensitive_paths.txt" 2>/dev/null || echo 0)"
fi
if ! phase_done 4; then
    mark_phase_done 4
    log_done "Phase 4 complete — checkpoint saved"
fi
fi

# ============================================================
# Phase 5: JS Analysis
# ============================================================
echo ""
log_info "Phase 5: JavaScript Analysis"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 5; then
    log_info "Phase 5 already completed — skipping js analysis"
else

if [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    log_step "Extracting endpoints from JS files (top 50)..."
    mkdir -p "$RECON_DIR/js"

    head -50 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
        curl -s --max-time 10 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "$js_url" 2>/dev/null | \
            sed -nE 's/.*["'"'"']([a-zA-Z0-9_/.-]*(\/[a-zA-Z0-9_/.-]+)+)["'"'"'].*/\1/p' \
            >> "$RECON_DIR/js/endpoints_raw.txt" 2>/dev/null || true
    done

    if [ -f "$RECON_DIR/js/endpoints_raw.txt" ]; then
        sort -u "$RECON_DIR/js/endpoints_raw.txt" > "$RECON_DIR/js/endpoints.txt"
        log_done "JS endpoints: $(wc -l < "$RECON_DIR/js/endpoints.txt" 2>/dev/null || echo 0)"

        # Extract potential secrets from JS
        head -50 "$RECON_DIR/urls/js_files.txt" | while IFS= read -r js_url; do
            curl -s --max-time 10 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "$js_url" 2>/dev/null | \
                grep -oiE '(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret[_-]?key)["\s]*[:=]["\s]*[a-zA-Z0-9_\-]{8,}' \
                >> "$RECON_DIR/js/potential_secrets.txt" 2>/dev/null || true
        done
        if [ -s "$RECON_DIR/js/potential_secrets.txt" ]; then
            sort -u "$RECON_DIR/js/potential_secrets.txt" -o "$RECON_DIR/js/potential_secrets.txt"
            log_warn "Potential secrets found in JS: $(wc -l < "$RECON_DIR/js/potential_secrets.txt")"
        fi
    fi
else
    log_warn "No JS files found — skipping JS analysis"
fi
if ! phase_done 5; then
    mark_phase_done 5
    log_done "Phase 5 complete — checkpoint saved"
fi
fi

# ============================================================
# Phase 6: Directory Fuzzing
# ============================================================
echo ""
log_info "Phase 6: Directory Fuzzing"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 6; then
    log_info "Phase 6 already completed — skipping Directory Fuzzing"
else

WORDLIST_DIR="$BASE_DIR/wordlists"
LEGACY_WORDLIST_DIR="$BASE_DIR/tools/wordlists"
SECLISTS_DIR="/usr/share/seclists"

if command -v ffuf &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    # Select wordlist
    WORDLIST=""
    if [ -f "$WORDLIST_DIR/common.txt" ]; then
        WORDLIST="$WORDLIST_DIR/common.txt"
    elif [ -f "$LEGACY_WORDLIST_DIR/common.txt" ]; then
        WORDLIST="$LEGACY_WORDLIST_DIR/common.txt"
    elif [ -f "$WORDLIST_DIR/raft-medium-dirs.txt" ]; then
        WORDLIST="$WORDLIST_DIR/raft-medium-dirs.txt"
    elif [ -f "$LEGACY_WORDLIST_DIR/raft-medium-dirs.txt" ]; then
        WORDLIST="$LEGACY_WORDLIST_DIR/raft-medium-dirs.txt"
    elif [ -f "$SECLISTS_DIR/Discovery/Web-Content/common.txt" ]; then
    WORDLIST="$SECLISTS_DIR/Discovery/Web-Content/common.txt"
    elif [ -f "$SECLISTS_DIR/Discovery/Web-Content/raft-medium-directories.txt" ]; then
    WORDLIST="$SECLISTS_DIR/Discovery/Web-Content/raft-medium-directories.txt"
    elif [ -f /usr/share/wordlists/dirb/common.txt ]; then
    WORDLIST="/usr/share/wordlists/dirb/common.txt"
    fi

    if [ -n "$WORDLIST" ]; then
        # Fuzz top 5 live hosts
        FUZZ_COUNT=0
        MAX_FUZZ=$([ "$QUICK_MODE" = "--quick" ] && echo 2 || echo 5)

        while IFS= read -r url && [ "$FUZZ_COUNT" -lt "$MAX_FUZZ" ]; do
            domain=$(printf '%s\n' "$url" |
          	sed -E 's|^https?://||; s|[/:].*||')

	    BASE_URL=$(printf '%s\n' "$url" |
      		sed -E 's|^(https?://[^/]+).*$|\1|')

	    log_step "Fuzzing: $BASE_URL"

            ffuf -u "${BASE_URL}/FUZZ" \
                -w "$WORDLIST" \
                -mc 200,301,302,403,405 \
                -ac \
                -t "$THREADS" \
                -rate "$RATE_LIMIT" \
                -sf \
                -timeout 10 \
                ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
                -o "$RECON_DIR/dirs/ffuf_${domain}.json" \
                -of json 2>/dev/null || true
            ((FUZZ_COUNT++))
        done < "$RECON_DIR/live/urls.txt"

        log_done "Directory fuzzing complete ($FUZZ_COUNT hosts)"
    else
        log_warn "No wordlist found — run: python3 tools/hunt.py --setup-wordlists"
    fi
else
    log_warn "ffuf not installed or no live hosts — skipping directory fuzzing"
fi
if ! phase_done 6; then
    mark_phase_done 6
    log_done "Phase 6 complete — checkpoint saved"
fi
fi

# ============================================================
# Phase 6.5: Config File Exposure Check
# ============================================================
echo ""
log_info "Phase 6.5: Config File Exposure Check"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 6.5; then
    log_info "Phase 6.5 already completed — skipping config flie exposure check"
else

if [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "Checking for exposed config files (env.js, app_env.js, .env, etc.)..."
    CONFIG_PATHS=(
        "/env.js"
        "/app_env.js"
        "/config.js"
        "/settings.js"
        "/.env"
        "/.env.local"
        "/.env.production"
        "/.env.development"
        "/config/env.js"
        "/static/env.js"
        "/assets/env.js"
    )

    mkdir -p "$RECON_DIR/exposure"
    : > "$RECON_DIR/exposure/config_files.txt"

    while IFS= read -r base_url; do
        for path in "${CONFIG_PATHS[@]}"; do
            STATUS=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "${base_url}${path}" 2>/dev/null || echo "000")
            if [ "$STATUS" = "200" ]; then
                CONTENT_TYPE=$(curl -sI --max-time 5 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "${base_url}${path}" 2>/dev/null | grep -i content-type | head -1)
                # Only flag if it returns JS/JSON/text (not HTML error pages)
                if echo "$CONTENT_TYPE" | grep -qiE '(javascript|json|text/plain)'; then
                    echo "[EXPOSED] ${base_url}${path}" >> "$RECON_DIR/exposure/config_files.txt"
                    log_vuln "Config exposed: ${base_url}${path}"
                fi
            fi
        done
    done < <(head -30 "$RECON_DIR/live/urls.txt")

    CONFIG_COUNT=$(wc -l < "$RECON_DIR/exposure/config_files.txt" 2>/dev/null | tr -d ' ')
    if [ "$CONFIG_COUNT" -gt 0 ]; then
        log_warn "Exposed config files: $CONFIG_COUNT"
    else
        log_done "Config files: clean"
    fi
else
    log_warn "No live hosts — skipping config check"
fi
if ! phase_done 6.5; then
    mark_phase_done 6.5
    log_done "Phase 6.5 complete — checkpoint saved"
fi
fi

# ============================================================
# Phase 7: Parameter Discovery
# ============================================================
echo ""
log_info "Phase 7: Parameter Discovery"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 7; then
    log_info "Phase 7 already completed — skipping parameter discovery"
else

if [ -s "$RECON_DIR/urls/with_params.txt" ]; then
    log_step "Extracting parameters from collected URLs..."

    # Extract parameter names (macOS compatible - no grep -P)
    sed -nE 's/.*[?&]([^=&]+)=.*/\1/p' "$RECON_DIR/urls/with_params.txt" 2>/dev/null \
        | sort | uniq -c | sort -rn > "$RECON_DIR/params/param_frequency.txt" 2>/dev/null || true

    # Get unique param names
    awk '{print $2}' "$RECON_DIR/params/param_frequency.txt" > "$RECON_DIR/params/unique_params.txt" 2>/dev/null || true
    log_done "Unique parameters: $(wc -l < "$RECON_DIR/params/unique_params.txt" 2>/dev/null || echo 0)"

    # Flag interesting params (potential injection points)
    grep -iE '(url|redirect|next|return|callback|dest|file|path|page|template|include|src|ref|uri|link|target|goto|out|view|dir|show|site|domain|rurl|return_to|continue|window|data|reference|to|img|load|doc|download)' \
        "$RECON_DIR/params/unique_params.txt" > "$RECON_DIR/params/interesting_params.txt" 2>/dev/null || true

    if [ -s "$RECON_DIR/params/interesting_params.txt" ]; then
        log_warn "Interesting params (potential vulns): $(wc -l < "$RECON_DIR/params/interesting_params.txt")"
        echo "      Params: $(head -5 "$RECON_DIR/params/interesting_params.txt" | tr '\n' ', ')"
    fi
else
    log_warn "No parameterized URLs found — skipping"
fi
if ! phase_done 7; then
    mark_phase_done 7
    log_done "Phase 7 complete — checkpoint saved"
fi
fi
# ============================================================
# Phase 7.5: Parameterized URL Corpus
# ============================================================
echo ""
log_info "Phase 7.5: Parameterized URL Corpus"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 7.5; then
    log_info "Phase 7.5 already completed — skipping parameter url corpus"
else

PARAM_URLS="$RECON_DIR/params/parameter_urls.txt"

if [ -s "$RECON_DIR/urls/with_params.txt" ]; then
    log_step "Saving unique parameterized URLs..."

    sort -u "$RECON_DIR/urls/with_params.txt" \
        > "$PARAM_URLS" 2>/dev/null || true

    PARAM_URL_COUNT=$(wc -l < "$PARAM_URLS" 2>/dev/null | tr -d ' ')

    log_done "Parameterized URLs: $PARAM_URL_COUNT"
    log_done "Saved: $PARAM_URLS"
else
    : > "$PARAM_URLS"
    log_warn "No parameterized URLs found"
fi
if ! phase_done 7.5; then
    mark_phase_done 7.5
    log_done "Phase 7.5 complete — checkpoint saved"
fi
fi
# ============================================================
# Phase 7.6: GF Candidate Classification
# ============================================================
echo ""
log_info "Phase 7.6: GF Candidate Classification"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 7.6; then
    log_info "Phase 7.6 already completed — skipping Gf Candidates classification"
else

GF_DIR="$RECON_DIR/gf"

mkdir -p "$GF_DIR"

if ! command -v gf &>/dev/null; then

    log_warn "gf not installed — skipping GF candidate classification"

elif [ ! -s "$PARAM_URLS" ]; then

    log_warn "No parameterized URLs available — skipping GF classification"

else

    log_step "Discovering installed GF patterns..."

    mapfile -t GF_PATTERNS < <(
        gf -list 2>/dev/null |
        sed '/^[[:space:]]*$/d' |
        sort -u
    )

    if [ "${#GF_PATTERNS[@]}" -eq 0 ]; then

        log_warn "No GF patterns available"

    else

        log_done "GF patterns available: ${#GF_PATTERNS[@]}"

        : > "$GF_DIR/all_candidates.txt"
        : > "$GF_DIR/pattern_summary.txt"

        for pattern in "${GF_PATTERNS[@]}"; do

            safe_pattern=$(printf '%s' "$pattern" |
                sed 's/[^a-zA-Z0-9._-]/_/g')

            OUTPUT_FILE="$GF_DIR/${safe_pattern}.txt"

            gf "$pattern" < "$PARAM_URLS" 2>/dev/null |
                sed '/^[[:space:]]*$/d' |
                sort -u \
                > "$OUTPUT_FILE" 2>/dev/null || true

            if [ -s "$OUTPUT_FILE" ]; then

                COUNT=$(wc -l < "$OUTPUT_FILE" | tr -d ' ')

                echo "$pattern $COUNT" \
                    >> "$GF_DIR/pattern_summary.txt"

                while IFS= read -r url; do
                    printf '[%s] %s\n' "$pattern" "$url"
                done < "$OUTPUT_FILE" \
                    >> "$GF_DIR/all_candidates.txt"

                log_warn "GF $pattern: $COUNT candidate URLs"

            else

                rm -f "$OUTPUT_FILE"

            fi

        done

        sort -u "$GF_DIR/all_candidates.txt" \
            -o "$GF_DIR/all_candidates.txt" 2>/dev/null || true

        TOTAL_GF=$(wc -l < "$GF_DIR/all_candidates.txt" 2>/dev/null | tr -d ' ')

        echo ""
        log_done "Total GF candidate classifications: $TOTAL_GF"
        log_done "GF results: $GF_DIR/"
        log_done "Combined candidates: $GF_DIR/all_candidates.txt"

    fi
fi
if ! phase_done 7.6; then
    mark_phase_done 7.6
    log_done "Phase 7.6 complete — checkpoint saved"
fi
fi
# ============================================================
# Phase 7.7: Per-Host Attack Surface Results
#
# Per-host output contains attack-surface candidates associated
# with hosts confirmed reachable by Phase 2 httpx.
#
# Parameter/JS URLs come from the collected URL corpus and are
# not re-requested in this phase.
#   - urls_parameters.txt
#   - js_urls.txt
#   - ffuf_results.txt
#   - gf/*
#
# Global reconnaissance results remain untouched.
# ============================================================
echo ""
log_info "Phase 7.7: Per-Host Attack Surface Results"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 7.7; then
    log_info "Phase 7.7 already completed — skipping per-host results"
else

HOSTS_DIR="$RECON_DIR/hosts"
mkdir -p "$HOSTS_DIR"

# ------------------------------------------------------------
# Helper: safely extract hostname from URL
# ------------------------------------------------------------
_extract_host() {
    printf '%s\n' "$1" |
        sed -E 's|^https?://||; s|/.*$||; s|:[0-9]+$||'
}

# ------------------------------------------------------------
# Phase 7.7 does not perform new HTTP requests.
#
# A URL is considered attack-ready only because its hostname
# already appeared in live/urls.txt from Phase 2 httpx probing.
#
# Historical URLs are filtered by hostname, not re-probed here.
# ------------------------------------------------------------
_is_live_url() {
    return 0
}

#-------------------------------------------------------------
# Helper: normalize a URL before processing
# ------------------------------------------------------------
_normalize_url() {
    printf '%s\n' "$1" |
        sed 's/\r$//' |
        sed 's/[[:space:]]*$//' |
        sed '/^[[:space:]]*$/d'
}

# ------------------------------------------------------------
# Get live hosts from existing HTTPX results.
#
# This intentionally uses live/urls.txt so we DO NOT create
# attack-surface directories for dead subdomains.
# ------------------------------------------------------------
if [ ! -s "$RECON_DIR/live/urls.txt" ]; then
    log_warn "No live hosts available — skipping per-host attack surface"
else

    LIVE_HOST_COUNT=0

    while IFS= read -r BASE_URL; do

        BASE_URL=$(_normalize_url "$BASE_URL")
        [ -z "$BASE_URL" ] && continue

        HOST=$(_extract_host "$BASE_URL")
        [ -z "$HOST" ] && continue

        HOST_DIR="$HOSTS_DIR/$HOST"
        GF_HOST_DIR="$HOST_DIR/gf"

        mkdir -p "$GF_HOST_DIR"

        # ----------------------------------------------------
        # Initialize ONLY the requested per-host outputs
        # ----------------------------------------------------
        PARAM_OUT="$HOST_DIR/urls_parameters.txt"
        JS_OUT="$HOST_DIR/js_urls.txt"
        FFUF_OUT="$HOST_DIR/ffuf_results.txt"
        GF_ALL="$GF_HOST_DIR/all_candidates.txt"

        : > "$PARAM_OUT"
        : > "$JS_OUT"
        : > "$FFUF_OUT"
        : > "$GF_ALL"

        LIVE_HOST_COUNT=$((LIVE_HOST_COUNT + 1))

        # ====================================================
        # A. PARAMETERIZED URLS
        #
        # Source: global URL corpus.
        # Filter to this exact hostname.
        # URLs are classified from the existing global corpus.
	# No HTTP requests are performed in Phase 7.7.
	# Host liveness comes from Phase 2's httpx results.
        # ====================================================
        if [ -s "$RECON_DIR/urls/all.txt" ]; then

            HOST_URLS_TMP="$HOST_DIR/.host_urls.tmp"

            : > "$HOST_URLS_TMP"

            awk -v h="$HOST" '
                {
                    url=$0
                    gsub(/\r/, "", url)

                    test=url
                    sub(/^https?:\/\//, "", test)

                    host=test
                    sub(/[\/?#].*$/, "", host)
                    sub(/:[0-9]+$/, "", host)

                    if (host == h)
                        print url
                }
            ' "$RECON_DIR/urls/all.txt" |
                sort -u > "$HOST_URLS_TMP"

            # Only parameterized URLs.
            grep '?' "$HOST_URLS_TMP" 2>/dev/null |
            	sort -u > "$PARAM_OUT"
	    
	    rm -f "$HOST_URLS_TMP"
	
	fi

        # ====================================================
        # B. JS URLS
        #
        # Extract only JS URLs belonging to this host and
        # verify that the JS URL itself is reachable.
        # ====================================================
        if [ -s "$RECON_DIR/urls/all.txt" ]; then

            HOST_JS_TMP="$HOST_DIR/.host_js.tmp"

            awk -v h="$HOST" '
                {
                    url=$0
                    gsub(/\r/, "", url)

                    test=url
                    sub(/^https?:\/\//, "", test)

                    host=test
                    sub(/[\/?#].*$/, "", host)
                    sub(/:[0-9]+$/, "", host)

                    if (host == h && url ~ /[.]js([?#].*)?$/)
                        print url
                }
            ' "$RECON_DIR/urls/all.txt" |
                sort -u > "$HOST_JS_TMP"

            sort -u "$HOST_JS_TMP" > "$JS_OUT"

	    rm -f "$HOST_JS_TMP"

	fi

        # ====================================================
        # C. FFUF RESULTS
        #
        # Existing FFUF JSON files are global. Extract results
        # belonging to THIS hostname only.
        #
        # Do NOT claim that every host was fuzzed. We only copy
        # actual FFUF discoveries already produced by Phase 6.
        # ====================================================
        if [ -d "$RECON_DIR/dirs" ]; then

            while IFS= read -r FFUF_FILE; do

                [ -f "$FFUF_FILE" ] || continue

                python3 - "$FFUF_FILE" "$HOST" <<'PY'
import json
import sys
from urllib.parse import urlparse

path = sys.argv[1]
wanted_host = sys.argv[2]

try:
    with open(path, "r", errors="replace") as f:
        data = json.load(f)
except Exception:
    sys.exit(0)

for result in data.get("results", []):
    url = result.get("url", "")
    if not url:
        continue

    try:
        host = urlparse(url).hostname or ""
    except Exception:
        continue

    if host.lower() == wanted_host.lower():
        print(url)
PY

            done < <(find "$RECON_DIR/dirs" -type f -name '*.json' 2>/dev/null) |
                sort -u > "$FFUF_OUT"

        fi

        # ====================================================
        # D. GF CANDIDATES
        #
        # IMPORTANT:
        # GF was already executed globally in Phase 7.6.
        # Phase 7.7 ONLY splits the existing global GF results
        # by hostname.
        #
        # NO GF execution happens here.
        # ====================================================

        if [ -s "$RECON_DIR/gf/all_candidates.txt" ]; then

            awk -v wanted="$HOST" '
                {
                    line=$0
                    url=$0

                    # Global GF format:
                    # [pattern] https://host/path?param=value
                    sub(/^\[[^]]+\][[:space:]]*/, "", url)

                    test=url
                    sub(/^https?:\/\//, "", test)

                    host=test
                    sub(/[\/?#].*$/, "", host)
                    sub(/:[0-9]+$/, "", host)

                    if (tolower(host) == tolower(wanted))
                        print line
                }
            ' "$RECON_DIR/gf/all_candidates.txt" |
                sort -u > "$GF_ALL"

            # Create per-pattern GF files from the already-generated
            # global candidates. No GF execution here.
            if [ -s "$GF_ALL" ]; then

                while IFS= read -r GF_LINE; do

                    PATTERN=$(printf '%s\n' "$GF_LINE" |
                        sed -n 's/^\[\([^]]*\)\].*/\1/p')

                    URL=$(printf '%s\n' "$GF_LINE" |
                        sed 's/^\[[^]]*\][[:space:]]*//')

                    [ -z "$PATTERN" ] && continue
                    [ -z "$URL" ] && continue

                    SAFE_PATTERN=$(printf '%s' "$PATTERN" |
                        sed 's/[^a-zA-Z0-9._-]/_/g')

                    printf '%s\n' "$URL" >> \
                        "$GF_HOST_DIR/${SAFE_PATTERN}.txt"

                done < "$GF_ALL"

                for GF_FILE in "$GF_HOST_DIR"/*.txt; do
                    [ -f "$GF_FILE" ] || continue
                    sort -u "$GF_FILE" -o "$GF_FILE"
                done

                : > "$GF_HOST_DIR/pattern_summary.txt"

                for GF_FILE in "$GF_HOST_DIR"/*.txt; do
                    [ -f "$GF_FILE" ] || continue

                    case "$GF_FILE" in
                        */pattern_summary.txt) continue ;;
                    esac

                    PATTERN=$(basename "$GF_FILE" .txt)
                    COUNT=$(wc -l < "$GF_FILE" | tr -d ' ')

                    printf '%s %s\n' "$PATTERN" "$COUNT" \
                        >> "$GF_HOST_DIR/pattern_summary.txt"
                done

            else
                : > "$GF_HOST_DIR/pattern_summary.txt"
            fi

        else
            : > "$GF_ALL"
            : > "$GF_HOST_DIR/pattern_summary.txt"
        fi

        # ====================================================
        # E. CLEAN EMPTY OUTPUTS
        #
        # Keep the directory clean. Remove files that contain
        # no attack-surface candidates.
        # ====================================================
        [ ! -s "$PARAM_OUT" ] && rm -f "$PARAM_OUT"
        [ ! -s "$JS_OUT" ] && rm -f "$JS_OUT"
        [ ! -s "$FFUF_OUT" ] && rm -f "$FFUF_OUT"

        if [ ! -s "$GF_ALL" ]; then
            rm -f "$GF_ALL"
        fi

        # Remove empty individual GF files.
        find "$GF_HOST_DIR" -type f -name '*.txt' -size 0 -delete 2>/dev/null || true

        # Remove GF directory if it contains no useful result.
        if ! find "$GF_HOST_DIR" -type f -name '*.txt' -print -quit 2>/dev/null |
            grep -q .; then
            rmdir "$GF_HOST_DIR" 2>/dev/null || true
        fi

        # Remove host directory if absolutely nothing was found.
        if ! find "$HOST_DIR" -type f -print -quit 2>/dev/null |
            grep -q .; then
            rmdir "$HOST_DIR" 2>/dev/null || true
            continue
        fi

        # ----------------------------------------------------
        # Host result summary
        # This is metadata only; no extra attack-surface files.
        # ----------------------------------------------------
        PARAM_COUNT=0
        JS_COUNT=0
        FFUF_COUNT=0
        GF_COUNT=0

        [ -f "$PARAM_OUT" ] &&
            PARAM_COUNT=$(wc -l < "$PARAM_OUT" | tr -d ' ')

        [ -f "$JS_OUT" ] &&
            JS_COUNT=$(wc -l < "$JS_OUT" | tr -d ' ')

        [ -f "$FFUF_OUT" ] &&
            FFUF_COUNT=$(wc -l < "$FFUF_OUT" | tr -d ' ')

        [ -f "$GF_ALL" ] &&
            GF_COUNT=$(wc -l < "$GF_ALL" | tr -d ' ')

                log_done "$HOST → params=$PARAM_COUNT js=$JS_COUNT ffuf=$FFUF_COUNT gf=$GF_COUNT"
    
    done < "$RECON_DIR/live/urls.txt"

    log_done "Per-host attack-surface processing complete: $LIVE_HOST_COUNT live hosts"

fi
if ! phase_done 7.7; then
    mark_phase_done 7.7
    log_done "Phase 7.7 complete — checkpoint saved"
fi
fi
# ============================================================
# Phase 8: CI/CD Workflow Scan (auto-detect GitHub org)
# ============================================================
log_info "Phase 8: CI/CD Workflow Scan"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 8; then
    log_info "Phase 8 already completed — skipping CI/CD scan"
else

GITHUB_ORGS=""
CICD_SCANNER="$(dirname "$0")/cicd_scanner.sh"

# Extract github.com/<org> patterns from recon data
for f in "$RECON_DIR/live/httpx_full.txt" "$RECON_DIR/js/endpoints.txt" "$RECON_DIR/urls/all.txt"; do
    if [ -f "$f" ]; then
        # macOS compatible - no grep -P (BSD grep lacks PCRE/\K support)
        GITHUB_ORGS="$GITHUB_ORGS $(grep -oE 'github\.com/[a-zA-Z0-9_-]+' "$f" 2>/dev/null | sed -E 's#.*github\.com/##' || true)"
    fi
done

# Deduplicate and limit to 5
GITHUB_ORGS=$(echo "$GITHUB_ORGS" | tr ' ' '\n' | grep -v '^$' | sort -u | head -5)

if [ -n "$GITHUB_ORGS" ] && [ -x "$CICD_SCANNER" ] && command -v sisakulint &>/dev/null; then
    for ORG in $GITHUB_ORGS; do
        log_info "CI/CD scan: org:$ORG"
        bash "$CICD_SCANNER" "org:$ORG" --output-dir "$RECON_DIR/cicd/$ORG/" || true
    done
else
    if [ -z "$GITHUB_ORGS" ]; then
        log_warn "GitHub org not detected — CI/CD scan skipped"
    elif ! command -v sisakulint &>/dev/null; then
        log_warn "sisakulint not installed — CI/CD scan skipped"
    fi
fi
if ! phase_done 8; then
    mark_phase_done 8
    log_done "Phase 8 complete — checkpoint saved"
fi
fi

# ============================================================
# Phase 9: Nuclei Vulnerability Sweep
# ============================================================
echo ""
log_info "Phase 9: Nuclei Vulnerability Sweep"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 9; then
    log_info "Phase 9 already completed — skipping Nuclei scan"
else

    NUCLEI_PHASE_SUCCESS=0

    NUCLEI_OUT="$RECON_DIR/nuclei"
    mkdir -p "$NUCLEI_OUT"

    # ------------------------------------------------------------
    # Nuclei template directory
    #
    # Override with:
    #   NUCLEI_TEMPLATES=/some/path ./recon_engine.sh ...
    #
    # Default location for this installation:
    #   /home/he3chan/payloads/nuclei-templates
    # ------------------------------------------------------------
    NUCLEI_TEMPLATES="${NUCLEI_TEMPLATES:-$HOME/payloads/nuclei-templates}"

    if ! command -v nuclei &>/dev/null; then

        log_warn "nuclei not installed — skipping Phase 9"

    elif [ ! -d "$NUCLEI_TEMPLATES" ]; then

        log_err "Nuclei template directory not found:"
        log_err "  $NUCLEI_TEMPLATES"
        log_warn "Phase 9 checkpoint NOT saved"

    else

        NUCLEI_TEMPLATE_COUNT=$(
            find "$NUCLEI_TEMPLATES" \
                -type f \
                \( -name '*.yaml' -o -name '*.yml' \) \
                2>/dev/null |
            wc -l |
            tr -d ' '
        )

        log_step "Nuclei templates: $NUCLEI_TEMPLATES"
        log_step "Nuclei templates available: $NUCLEI_TEMPLATE_COUNT"

        if [ "$NUCLEI_TEMPLATE_COUNT" -eq 0 ]; then

            log_err "No Nuclei YAML templates found"
            log_warn "Phase 9 checkpoint NOT saved"

        elif [ ! -s "$RECON_DIR/live/urls.txt" ]; then

            log_warn "No live hosts available for Nuclei"
            NUCLEI_PHASE_SUCCESS=1

        else

            # --------------------------------------------------------
            # Scan limits
            #
            # Full mode  = ALL live hosts
            # Quick mode = first 50 live hosts
            # --------------------------------------------------------
            NUC_LIMIT=$(
                [ "$QUICK_MODE" = "--quick" ] &&
                echo 50 ||
                echo 0
            )

            NUC_SEV=$(
                [ "$QUICK_MODE" = "--quick" ] &&
                echo "high,critical" ||
                echo "medium,high,critical"
            )

            NUC_TIMEOUT=$(
                [ "$QUICK_MODE" = "--quick" ] &&
                echo 600 ||
                echo 1800
            )

            if [ "$NUC_LIMIT" -gt 0 ]; then

                head -n "$NUC_LIMIT" \
                    "$RECON_DIR/live/urls.txt" \
                    > "$NUCLEI_OUT/targets.txt"

            else

                cp "$RECON_DIR/live/urls.txt" \
                    "$NUCLEI_OUT/targets.txt"

            fi

            TARGET_COUNT=$(
                wc -l < "$NUCLEI_OUT/targets.txt" |
                tr -d ' '
            )

            log_step "Nuclei targets: $TARGET_COUNT"
            log_step "Severity: $NUC_SEV"
            log_step "Timeout: ${NUC_TIMEOUT}s"

            NUC_RL="${NUC_RATE_LIMIT:-300}"
            NUC_C="${NUC_CONCURRENCY:-50}"
            NUC_BS="${NUC_BULK_SIZE:-50}"

            # --------------------------------------------------------
            # Template validation
            #
            # This is diagnostic only.
            #
            # A broken template should NOT make the entire template
            # collection unusable. Nuclei itself will report template
            # loading problems during the actual scan.
            # --------------------------------------------------------
            log_step "Checking Nuclei template set..."

            nuclei -validate \
                -t "$NUCLEI_TEMPLATES" \
                > "$NUCLEI_OUT/template-validation.log" \
                2>&1

            VALIDATE_EXIT=$?

            if [ "$VALIDATE_EXIT" -eq 0 ]; then

                log_ok "Nuclei template validation passed"

            else

                log_warn "Some Nuclei templates failed validation"
                log_warn "Validation log:"
                log_warn "  $NUCLEI_OUT/template-validation.log"
                log_warn "Continuing with Nuclei scan using the template directory"
            fi

            # --------------------------------------------------------
            # Clean old result files
            # --------------------------------------------------------
            rm -f \
                "$NUCLEI_OUT/findings.jsonl" \
                "$NUCLEI_OUT/critical.jsonl" \
                "$NUCLEI_OUT/high.jsonl" \
                "$NUCLEI_OUT/medium.jsonl" \
                "$NUCLEI_OUT/low.jsonl" \
                "$NUCLEI_OUT/info.jsonl"

            : > "$NUCLEI_OUT/nuclei.stdout.log"
            : > "$NUCLEI_OUT/nuclei.stderr.log"

            # --------------------------------------------------------
            # Run Nuclei
            # --------------------------------------------------------
            log_step "Running Nuclei..."

            timeout "$NUC_TIMEOUT" nuclei \
                -l "$NUCLEI_OUT/targets.txt" \
                -t "$NUCLEI_TEMPLATES" \
                -severity "$NUC_SEV" \
                -rl "$NUC_RL" \
                -c "$NUC_C" \
                -bs "$NUC_BS" \
                -silent \
                -stats \
                ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
                -jsonl \
                -o "$NUCLEI_OUT/findings.jsonl" \
                > "$NUCLEI_OUT/nuclei.stdout.log" \
                2> "$NUCLEI_OUT/nuclei.stderr.log"

            NUCLEI_EXIT=$?

            # --------------------------------------------------------
            # Interpret exit status
            # --------------------------------------------------------
            if [ "$NUCLEI_EXIT" -eq 0 ]; then

                log_ok "Nuclei scan completed successfully"
                NUCLEI_PHASE_SUCCESS=1

            elif [ "$NUCLEI_EXIT" -eq 124 ]; then

                log_warn "Nuclei scan timed out after ${NUC_TIMEOUT}s"
                log_warn "Phase 9 checkpoint NOT saved"
                log_warn "Resume will retry Nuclei."

            else

                log_err "Nuclei exited with status $NUCLEI_EXIT"
                log_warn "Nuclei stderr:"
                log_warn "  $NUCLEI_OUT/nuclei.stderr.log"
                log_warn "Phase 9 checkpoint NOT saved"
                log_warn "Resume will retry Nuclei."

            fi

            # --------------------------------------------------------
            # Process findings ONLY if the scan succeeded
            # --------------------------------------------------------
            if [ "$NUCLEI_PHASE_SUCCESS" -eq 1 ]; then

                if [ -s "$NUCLEI_OUT/findings.jsonl" ]; then

                    for sev in critical high medium low info; do

                        grep -F "\"severity\":\"$sev\"" \
                            "$NUCLEI_OUT/findings.jsonl" \
                            > "$NUCLEI_OUT/${sev}.jsonl" \
                            2>/dev/null || true

                        n=$(
                            wc -l < "$NUCLEI_OUT/${sev}.jsonl" |
                            tr -d ' '
                        )

                        if [ "$n" -gt 0 ]; then
                            log_done "Nuclei $sev: $n"
                        fi

                    done

                    TOTAL_NUCLEI=$(
                        wc -l < "$NUCLEI_OUT/findings.jsonl" |
                        tr -d ' '
                    )

                    log_warn "Nuclei findings: $TOTAL_NUCLEI"
                    log_done "Nuclei results: $NUCLEI_OUT/"

                else

                    log_ok "Nuclei completed successfully — no findings"

                    : > "$NUCLEI_OUT/critical.jsonl"
                    : > "$NUCLEI_OUT/high.jsonl"
                    : > "$NUCLEI_OUT/medium.jsonl"
                    : > "$NUCLEI_OUT/low.jsonl"
                    : > "$NUCLEI_OUT/info.jsonl"

                fi

            fi

        fi
    fi

    # ------------------------------------------------------------
    # Phase 9 checkpoint
    #
    # NEVER mark the phase complete after a failed/timeout scan.
    # ------------------------------------------------------------
    if [ "${NUCLEI_PHASE_SUCCESS:-0}" -eq 1 ]; then

        if ! phase_done 9; then
            mark_phase_done 9
            log_done "Phase 9 complete — checkpoint saved"
        fi

    else

        log_warn "Phase 9 was not completed successfully — checkpoint NOT saved"
        log_warn "Use --resume to retry Phase 9."

    fi

fi

# ============================================================
# Phase 10: Subdomain takeover quick-check (CNAME fingerprint grep)
# ============================================================
# ============================================================
# Phase 10: Subdomain takeover quick-check (CNAME fingerprint grep)
# ============================================================
echo ""
log_info "Phase 10: Subdomain Takeover Quick-Check"

if [ "$RESUME_MODE" -eq 1 ] && phase_done 10; then
    log_info "Phase 10 already completed — skipping subdomain takeover"
else

if command -v dig &>/dev/null && [ -s "$RECON_DIR/subdomains/all.txt" ]; then
    TAKEOVER_OUT="$RECON_DIR/takeover_candidates.txt"
    : > "$TAKEOVER_OUT"
    SUB_LIMIT=$([ "$QUICK_MODE" = "--quick" ] && echo 100 || echo 500)

    log_step "Resolving CNAMEs for top $SUB_LIMIT subdomains..."
    head -"$SUB_LIMIT" "$RECON_DIR/subdomains/all.txt" | while IFS= read -r host; do
        [ -z "$host" ] && continue
        cname=$(dig +short "$host" CNAME 2>/dev/null | head -1)
        [ -z "$cname" ] && continue
        # Match common claimable-service CNAME suffixes (extend list as needed)
        case "$cname" in
            *github.io.*|*herokuapp.com.*|*herokussl.com.*|\
            *s3.amazonaws.com.*|*s3-website*.amazonaws.com.*|\
            *azurewebsites.net.*|*cloudapp.net.*|*trafficmanager.net.*|\
            *shopify.com.*|\
            *wordpress.com.*|*ghost.io.*|*tumblr.com.*|\
            *pantheonsite.io.*|*surge.sh.*|*netlify.app.*|*vercel.app.*|\
            *zendesk.com.*|*helpjuice.com.*|*helpscout.net.*|*statuspage.io.*|\
            *fastly.net.*|*readme.io.*|*intercom.help.*)
                echo "$host  CNAME→ $cname" >> "$TAKEOVER_OUT" ;;
        esac
    done

    n=$(wc -l < "$TAKEOVER_OUT" | tr -d ' ')
    if [ "$n" -gt 0 ]; then
        log_warn "$n potential takeover candidate(s) — review $TAKEOVER_OUT"
        log_warn "Confirm with: ./tools/takeover_scanner.sh --recon $RECON_DIR"
    else
        log_done "Takeover quick-check: clean"
    fi
fi
if ! phase_done 10; then
    mark_phase_done 10
    log_done "Phase 10 complete — checkpoint saved"
fi
fi

# ============================================================
# Phase 11: Optional AI evidence triage (no active scanning)
# ============================================================
AI_PHASE_FAILED=0
if [ "$AI_MODE" -eq 1 ]; then
    echo ""
    log_info "Phase 11: Optional AI Evidence Triage"
    log_warn "Sending bounded, redacted recon summaries to $AI_PROVIDER; do not use if the program forbids external processing."
    if python3 "$SCRIPT_DIR/ai_report.py" \
        --recon-dir "$RECON_DIR" \
        --target "$TARGET" \
        --provider "$AI_PROVIDER" \
        --model "$AI_MODEL"; then
        mark_phase_done 11
        log_done "Phase 11 complete — per-domain AI reports saved"
    else
        AI_PHASE_FAILED=1
        log_warn "AI report phase failed; all non-AI recon results remain available. Use --resume --ai to retry."
    fi
fi

# ============================================================
# Summary
# ============================================================
echo ""
echo "============================================="
echo "  Recon Summary — $TARGET"
echo "  Completed: $(date)"
echo "============================================="
echo ""
echo "  Subdomains:        $(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/live/urls.txt" ] && \
echo "  Live hosts:        $(wc -l < "$RECON_DIR/live/urls.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/ports/open_ports.txt" ] && \
echo "  Open ports:        $(wc -l < "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/all.txt" ] && \
echo "  URLs collected:    $(wc -l < "$RECON_DIR/urls/all.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/with_params.txt" ] && \
echo "  Parameterized:     $(wc -l < "$RECON_DIR/urls/with_params.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/api_endpoints.txt" ] && \
echo "  API endpoints:     $(wc -l < "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/js/endpoints.txt" ] && \
echo "  JS endpoints:      $(wc -l < "$RECON_DIR/js/endpoints.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/params/unique_params.txt" ] && \
echo "  Unique params:     $(wc -l < "$RECON_DIR/params/unique_params.txt" 2>/dev/null || echo 0)"

[ -d "$RECON_DIR/cicd" ] && \
echo "  CI/CD findings:   $(find "$RECON_DIR/cicd" -name 'scan_results.txt' -exec grep -c '\.github/workflows/' {} + 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}')"

[ -f "$RECON_DIR/nuclei/findings.jsonl" ] && \
echo "  Nuclei hits:       $(wc -l < "$RECON_DIR/nuclei/findings.jsonl" | tr -d ' ')"
[ -f "$RECON_DIR/takeover_candidates.txt" ] && \
echo "  Takeover candidates: $(wc -l < "$RECON_DIR/takeover_candidates.txt" | tr -d ' ')"
[ -f "$RECON_DIR/ai/report.json" ] && \
echo "  AI domain reports:  $(find "$RECON_DIR/ai/domains" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"

echo ""
echo "  Results: $RECON_DIR/"
echo "============================================="

if [ "$AI_PHASE_FAILED" -eq 1 ]; then
    exit 2
fi
