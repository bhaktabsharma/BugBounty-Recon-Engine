#!/usr/bin/env bash
# =============================================================================
# HE3CHAN RECON — Terminal UI
# =============================================================================
#
# Shared terminal banner for HE3CHAN reconnaissance tools.
#
# Usage:
#   source ./banner.sh
#   he3chan_banner "example.com" "FULL" "NEW" "ANONYMOUS"
#
# Supported:
#   Mode:  FULL | QUICK
#   State: NEW | RUNNING | RESUME
#   Auth:  ANONYMOUS | ENABLED
#
# Environment:
#   NO_COLOR              Disable ANSI colors
#   BBHUNT_BANNER_SHOWN   Prevent duplicate banners
#   BBHUNT_NO_BANNER      Disable banner
#
# Bash compatibility:
#   Bash 3.2+
# =============================================================================


_he3chan_color_enabled() {
    [ -n "${NO_COLOR:-}" ] && return 1
    [ -t 1 ] || return 1
    return 0
}


_he3chan_should_skip() {
    [ -n "${BBHUNT_BANNER_SHOWN:-}" ] && return 0
    [ -n "${BBHUNT_NO_BANNER:-}" ] && return 0
    [ -t 1 ] || return 0
    return 1
}


# Remove ANSI escape sequences and return visible character count.
_he3chan_visible_length() {
    local text="$1"

    text="$(printf '%s' "$text" | sed $'s/\033\\[[0-9;]*[[:alpha:]]//g')"

    printf '%s' "${#text}"
}


# Print one correctly padded content row.
_he3chan_line() {
    local text="$1"
    # Content width between the two inner border columns: 74-col frame minus
    # the leading "  │  " and trailing "│" the row format already prints.
    local width=68
    local visible_len
    local padding

    visible_len="$(_he3chan_visible_length "$text")"
    padding=$((width - visible_len))

    [ "$padding" -lt 0 ] && padding=0

    printf '  %s│%s  %s%*s%s│%s\n' \
        "$ACCENT" \
        "$NC" \
        "$text" \
        "$padding" \
        "" \
        "$ACCENT" \
        "$NC"
}


_he3chan_separator() {
    printf '  %s├──────────────────────────────────────────────────────────────────────┤%s\n' \
        "$ACCENT" \
        "$NC"
}


_he3chan_top_border() {
    printf '  %s┌──────────────────────────────────────────────────────────────────────┐%s\n' \
        "$ACCENT" \
        "$NC"
}


_he3chan_bottom_border() {
    printf '  %s└──────────────────────────────────────────────────────────────────────┘%s\n' \
        "$ACCENT" \
        "$NC"
}


he3chan_banner() {

    local target="${1:-unknown}"
    local mode="${2:-FULL}"
    local state="${3:-NEW}"
    local auth_state="${4:-ANONYMOUS}"

    if _he3chan_should_skip; then
        return 0
    fi


    # -------------------------------------------------------------------------
    # Colors
    # -------------------------------------------------------------------------

    if _he3chan_color_enabled; then
        ACCENT=$'\033[38;5;81m'
        CYAN=$'\033[36m'
        DIM=$'\033[2m'
        BOLD=$'\033[1m'
        GREEN=$'\033[32m'
        YELLOW=$'\033[33m'
        NC=$'\033[0m'
    else
        ACCENT=''
        CYAN=''
        DIM=''
        BOLD=''
        GREEN=''
        YELLOW=''
        NC=''
    fi


    # -------------------------------------------------------------------------
    # Mode
    # -------------------------------------------------------------------------

    case "$mode" in
        [Qq][Uu][Ii][Cc][Kk])
            mode_display="QUICK"
            ;;
        *)
            mode_display="FULL"
            ;;
    esac


    # -------------------------------------------------------------------------
    # State
    # -------------------------------------------------------------------------

    case "$state" in
        [Rr][Ee][Ss][Uu][Mm][Ee]|\
        [Rr][Ee][Ss][Uu][Mm][Ii][Nn][Gg])
            state_display="RESUME"
            state_color="$YELLOW"
            ;;

        [Rr][Uu][Nn][Nn][Ii][Nn][Gg])
            state_display="RUNNING"
            state_color="$GREEN"
            ;;

        *)
            state_display="NEW"
            state_color="$CYAN"
            ;;
    esac


    # -------------------------------------------------------------------------
    # Authentication
    # -------------------------------------------------------------------------

    case "$auth_state" in
        [Ee][Nn][Aa][Bb][Ll][Ee][Dd]|\
        [Aa][Uu][Tt][Hh]|\
        [Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ee][Dd])
            auth_display="ENABLED"
            auth_color="$GREEN"
            ;;

        *)
            auth_display="ANONYMOUS"
            auth_color="$DIM"
            ;;
    esac


    # -------------------------------------------------------------------------
    # Render
    # -------------------------------------------------------------------------

    echo

    _he3chan_top_border

    _he3chan_line "${BOLD}HE3CHAN RECON${NC}"
    _he3chan_line "${DIM}Attack Surface Reconnaissance Engine${NC}"

    _he3chan_separator

    _he3chan_line "TARGET     ${BOLD}${target}${NC}"
    _he3chan_line "MODE       ${mode_display}"
    _he3chan_line "STATE      ${state_color}${state_display}${NC}"
    _he3chan_line "AUTH       ${auth_color}${auth_display}${NC}"

    _he3chan_separator

    _he3chan_line "${BOLD}PIPELINE${NC}"

    _he3chan_line \
        "${CYAN}01${NC} DISCOVER   ${DIM}→${NC}   ${CYAN}02${NC} PROBE      ${DIM}→${NC}   ${CYAN}03${NC} ENUMERATE"

    _he3chan_line \
        "${CYAN}04${NC} CRAWL      ${DIM}→${NC}   ${CYAN}05${NC} ANALYZE    ${DIM}→${NC}   ${CYAN}06${NC} DETECT"

    _he3chan_line \
        "${CYAN}07${NC} REPORT     ${DIM}→${NC}   ${CYAN}08${NC} CHECKPOINT ${DIM}→${NC}   ${CYAN}09${NC} COMPLETE"

    _he3chan_bottom_border

    echo

    export BBHUNT_BANNER_SHOWN=1

    return 0
}
