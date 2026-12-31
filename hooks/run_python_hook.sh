#!/bin/sh

python_is_usable() {
    "$@" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
        >/dev/null 2>&1
}

run_python() {
    if command -v python >/dev/null 2>&1 && python_is_usable python; then
        exec python "$@"
    fi

    if command -v python3 >/dev/null 2>&1 && python_is_usable python3; then
        exec python3 "$@"
    fi

    if command -v py >/dev/null 2>&1 && python_is_usable py -3; then
        exec py -3 "$@"
    fi

    printf '%s\n' 'agentic-vault: Python 3.10 or newer is required' >&2
    exit 127
}

is_absolute() {
    case $1 in /* | [A-Za-z]:[\\/]*) return 0 ;; esac
    return 1
}

# At PreCompact and SessionEnd the host waits only briefly and then stops the hook, often before
# Python has started. So this shell reads the event with built-ins alone and leaves the record to a
# process of its own, which holds no descriptor of the host. Nobody sees what that process prints.
record_in_background() {
    # The folder session_checkpoint.py takes; it drops blanks around the value, too.
    project=${CLAUDE_PROJECT_DIR-}
    project=${project#"${project%%[![:space:]]*}"}
    project=${project%"${project##*[![:space:]]}"}
    [ -f "${project:-.}/00-meta/vault-config.json" ] || exit 0

    event=
    while IFS= read -r line; do
        event="$event$line
"
        [ "${#event}" -le 65536 ] || exit 0  # session_checkpoint.py refuses more (MAX_EVENT_BYTES)
    done
    event=$event$line  # a last line without a newline

    (
        trap '' HUP
        # Windows neither deletes nor renames the current folder of a running program.
        if is_absolute "$1" && is_absolute "$project"; then cd /; fi
        printf '%s' "$event" | run_python "$@"
    ) </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
    exit 0
}

case "$#:${2-}:${3-}" in
    3:--event:PreCompact | 3:--event:SessionEnd) record_in_background "$@" ;;
esac

# vault_healthcheck.py then answers in the form that a host passes on from a hook.
AGENTIC_VAULT_HOOK=1
export AGENTIC_VAULT_HOOK
run_python "$@"
