#!/bin/sh

python_is_usable() {
    "$@" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
        >/dev/null 2>&1
}

# The command of hooks.json that adds the notes, the only one whose plain output gets there.
is_start_hook() {
    case "$#:${1-}" in 1:*/session_start.py) return 0 ;; esac
    return 1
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
    if is_start_hook "$@"; then
        # A host adds the output to the conversation only when the hook ends with 0.
        printf '%s\n' "[agentic-vault] Python 3.10 이상을 찾지 못해 볼트의 인계를 이 대화에 넣지 못했다. \
이 사실을 사용자에게 먼저 알린다. 무엇을 어디에 설치할지는 사용자가 정한다."
        exit 0
    fi
    exit 127
}

is_absolute() {
    case $1 in /* | [A-Za-z]:[\\/]*) return 0 ;; esac
    return 1
}

# A folder inside a vault gets this line instead of the notes. It can hold work of its own, such as
# a code repository, so the line must be right to ignore.
name_the_vault_above() {
    CDPATH= cd -- "${project:-.}" 2>/dev/null || return
    folder=$PWD
    for level in 1 2 3 4 5 6 7 8 9 10 11 12; do
        # Stop at the top of a drive or share: //server/share has no folder above it, and asking
        # for one would look up another share or server.
        case $folder in
            //*/*/* | /[!/]*/* | [!/]*/*) folder=${folder%/*} ;;
            *) return ;;
        esac
        [ -f "$folder/00-meta/vault-config.json" ] || continue
        name=" '${folder##*/}'"
        case $name in *[[:cntrl:]]*) name= ;; esac  # it could start a line of its own
        printf '%s\n' "[agentic-vault] 이 폴더는 볼트$name 안에 있는 하위 폴더라서 인계를 넣지 않았다. \
사용자가 볼트 작업을 이어 가려 하면 볼트의 맨 위 폴더에서 세션을 열라고 알린다. 다른 작업이면 이 줄을 무시한다."
        return
    done
}

# Whether this user may look into a folder that has something in it.
shows_an_entry() {
    for entry in "$1"/*; do
        [ -e "$entry" ] && return 0
    done
    return 1
}

# The commands of hooks.json ask this first, with built-ins alone: a session in any other folder
# starts no program and hears nothing about a missing Python.
leave_unless_vault() {
    # The folder that the programs take. They drop blanks around the value, too: here only until it
    # names a folder, because some shells see a blank in the last byte of a Korean name (LC_ALL=C).
    project=${CLAUDE_PROJECT_DIR-}
    while ! [ -d "$project" ]; do
        case $project in
            [[:space:]]*) project=${project#?} ;;
            *[[:space:]]) project=${project%?} ;;
            *) break ;;
        esac
    done
    [ -f "${project:-.}/00-meta/vault-config.json" ] && return
    # That is also the answer when this user may not look into 00-meta. The programs of the session
    # start can tell the difference and say so; a record could not be written there.
    if [ $# = 1 ] && [ -d "${project:-.}/00-meta" ] && ! shows_an_entry "${project:-.}/00-meta"; then
        return
    fi
    if is_start_hook "$@"; then name_the_vault_above; fi
    exit 0
}

# At PreCompact and SessionEnd the host waits only briefly and then stops the hook, often before
# Python has started. So this shell reads the event with built-ins alone and leaves the record to a
# process of its own, which holds no descriptor of the host. Nobody sees what that process prints.
record_in_background() {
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

# A call with --vault or --host antigravity finds its vault itself and goes straight to Python.
case "$#:${2-}:${3-}" in
    1::) leave_unless_vault "$@" ;;
    3:--event:PreCompact | 3:--event:SessionEnd)
        leave_unless_vault "$@"
        record_in_background "$@"
        ;;
esac

# vault_healthcheck.py then answers in the form that a host passes on from a hook.
AGENTIC_VAULT_HOOK=1
export AGENTIC_VAULT_HOOK
run_python "$@"
