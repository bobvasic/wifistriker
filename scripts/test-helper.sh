#!/usr/bin/env bash
# Exercises packaging/wifistriker-privileged against stub wireless tools.
#
# The helper insists on running as root, so the suite runs it directly when
# already root, through passwordless sudo when that is available (CI), or
# inside an unprivileged user namespace with bwrap. Four constants are changed
# in the copy under test: the tool search path, the sysfs root, the staging
# root, and the stop grace period. The host's network stack is never touched.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
helper_source="$repo_root/packaging/wifistriker-privileged"

if [ "$(id -u)" -eq 0 ]; then
    runner=direct
elif sudo -n true 2>/dev/null; then
    runner=sudo
elif command -v bwrap >/dev/null 2>&1 &&
    bwrap --unshare-user --uid 0 --gid 0 --bind / / --dev /dev --proc /proc true 2>/dev/null; then
    runner=bwrap
elif [ "${WIFISTRIKER_TEST_HELPER_REQUIRED:-0}" = "1" ]; then
    printf '%s\n' "Helper tests need root, passwordless sudo, or bwrap." >&2
    exit 1
else
    printf '%s\n' "Helper tests skipped: no root, passwordless sudo, or bwrap available."
    exit 0
fi

as_root() {
    case "$runner" in
        direct) "$@" ;;
        sudo) sudo -n "$@" ;;
        bwrap) bwrap --unshare-user --uid 0 --gid 0 --bind / / --dev /dev --proc /proc -- "$@" ;;
    esac
}

work=$(mktemp -d "${TMPDIR:-/tmp}/wifistriker-helper-test.XXXXXX")
cleanup() {
    # Closing the pipe ends a session that is still running.
    exec 9>&-
    rm -rf "$work" 2>/dev/null || as_root rm -rf "$work" || true
}
trap cleanup EXIT

stubs=$work/stubs
state=$work/state
sysfs=$work/sys/class/net
workspace=$work/workspace
mkdir -p "$stubs" "$state" "$work/staging" "$workspace" \
    "$sysfs/wlan-test/phy80211/rfkill0" "$sysfs/wlan-busy/phy80211" "$sysfs/eth-test"
printf '0\n' > "$sysfs/wlan-test/phy80211/rfkill0/hard"
printf '0\n' > "$sysfs/wlan-test/phy80211/rfkill0/soft"
printf '7\n' > "$sysfs/wlan-test/phy80211/rfkill0/index"

sed \
    -e "s|^PATH=/usr/sbin:/usr/bin:/sbin:/bin\$|PATH=$stubs:/usr/sbin:/usr/bin:/sbin:/bin|" \
    -e "s|^SYSFS_NET=/sys/class/net\$|SYSFS_NET=$sysfs|" \
    -e "s|^STAGING_ROOT=/var/tmp\$|STAGING_ROOT=$work/staging|" \
    -e "s|^STOP_GRACE_SECONDS=15\$|STOP_GRACE_SECONDS=2|" \
    "$helper_source" > "$work/helper"
changed=$(diff "$helper_source" "$work/helper" | grep -c '^>' || true)
[ "$changed" -eq 4 ] || {
    printf '%s\n' "Expected to adjust 4 helper constants for the test, adjusted $changed." >&2
    exit 1
}

cat > "$stubs/iw" <<'EOF'
#!/bin/sh
# The helper's umask would hide what this stub records from the test when the
# helper really runs as another user.
umask 022
state=$(dirname "$0")/../state
printf 'iw %s\n' "$*" >> "$state/calls.log"
if [ "$1" = dev ] && [ "$3" = info ]; then
    type=managed
    [ ! -f "$state/type.$2" ] || type=$(cat "$state/type.$2")
    printf 'Interface %s\n\tifindex 3\n\ttype %s\n' "$2" "$type"
    exit 0
fi
if [ "$1" = dev ] && [ "$3" = set ] && [ "$4" = type ]; then
    [ ! -f "$state/iw.fail-set-$5" ] || exit 1
    printf '%s\n' "$5" > "$state/type.$2"
    exit 0
fi
exit 1
EOF

cat > "$stubs/ip" <<'EOF'
#!/bin/sh
state=$(dirname "$0")/../state
printf 'ip %s\n' "$*" >> "$state/calls.log"
if [ "$1" = route ]; then
    [ ! -f "$state/ip.fail-route" ] || exit 1
    [ ! -f "$state/routes" ] || cat "$state/routes"
fi
if [ "$1" = link ] && [ -f "$state/ip.slow" ]; then
    sleep 1
fi
exit 0
EOF

cat > "$stubs/cp" <<'EOF'
#!/bin/sh
# The real cp, behind a slow disk when a test asks for one.
state=$(dirname "$0")/../state
if [ -f "$state/cp.slow" ]; then
    : > "$state/cp.started"
    sleep 2
fi
PATH=/usr/bin:/bin
exec cp "$@"
EOF

cat > "$stubs/rm" <<'EOF'
#!/bin/sh
# The real rm, behind a slow disk when a test asks for one.
state=$(dirname "$0")/../state
if [ -f "$state/rm.slow" ]; then
    : > "$state/rm.started"
    sleep 2
fi
PATH=/usr/bin:/bin
exec rm "$@"
EOF

cat > "$stubs/nmcli" <<'EOF'
#!/bin/sh
state=$(dirname "$0")/../state
printf 'nmcli %s\n' "$*" >> "$state/calls.log"
if [ "$1" = -t ]; then
    [ ! -f "$state/nmcli.fail-status" ] || exit 8
    [ ! -f "$state/nm-status" ] || cat "$state/nm-status"
fi
exit 0
EOF

cat > "$stubs/rfkill" <<'EOF'
#!/bin/sh
state=$(dirname "$0")/../state
printf 'rfkill %s\n' "$*" >> "$state/calls.log"
exit 0
EOF

cat > "$stubs/airodump-ng" <<'EOF'
#!/bin/sh
state=$(dirname "$0")/../state
printf 'airodump-ng %s\n' "$*" >> "$state/calls.log"
mode=normal
[ ! -f "$state/airodump.mode" ] || mode=$(cat "$state/airodump.mode")
if [ "${1:-}" = --help ]; then
    printf '%s\n' "usage: airodump-ng <options> <interface>[,<interface>,...]"
    [ "$mode" = nobackground ] ||
        printf '%s\n' "      --background <enable> : Override background detection."
    exit 0
fi
prefix=
format=
previous=
for argument in "$@"; do
    case "$previous" in
        --write) prefix=$argument ;;
        --output-format) format=$argument ;;
    esac
    previous=$argument
done
if [ "$mode" = fail ]; then
    printf '%s\n' "stub airodump-ng: interface failure" >&2
    exit 1
fi
# Like the real program, this one leaves on TERM and dies of a HUP that it
# was not started ignoring.
if [ "$mode" = stubborn ]; then
    trap '' INT TERM
elif [ "$mode" = careful ]; then
    # Needs a moment to finish its files once it is told to leave.
    trap 'trap "" TERM; sleep 1; printf "complete\r\n" >> "$prefix-01.csv"; exit 0' TERM
else
    trap 'exit 0' TERM
fi
if [ "$mode" = slow ]; then
    # An adapter that takes a while before the first file appears.
    sleep 5 &
    wait "$!" || true
fi
printf 'BSSID, First time seen, Last time seen, channel\r\n' > "$prefix-01.csv"
case "$format" in
    *pcap*) printf 'stub capture' > "$prefix-01.cap" ;;
esac
if [ "$mode" = rmworkspace ]; then
    rm -rf "$(cat "$state/workspace-path")"
fi
while :; do
    sleep 1 &
    wait "$!" || true
done
EOF
chmod 0755 "$stubs"/*

checks=0
failed() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}
passed() {
    checks=$((checks + 1))
    printf 'ok %s - %s\n' "$checks" "$*"
}

reset_state() {
    rm -f "$state"/calls.log "$state"/type.* "$state"/routes "$state"/nm-status \
        "$state"/airodump.mode "$state"/iw.fail-* "$state"/ip.fail-* "$state"/nmcli.fail-* \
        "$state"/ip.slow "$state"/cp.slow "$state"/cp.started \
        "$state"/rm.slow "$state"/rm.started
    printf '0\n' > "$sysfs/wlan-test/phy80211/rfkill0/soft"
    printf '0\n' > "$sysfs/wlan-test/phy80211/rfkill0/hard"
    # Created here so that it belongs to the test, whoever the stubs run as.
    : > "$state/calls.log"
    mkdir -p "$workspace"
}

run_helper() {
    as_root sh "$work/helper" "$@" </dev/null
}

# expect_refusal DESCRIPTION MESSAGE HELPER_ARGUMENTS...
expect_refusal() {
    description=$1
    message=$2
    shift 2
    set +e
    output=$(run_helper "$@" 2>&1)
    status=$?
    set -e
    [ "$status" -ne 0 ] || failed "$description: expected a refusal, got success ($output)"
    grep -Fq -- "$message" <<<"$output" ||
        failed "$description: expected '$message', got: $output"
    passed "$description"
}

expect_call() {
    grep -Fxq -- "$1" "$state/calls.log" || failed "missing call: $1 ($(cat "$state/calls.log"))"
}

refuse_call() {
    [ -r "$state/calls.log" ] || failed "the record of calls cannot be read"
    if grep -Fq -- "$1" "$state/calls.log"; then
        failed "unexpected call matching: $1 ($(cat "$state/calls.log"))"
    fi
}

wait_for() {
    # wait_for SECONDS COMMAND...
    limit=$(($1 * 10))
    shift
    waited=0
    until "$@" 2>/dev/null; do
        waited=$((waited + 1))
        [ "$waited" -lt "$limit" ] || return 1
        sleep 0.1
    done
}

# start_session NAME HELPER_ARGUMENTS...
# Standard input is a FIFO whose write end stays open on descriptor 9 until
# the test closes it, exactly like the pipe the application holds.
start_session() {
    session=$1
    shift
    rm -f "$work/$session.fifo" "$work/$session.pid"
    mkfifo "$work/$session.fifo"
    # The quoted text is a script for the shell that becomes the helper.
    # shellcheck disable=SC2016
    as_root sh -c 'printf "%s\n" "$$" > "$1"; shift; exec sh "$@"' sh \
        "$work/$session.pid" "$work/helper" "$@" \
        < "$work/$session.fifo" > "$work/$session.out" 2> "$work/$session.err" &
    session_job=$!
    exec 9> "$work/$session.fifo"
    started_at=$(date +%s)
}

finish_session() {
    set +e
    wait "$session_job"
    session_status=$?
    set -e
    exec 9>&-
    session_seconds=$(($(date +%s) - started_at))
}

signal_helper() {
    pid=$(cat "$work/$session.pid")
    kill "-$1" "$pid" 2>/dev/null || as_root kill "-$1" "$pid"
}

# signal_group SIGNAL
# Delivers SIGNAL to everything the helper has started in its own process
# group and then to the helper itself, as a terminal that goes away does.
# The helper comes last, so that the test also covers what the signal does
# to the programs the helper is waiting for.
signal_group() {
    pid=$(cat "$work/$session.pid")
    members=$(ps -e -o pid=,ppid=,pgid= | awk -v helper="$pid" '
        { parent[$1] = $2; group[$1] = $3 }
        END {
            for (candidate in parent) {
                ancestor = parent[candidate]
                while (ancestor != helper && (ancestor in parent)) {
                    ancestor = parent[ancestor]
                }
                if (ancestor == helper && group[candidate] == group[helper]) {
                    printf "%s ", candidate
                }
            }
        }')
    # A list of process IDs, split on purpose.
    # shellcheck disable=SC2086
    if [ "$runner" = sudo ]; then
        as_root kill "-$1" $members "$pid" || true
    else
        kill "-$1" $members "$pid" 2>/dev/null || true
    fi
}

session_has_ended() {
    job_state=$(ps -o stat= -p "$session_job" 2>/dev/null) || return 0
    case "$job_state" in
        ""|Z*) return 0 ;;
        *) return 1 ;;
    esac
}

# finish_session_within SECONDS
# finish_session for a session that a defect could leave running for good.
finish_session_within() {
    if ! wait_for "$1" session_has_ended; then
        signal_group KILL
        failed "the session did not end within $1 seconds"
    fi
    finish_session
}

link_went_down_twice() {
    [ "$(grep -Fxc "ip link set wlan-test down" "$state/calls.log")" -ge 2 ]
}

staging_is_empty() {
    [ -z "$(as_root ls -A "$work/staging")" ]
}

owner_of() {
    # Inside a user namespace the test user appears as root; compare with
    # what the helper considers the caller instead of a fixed number.
    stat -c %u "$1"
}

# --- protocol and dispatch -------------------------------------------------

reset_state
expect_refusal "no arguments" "protocol mismatch"
expect_refusal "previous protocol" "protocol mismatch" scan wlan-test 60 "$workspace/scan-old"
expect_refusal "unknown action" "unsupported action or argument count" protocol-2 shell
expect_refusal "wrong argument count" "unsupported action or argument count" \
    protocol-2 scan wlan-test 60

# --- interface validation ----------------------------------------------------

expect_refusal "option-like interface" "invalid wireless interface name" protocol-2 monitor-start -h
expect_refusal "parent-directory interface" "invalid wireless interface name" protocol-2 monitor-stop ..
expect_refusal "interface with a slash" "invalid wireless interface name" \
    protocol-2 monitor-start wlan/test
expect_refusal "over-long interface" "invalid wireless interface name" \
    protocol-2 monitor-start wlan-test-too-long
expect_refusal "missing interface" "not a wireless interface" protocol-2 monitor-start wlan-none
expect_refusal "wired interface" "not a wireless interface" protocol-2 monitor-stop eth-test
refuse_call "link set"

# --- monitor-start -----------------------------------------------------------

reset_state
printf 'default via 10.0.0.1 dev wlan-test proto dhcp metric 600\n' > "$state/routes"
expect_refusal "monitor-start on the default route" "default-route interface" \
    protocol-2 monitor-start wlan-test
refuse_call "set type"

reset_state
printf 'wlan-test:connected\nlo:unmanaged\n' > "$state/nm-status"
expect_refusal "monitor-start on a connected interface" "active interface" \
    protocol-2 monitor-start wlan-test
refuse_call "set type"

reset_state
: > "$state/nmcli.fail-status"
expect_refusal "monitor-start when NetworkManager cannot answer" "cannot ask NetworkManager" \
    protocol-2 monitor-start wlan-test
refuse_call "set type"

reset_state
: > "$state/ip.fail-route"
expect_refusal "monitor-start when routes cannot be read" "cannot read the routing table" \
    protocol-2 monitor-start wlan-test
refuse_call "set type"

reset_state
printf 'wlan-test:disconnected\nwlan-busy:connected\n' > "$state/nm-status"
printf '1\n' > "$sysfs/wlan-test/phy80211/rfkill0/soft"
run_helper protocol-2 monitor-start wlan-test
expect_call "nmcli device set wlan-test managed no"
expect_call "rfkill unblock 7"
expect_call "ip link set wlan-test down"
expect_call "iw dev wlan-test set type monitor"
expect_call "ip link set wlan-test up"
[ "$(cat "$state/type.wlan-test")" = monitor ] || failed "interface did not enter monitor mode"
passed "monitor-start switches an idle adapter"

reset_state
printf '1\n' > "$sysfs/wlan-test/phy80211/rfkill0/hard"
expect_refusal "monitor-start on a hardware-blocked radio" "hardware-blocked" \
    protocol-2 monitor-start wlan-test
expect_call "nmcli device set wlan-test managed yes"
passed "monitor-start hands the adapter back after a failure"

reset_state
: > "$state/iw.fail-set-monitor"
set +e
run_helper protocol-2 monitor-start wlan-test >/dev/null 2>&1
status=$?
set -e
[ "$status" -ne 0 ] || failed "monitor-start should fail when iw cannot set monitor mode"
expect_call "iw dev wlan-test set type managed"
expect_call "nmcli device set wlan-test managed yes"
passed "monitor-start restores managed mode when the switch fails"

# --- monitor-stop ------------------------------------------------------------

reset_state
printf 'default via 10.0.0.1 dev wlan-busy proto dhcp\n' > "$state/routes"
expect_refusal "monitor-stop on the live default-route interface" "carries a live connection" \
    protocol-2 monitor-stop wlan-busy
refuse_call "link set"

reset_state
printf 'wlan-busy:connected\n' > "$state/nm-status"
expect_refusal "monitor-stop on a connected managed interface" "carries a live connection" \
    protocol-2 monitor-stop wlan-busy
refuse_call "link set"

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf '1\n' > "$sysfs/wlan-test/phy80211/rfkill0/hard"
: > "$state/nmcli.fail-status"
run_helper protocol-2 monitor-stop wlan-test
expect_call "ip link set wlan-test down"
expect_call "iw dev wlan-test set type managed"
expect_call "ip link set wlan-test up"
expect_call "nmcli device set wlan-test managed yes"
passed "monitor-stop restores a monitor adapter even when the radio is blocked"

reset_state
run_helper protocol-2 monitor-stop wlan-test
expect_call "iw dev wlan-test set type managed"
passed "monitor-stop is repeatable on an idle managed adapter"

# --- monitor actions while the terminal goes away ------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
: > "$state/ip.slow"
start_session unplug protocol-2 monitor-stop wlan-test
wait_for 15 grep -Fxq "ip link set wlan-test down" "$state/calls.log" ||
    failed "the reset did not start"
signal_group HUP
finish_session_within 30
[ "$session_status" -eq 0 ] ||
    failed "monitor-stop during a hangup exited $session_status: $(cat "$work/unplug.err")"
expect_call "iw dev wlan-test set type managed"
expect_call "ip link set wlan-test up"
expect_call "nmcli device set wlan-test managed yes"
passed "monitor-stop runs to its end when the terminal goes away meanwhile"

reset_state
: > "$state/ip.slow"
start_session twice protocol-2 monitor-start wlan-test
wait_for 15 grep -Fxq "ip link set wlan-test down" "$state/calls.log" ||
    failed "the switch did not start"
signal_group HUP
wait_for 15 link_went_down_twice || failed "the adapter was not being handed back"
signal_group HUP
finish_session_within 30
[ "$session_status" -ne 0 ] || failed "an interrupted monitor-start must not report success"
refuse_call "set type monitor"
expect_call "iw dev wlan-test set type managed"
expect_call "nmcli device set wlan-test managed yes"
passed "monitor-start hands the adapter back even when a second hangup arrives"

# --- scan and capture argument validation ------------------------------------

reset_state
expect_refusal "scan outside monitor mode" "not in monitor mode" \
    protocol-2 scan wlan-test 60 "$workspace/scan-a"
printf 'monitor\n' > "$state/type.wlan-test"
expect_refusal "scan shorter than allowed" "duration must be between" \
    protocol-2 scan wlan-test 14 "$workspace/scan-a"
expect_refusal "scan longer than allowed" "duration must be between" \
    protocol-2 scan wlan-test 901 "$workspace/scan-a"
expect_refusal "scan with a non-numeric duration" "invalid duration" \
    protocol-2 scan wlan-test 60s "$workspace/scan-a"
expect_refusal "scan with an over-long duration" "invalid duration" \
    protocol-2 scan wlan-test 000000000060 "$workspace/scan-a"
expect_refusal "relative output prefix" "must be absolute" \
    protocol-2 scan wlan-test 60 workspace/scan-a
expect_refusal "output prefix with shell characters" "invalid output prefix" \
    protocol-2 scan wlan-test 60 "$workspace/scan a;id"
expect_refusal "hidden output prefix" "invalid output prefix" \
    protocol-2 scan wlan-test 60 "$workspace/.scan"
expect_refusal "missing output directory" "does not exist" \
    protocol-2 scan wlan-test 60 "$work/missing/scan-a"
ln -s "$workspace" "$work/workspace-link"
expect_refusal "symbolic-link output directory" "cannot be a symbolic link" \
    protocol-2 scan wlan-test 60 "$work/workspace-link/scan-a"
if [ "$runner" != direct ]; then
    expect_refusal "output directory owned by someone else" "not owned by the invoking user" \
        protocol-2 scan wlan-test 60 /usr/share/wifistriker-helper-test
fi
expect_refusal "capture with a malformed BSSID" "invalid BSSID" \
    protocol-2 capture wlan-test 60 AA:BB:CC:DD:EE "6" "$workspace/capture-a"
expect_refusal "capture with channel zero" "invalid channel" \
    protocol-2 capture wlan-test 60 AA:BB:CC:DD:EE:FF 0 "$workspace/capture-a"
expect_refusal "capture with an out-of-range channel" "invalid channel" \
    protocol-2 capture wlan-test 60 AA:BB:CC:DD:EE:FF 234 "$workspace/capture-a"
expect_refusal "capture with a non-numeric channel" "invalid channel" \
    protocol-2 capture wlan-test 60 AA:BB:CC:DD:EE:FF 6a "$workspace/capture-a"
expect_refusal "capture shorter than allowed" "duration must be between" \
    protocol-2 capture wlan-test 29 AA:BB:CC:DD:EE:FF 6 "$workspace/capture-a"
refuse_call "airodump-ng --"
staging_is_empty || failed "validation failures must not leave staging directories"
passed "refused sessions leave no staging directory"

# --- scan: stopped by closing standard input -----------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
start_session eof protocol-2 scan wlan-test 600 "$workspace/scan-eof"
wait_for 15 grep -q '^live ' "$work/eof.out" || failed "no live file was announced"
live_file=$(sed -n 's/^live //p' "$work/eof.out" | head -n 1)
case "$live_file" in
    "$work"/staging/wifistriker-output.*/scan-eof-01.csv) ;;
    *) failed "unexpected live path: $live_file" ;;
esac
[ -r "$live_file" ] || failed "the caller cannot read the live file"
staging_directory=$(dirname "$live_file")
[ "$(stat -c %a "$staging_directory")" = 711 ] || failed "staging directory is not mode 711"
[ "$(stat -c %a "$live_file")" = 600 ] || failed "live file is not mode 600"
if [ "$runner" = sudo ]; then
    [ "$(stat -c %u "$staging_directory")" = 0 ] || failed "staging directory is not root-owned"
    [ "$(stat -c %u "$live_file")" = "$(id -u)" ] || failed "live file is not the caller's"
    if : 2>/dev/null > "$staging_directory/planted"; then
        failed "the caller can create files in the staging directory"
    fi
fi
[ ! -e "$workspace/scan-eof-01.csv" ] || failed "output was delivered before the session ended"
exec 9>&-
finish_session
[ "$session_status" -eq 0 ] || failed "scan stopped by EOF exited $session_status: $(cat "$work/eof.err")"
[ "$session_seconds" -lt 20 ] || failed "scan did not stop promptly on EOF (${session_seconds}s)"
[ -f "$workspace/scan-eof-01.csv" ] || failed "scan output was not delivered"
[ "$(owner_of "$workspace/scan-eof-01.csv")" = "$(owner_of "$workspace")" ] ||
    failed "delivered file is not owned by the caller"
[ "$(stat -c %a "$workspace/scan-eof-01.csv")" = 600 ] || failed "delivered file is not mode 600"
staging_is_empty || failed "staging directory was not removed"
grep -q '^airodump-ng --background 1 --band abg --write-interval 1 --write .*/scan-eof --output-format csv wlan-test$' \
    "$state/calls.log" || failed "unexpected airodump-ng arguments: $(cat "$state/calls.log")"
passed "scan stops when standard input closes and delivers its output"

# --- scan: stopped by a signal -------------------------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
start_session term protocol-2 scan wlan-test 600 "$workspace/scan-term"
wait_for 15 grep -q '^live ' "$work/term.out" || failed "no live file was announced"
signal_helper TERM
finish_session
[ "$session_status" -eq 0 ] || failed "scan stopped by TERM exited $session_status: $(cat "$work/term.err")"
[ -f "$workspace/scan-term-01.csv" ] || failed "scan output was not delivered after TERM"
staging_is_empty || failed "staging directory was not removed after TERM"
passed "scan stops on TERM and still delivers its output"

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
start_session hup protocol-2 scan wlan-test 600 "$workspace/scan-hup"
wait_for 15 grep -q '^live ' "$work/hup.out" || failed "no live file was announced"
signal_helper HUP
finish_session
[ "$session_status" -eq 0 ] || failed "scan stopped by HUP exited $session_status: $(cat "$work/hup.err")"
[ -f "$workspace/scan-hup-01.csv" ] || failed "scan output was not delivered after HUP"
passed "scan stops on HUP and still delivers its output"

# --- a terminal that goes away during a session ----------------------------------
#
# Closing a terminal sends HUP to the helper and to everything it started,
# all at once. None of that may cost the recording.

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
start_session hangup protocol-2 capture wlan-test 600 aa:bb:cc:dd:ee:ff 6 "$workspace/capture-hangup"
wait_for 15 grep -q '01\.cap$' "$work/hangup.out" || failed "no live capture was announced"
signal_group HUP
finish_session_within 30
[ "$session_status" -eq 0 ] ||
    failed "capture ended by a hangup exited $session_status: $(cat "$work/hangup.err")"
[ -f "$workspace/capture-hangup-01.cap" ] || failed "capture was not delivered after a hangup"
[ -f "$workspace/capture-hangup-01.csv" ] || failed "capture CSV was not delivered after a hangup"
staging_is_empty || failed "staging directory was not removed after a hangup"
passed "a hangup of the whole process group stops the capture and delivers it"

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf 'slow\n' > "$state/airodump.mode"
start_session early protocol-2 scan wlan-test 600 "$workspace/scan-early"
wait_for 15 grep -q -- '--write ' "$state/calls.log" || failed "airodump-ng was not started"
# The helper is now waiting, a second at a time, for the first file.
sleep 0.5
signal_group HUP
finish_session_within 30
[ "$session_status" -eq 0 ] ||
    failed "a hangup before the first file exited $session_status: $(cat "$work/early.err")"
# The shell itself may note that the pause it was in ended with a hangup.
if grep -Fq "wifistriker-privileged:" "$work/early.err"; then
    failed "unexpected complaint: $(cat "$work/early.err")"
fi
[ ! -e "$workspace/scan-early-01.csv" ] || failed "a file appeared after the session was stopped"
staging_is_empty || failed "staging directory was not removed after an early hangup"
passed "a hangup before the first file ends the session without an error"

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf 'stubborn\n' > "$state/airodump.mode"
start_session deaf protocol-2 scan wlan-test 600 "$workspace/scan-deaf"
wait_for 15 grep -q '^live ' "$work/deaf.out" || failed "no live file was announced"
signal_group HUP
finish_session_within 30
[ "$session_status" -eq 0 ] ||
    failed "a hangup with a stubborn airodump-ng exited $session_status: $(cat "$work/deaf.err")"
[ -f "$workspace/scan-deaf-01.csv" ] || failed "output was not delivered after a hangup and a kill"
staging_is_empty || failed "staging directory was not removed after a hangup and a kill"
passed "after a hangup an airodump-ng that will not leave is still killed"

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
start_session copying protocol-2 scan wlan-test 600 "$workspace/scan-copying"
wait_for 15 grep -q '^live ' "$work/copying.out" || failed "no live file was announced"
: > "$state/cp.slow"
exec 9>&-
wait_for 15 test -e "$state/cp.started" || failed "the copy did not start"
signal_group HUP
finish_session_within 30
[ "$session_status" -eq 0 ] ||
    failed "a hangup during the copy exited $session_status: $(cat "$work/copying.err")"
[ -f "$workspace/scan-copying-01.csv" ] || failed "the recording was not delivered"
staging_is_empty || failed "staging directory was not removed after an interrupted copy"
passed "a hangup while the recording is being copied does not interrupt the copy"

# A closed terminal can deliver HUP twice, some milliseconds apart: from the
# shell that ran the program and from the kernel when that shell has gone.
reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf 'careful\n' > "$state/airodump.mode"
start_session again protocol-2 scan wlan-test 600 "$workspace/scan-again"
wait_for 15 grep -q '^live ' "$work/again.out" || failed "no live file was announced"
signal_group HUP
sleep 0.3
signal_group HUP
finish_session_within 30
[ "$session_status" -eq 0 ] ||
    failed "a second hangup exited $session_status: $(cat "$work/again.err")"
grep -q '^complete' "$workspace/scan-again-01.csv" ||
    failed "a second hangup cut airodump-ng short before it had finished its files"
staging_is_empty || failed "staging directory was not removed after a second hangup"
passed "a second hangup does not cut short the time airodump-ng has to finish"

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
start_session tidying protocol-2 scan wlan-test 600 "$workspace/scan-tidying"
wait_for 15 grep -q '^live ' "$work/tidying.out" || failed "no live file was announced"
: > "$state/rm.slow"
exec 9>&-
wait_for 15 test -e "$state/rm.started" || failed "the clean-up did not start"
signal_group HUP
finish_session_within 30
[ "$session_status" -eq 0 ] ||
    failed "a hangup during the clean-up exited $session_status: $(cat "$work/tidying.err")"
[ -f "$workspace/scan-tidying-01.csv" ] || failed "the recording was not delivered"
staging_is_empty || failed "a hangup during the clean-up left the staging directory behind"
passed "a hangup during the clean-up does not leave the staging directory behind"

# --- scan: runs for its duration -------------------------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
start_session timed protocol-2 scan wlan-test 15 "$workspace/scan-timed"
finish_session
[ "$session_status" -eq 0 ] || failed "timed scan exited $session_status: $(cat "$work/timed.err")"
[ "$session_seconds" -ge 14 ] || failed "timed scan ended early (${session_seconds}s)"
[ "$session_seconds" -le 30 ] || failed "timed scan ran too long (${session_seconds}s)"
[ -f "$workspace/scan-timed-01.csv" ] || failed "timed scan output was not delivered"
staging_is_empty || failed "staging directory was not removed after a timed scan"
passed "scan ends by itself after its duration"

# --- capture -----------------------------------------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf 'nobackground\n' > "$state/airodump.mode"
start_session capture protocol-2 capture wlan-test 600 aa:bb:cc:dd:ee:ff 149 "$workspace/capture-a"
wait_for 15 grep -q '01\.cap$' "$work/capture.out" || failed "no live capture was announced"
grep -q '^live .*/capture-a-01\.csv$' "$work/capture.out" || failed "no live capture CSV was announced"
exec 9>&-
finish_session
[ "$session_status" -eq 0 ] || failed "capture exited $session_status: $(cat "$work/capture.err")"
[ -f "$workspace/capture-a-01.cap" ] || failed "capture file was not delivered"
[ -f "$workspace/capture-a-01.csv" ] || failed "capture CSV was not delivered"
grep -q '^airodump-ng --bssid aa:bb:cc:dd:ee:ff --channel 149 --write-interval 1 --write .*/capture-a --output-format pcap,csv wlan-test$' \
    "$state/calls.log" || failed "unexpected airodump-ng arguments: $(cat "$state/calls.log")"
staging_is_empty || failed "staging directory was not removed after capture"
passed "capture delivers the capture and CSV, without --background when unsupported"

# --- airodump-ng that ignores the stop signal ------------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf 'stubborn\n' > "$state/airodump.mode"
start_session stubborn protocol-2 scan wlan-test 600 "$workspace/scan-stubborn"
wait_for 15 grep -q '^live ' "$work/stubborn.out" || failed "no live file was announced"
exec 9>&-
finish_session
[ "$session_status" -eq 0 ] || failed "stubborn scan exited $session_status: $(cat "$work/stubborn.err")"
[ "$session_seconds" -lt 20 ] || failed "stubborn airodump-ng was not killed (${session_seconds}s)"
[ -f "$workspace/scan-stubborn-01.csv" ] || failed "output of a killed airodump-ng was not delivered"
staging_is_empty || failed "staging directory was not removed after a kill"
passed "airodump-ng that ignores the stop signal is killed after the grace period"

# --- airodump-ng failure ---------------------------------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf 'fail\n' > "$state/airodump.mode"
start_session broken protocol-2 scan wlan-test 600 "$workspace/scan-broken"
finish_session
[ "$session_status" -ne 0 ] || failed "a failing airodump-ng must fail the session"
grep -Fq "airodump-ng ended with status 1" "$work/broken.err" || failed "missing failure status"
grep -Fq "stub airodump-ng: interface failure" "$work/broken.err" || failed "missing airodump-ng error text"
[ "$session_seconds" -lt 10 ] || failed "failure was not reported promptly (${session_seconds}s)"
staging_is_empty || failed "staging directory was not removed after a failure"
passed "an airodump-ng failure is reported with its error text"

# --- delivery failure keeps the recording ------------------------------------------

reset_state
printf 'monitor\n' > "$state/type.wlan-test"
printf 'rmworkspace\n' > "$state/airodump.mode"
printf '%s\n' "$workspace" > "$state/workspace-path"
start_session undelivered protocol-2 scan wlan-test 600 "$workspace/scan-undelivered"
wait_for 15 grep -q '^live ' "$work/undelivered.out" || failed "no live file was announced"
exec 9>&-
finish_session
[ "$session_status" -ne 0 ] || failed "a failed delivery must fail the session"
grep -Fq "they are kept in" "$work/undelivered.err" || failed "missing preserved-output notice"
kept=$(sed -n 's/.*they are kept in //p' "$work/undelivered.err")
as_root test -f "$kept/scan-undelivered-01.csv" || failed "recording was not preserved in $kept"
as_root rm -rf "$kept"
passed "a recording that cannot be delivered is kept and reported"

printf '%s\n' "Helper tests passed ($checks checks, runner: $runner)."
