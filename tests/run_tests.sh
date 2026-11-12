#!/usr/bin/env bash
# Created with AI assistance (Claude, Anthropic).
#
# Automated tests of isa-dnsproxy: command-line interface (invalid and valid inputs),
# exit codes, listening sockets, port conflicts and signal handling.
# Run by `make test` from the repository root. Uses only bash and coreutils;
# tests that need python3 (occupying a single socket) are skipped when it is missing.

set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROXY="$ROOT_DIR/isa-dnsproxy"
CASES_DIR="$ROOT_DIR/tests/cases"
FILES_DIR="$CASES_DIR/files"
OUT_DIR="$ROOT_DIR/tests/out"

PASSED=0
FAILED=0
SKIPPED=0
NEXT_PORT=$((20000 + RANDOM % 20000))

mkdir -p "$OUT_DIR"

pass() { PASSED=$((PASSED + 1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { FAILED=$((FAILED + 1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
skip() { SKIPPED=$((SKIPPED + 1)); printf '  \033[33mSKIP\033[0m %s\n' "$1"; }

# Sets $port to a new port (no subshell, so the counter really advances).
next_port() { NEXT_PORT=$((NEXT_PORT + 1)); port=$NEXT_PORT; }

# Waits until process $1 exits (at most $2 tenths of a second). Returns 0 if it exited.
wait_exit() {
    local pid=$1 limit=$2 i=0
    while kill -0 "$pid" 2>/dev/null; do
        [ "$i" -ge "$limit" ] && return 1
        sleep 0.1
        i=$((i + 1))
    done
    return 0
}

# Waits until file $1 contains $2 "listening on" lines or process $3 dies (max 5 s).
wait_listening() {
    local file=$1 expected=$2 pid=$3 i=0
    while [ "$i" -lt 50 ]; do
        [ "$(grep -c '^listening on ' "$file" 2>/dev/null)" -ge "$expected" ] && return 0
        kill -0 "$pid" 2>/dev/null || return 1
        sleep 0.1
        i=$((i + 1))
    done
    return 1
}

# Runs the proxy with a 3 s watchdog; sets RC, OUT and ERR (files).
run_proxy_short() {
    OUT="$OUT_DIR/stdout.txt"
    ERR="$OUT_DIR/stderr.txt"
    "$PROXY" "$@" >"$OUT" 2>"$ERR" &
    local pid=$!
    if ! wait_exit "$pid" 30; then
        kill -KILL "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        RC=timeout
        return
    fi
    wait "$pid"
    RC=$?
}

# Starts the proxy in the background; sets PID, OUT and ERR.
start_proxy() {
    OUT="$OUT_DIR/server_stdout.txt"
    ERR="$OUT_DIR/server_stderr.txt"
    "$PROXY" "$@" >"$OUT" 2>"$ERR" &
    PID=$!
}

# Sends signal $1 to PID and checks it exits with 0 within 2 s. Returns 0 on success.
stop_proxy() {
    local signal=$1
    kill "-$signal" "$PID" 2>/dev/null
    if ! wait_exit "$PID" 20; then
        kill -KILL "$PID" 2>/dev/null
        wait "$PID" 2>/dev/null
        STOP_RC=timeout
        return 1
    fi
    wait "$PID"
    STOP_RC=$?
    [ "$STOP_RC" -eq 0 ]
}

substitute() { # replaces {DIR} and {PORT} placeholders
    local text=$1
    text=${text//\{DIR\}/$FILES_DIR}
    text=${text//\{PORT\}/${2:-0}}
    printf '%s' "$text"
}

# ---------------------------------------------------------------------------
echo "== help =="
for args in "-h" "--help" "-p abc -h" "-u ftp://x --help" "-h -u https://dns.example -p 0"; do
    eval "set -- $args"
    run_proxy_short "$@"
    if [ "$RC" = 0 ] && grep -q '^Usage:' "$OUT" && [ ! -s "$ERR" ]; then
        pass "'$args' prints usage on stdout, exit 0"
    else
        fail "'$args' prints usage on stdout, exit 0" "rc=$RC stdout=$(head -c 80 "$OUT") stderr=$(head -c 80 "$ERR")"
    fi
done

# ---------------------------------------------------------------------------
echo "== invalid inputs ($CASES_DIR/cli_invalid.txt) =="
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    expected=${line%% *}
    args=""
    [ "$line" != "$expected" ] && args=${line#* }
    args=$(substitute "$args")
    eval "set -- $args"
    run_proxy_short "$@"
    if [ "$RC" != "$expected" ]; then
        fail "'$args' -> exit $expected" "got rc=$RC, stderr: $(head -c 120 "$ERR")"
    elif [ -s "$OUT" ]; then
        fail "'$args' -> exit $expected" "stdout is not empty: $(head -c 80 "$OUT")"
    elif [ ! -s "$ERR" ]; then
        fail "'$args' -> exit $expected" "no error message on stderr"
    else
        pass "'$args' -> exit $expected ($(head -n 1 "$ERR"))"
    fi
done <"$CASES_DIR/cli_invalid.txt"

# ---------------------------------------------------------------------------
echo "== valid inputs ($CASES_DIR/cli_valid.txt) =="
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    expected=${line%% *}
    next_port
    args=$(substitute "${line#* }" "$port")
    eval "set -- $args"
    start_proxy "$@"
    if ! wait_listening "$ERR" "$expected" "$PID"; then
        kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
        fail "'$args' starts" "stderr: $(head -c 200 "$ERR")"
        continue
    fi
    lines=$(grep -c '^listening on ' "$ERR")
    if [ "$lines" -ne "$expected" ]; then
        kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
        fail "'$args' starts" "expected $expected listening lines, got $lines"
        continue
    fi
    if ! stop_proxy TERM; then
        fail "'$args' starts, exits 0 on SIGTERM" "rc after SIGTERM: $STOP_RC"
    elif [ -s "$OUT" ]; then
        fail "'$args' starts, exits 0 on SIGTERM" "stdout is not empty"
    else
        pass "'$args' -> $expected listening lines, exit 0 on SIGTERM"
    fi
done <"$CASES_DIR/cli_valid.txt"

# ---------------------------------------------------------------------------
echo "== listening line format =="
check_listening_format() { # $1 = description, $2.. = expected lines (exact), remaining args after --
    local description=$1; shift
    local expected=()
    while [ "$1" != "--" ]; do expected+=("$1"); shift; done
    shift
    start_proxy "$@"
    if ! wait_listening "$ERR" "${#expected[@]}" "$PID"; then
        kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
        fail "$description" "stderr: $(head -c 200 "$ERR")"
        return
    fi
    local missing=""
    for want in "${expected[@]}"; do
        grep -qxF "$want" "$ERR" || missing="$missing '$want'"
    done
    stop_proxy TERM
    if [ -z "$missing" ]; then pass "$description"; else fail "$description" "missing:$missing; got: $(tr '\n' '|' <"$ERR")"; fi
}
next_port
check_listening_format "no -a: UDP+TCP on 0.0.0.0 and [::]" \
    "listening on 0.0.0.0:$port" "listening on [::]:$port" -- -u https://dns.example -p "$port"
next_port
check_listening_format "-a 127.0.0.1: IPv4 only" \
    "listening on 127.0.0.1:$port" -- -u https://dns.example -p "$port" -a 127.0.0.1
next_port
check_listening_format "-a ::1: IPv6 in brackets" \
    "listening on [::1]:$port" -- -u https://dns.example -p "$port" -a ::1

# ---------------------------------------------------------------------------
echo "== TCP connections are accepted =="
next_port
start_proxy -u https://dns.example -p "$port"
if wait_listening "$ERR" 4 "$PID"; then
    for address in 127.0.0.1 ::1; do
        if (exec 3<>"/dev/tcp/$address/$port") 2>/dev/null; then
            pass "TCP connect to $address port $port"
        else
            fail "TCP connect to $address port $port"
        fi
    done
    stop_proxy TERM || fail "exit 0 after TCP connections" "rc=$STOP_RC"
else
    kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
    fail "proxy for TCP test starts" "$(head -c 200 "$ERR")"
fi

# ---------------------------------------------------------------------------
echo "== port already in use -> exit 69 =="
next_port
start_proxy -u https://dns.example -p "$port" -a 127.0.0.1
first_pid=$PID
if wait_listening "$ERR" 2 "$PID"; then
    run_proxy_short -u https://dns.example -p "$port" -a 127.0.0.1
    if [ "$RC" = 69 ]; then pass "same address and port -> 69"; else fail "same address and port -> 69" "rc=$RC"; fi
    run_proxy_short -u https://dns.example -p "$port"
    if [ "$RC" = 69 ]; then pass "all addresses while 127.0.0.1 is taken -> 69"; else fail "all addresses while 127.0.0.1 is taken -> 69" "rc=$RC"; fi
    PID=$first_pid
    stop_proxy TERM || fail "first proxy exits 0" "rc=$STOP_RC"
else
    kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
    fail "first proxy starts" "$(head -c 200 "$ERR")"
fi

# Occupies exactly one socket with python3 and checks that the proxy refuses to start.
if command -v python3 >/dev/null 2>&1; then
    for spec in "AF_INET SOCK_DGRAM 0.0.0.0" "AF_INET SOCK_STREAM 0.0.0.0" \
                "AF_INET6 SOCK_DGRAM ::" "AF_INET6 SOCK_STREAM ::"; do
        set -- $spec
        next_port
        python3 -c '
import socket, sys, time
family = getattr(socket, sys.argv[1]); kind = getattr(socket, sys.argv[2])
s = socket.socket(family, kind)
if family == socket.AF_INET6:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
s.bind((sys.argv[3], int(sys.argv[4])))
if kind == socket.SOCK_STREAM:
    s.listen()
print("ready", flush=True)
time.sleep(30)
' "$1" "$2" "$3" "$port" >"$OUT_DIR/blocker.txt" 2>&1 &
        blocker=$!
        i=0
        while [ "$i" -lt 30 ] && ! grep -q ready "$OUT_DIR/blocker.txt"; do sleep 0.1; i=$((i + 1)); done
        run_proxy_short -u https://dns.example -p "$port"
        kill "$blocker" 2>/dev/null; wait "$blocker" 2>/dev/null
        if [ "$RC" = 69 ]; then pass "$2 $3 port taken -> 69"; else fail "$2 $3 port taken -> 69" "rc=$RC"; fi
    done
else
    skip "single-socket port conflicts (python3 not available)"
fi

# ---------------------------------------------------------------------------
echo "== signals =="
next_port
start_proxy -u https://dns.example -p "$port"
if wait_listening "$ERR" 4 "$PID"; then
    if stop_proxy INT; then pass "SIGINT -> exit 0 within 2 s"; else fail "SIGINT -> exit 0 within 2 s" "rc=$STOP_RC"; fi
else
    kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
    fail "proxy for SIGINT test starts" "$(head -c 200 "$ERR")"
fi

# The self-pipe wakes the event loop immediately, so the exit must be fast
# (the loop timeout is 1 s; anything well below it proves the wake-up works).
next_port
start_proxy -u https://dns.example -p "$port"
if wait_listening "$ERR" 4 "$PID"; then
    sleep 0.3   # let the loop fall asleep in curl_multi_poll()
    signal_time=${EPOCHREALTIME/,/.}
    stop_proxy TERM
    exit_time=${EPOCHREALTIME/,/.}
    elapsed_ms=$(awk -v s="$signal_time" -v e="$exit_time" 'BEGIN { printf "%d", (e - s) * 1000 }')
    if [ "$STOP_RC" = 0 ] && [ "$elapsed_ms" -lt 500 ]; then
        pass "SIGTERM wakes the loop at once (exit 0 after ${elapsed_ms} ms)"
    else
        fail "SIGTERM wakes the loop at once" "rc=$STOP_RC after ${elapsed_ms} ms"
    fi
else
    kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
    fail "proxy for SIGTERM timing test starts" "$(head -c 200 "$ERR")"
fi

# ---------------------------------------------------------------------------
echo "== outstanding request cap =="
next_port
start_proxy -u https://dns.example -p "$port"
if wait_listening "$ERR" 4 "$PID"; then
    cap_line=$(grep -E '^max outstanding upstream requests: [0-9]+$' "$ERR")
    cap=${cap_line##* }
    first_listening=$(grep -n '^listening on ' "$ERR" | head -n 1 | cut -d: -f1)
    cap_line_number=$(grep -n '^max outstanding upstream requests: ' "$ERR" | head -n 1 | cut -d: -f1)
    if [ -n "$cap" ] && [ "$cap" -ge 64 ] && [ "$cap_line_number" -lt "$first_listening" ]; then
        pass "cap $cap (>= 64) printed on stderr before 'listening on'"
    else
        fail "cap >= 64 printed on stderr before 'listening on'" "stderr: $(tr '\n' '|' <"$ERR")"
    fi
    stop_proxy TERM || fail "proxy exits 0 after cap test" "rc=$STOP_RC"
else
    kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
    fail "proxy for cap test starts" "$(head -c 200 "$ERR")"
fi

# ---------------------------------------------------------------------------
echo "== stdout carries only the help text and the query log =="

# Static check: printf/puts/stdout may be used only inside print_help() in src/cli.c
# and in the query log module src/log.c.
violations=$(grep -nE '(^|[^a-z_])(printf|puts|putchar|vprintf)[[:space:]]*\(|[^a-z_]stdout[^a-z_]|STDOUT_FILENO' "$ROOT_DIR"/src/*.c /dev/null |
    while IFS=: read -r file lineno rest; do
        [ "$file" = "$ROOT_DIR/src/log.c" ] && continue
        if [ "$file" = "$ROOT_DIR/src/cli.c" ]; then
            start=$(grep -n '^void print_help' "$file" | cut -d: -f1)
            end=$(awk -v s="$start" 'NR > s && /^}/ { print NR; exit }' "$file")
            [ "$lineno" -gt "$start" ] && [ "$lineno" -lt "$end" ] && continue
        fi
        echo "$file:$lineno:$rest"
    done)
if [ -z "$violations" ]; then
    pass "sources write to stdout only in print_help() and log.c"
else
    fail "sources write to stdout only in print_help() and log.c" "$violations"
fi

# Query log line format from the assignment, rewritten from PCRE to POSIX ERE
# (\d -> [0-9], \s -> [:space:], (?: -> ( ). Inside brackets a backslash is literal in ERE.
LOG_REGEX='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2}) (([0-9]{1,3}\.){3}[0-9]{1,3}|\[[0-9a-f:]+\]):[0-9]{1,5} (-|\.|(([^[:space:]A-Z\\.;()@$"]|\\[0-9]{3}|\\[.;()@$"\\])+\.)+) (-|[A-Z][A-Z0-9-]*|TYPE[0-9]+) (local|blocked|forwarded|invalid|dropped) (-|[A-Z]+|RCODE[0-9]+)$'

# Self-check of the regex on the example log from the assignment and on broken lines.
regex_ok=1
while IFS= read -r sample; do
    printf '%s\n' "$sample" | grep -Eq "$LOG_REGEX" || { regex_ok=0; echo "       should match: $sample"; }
done <<'EOF'
2026-09-15T09:57:29+02:00 127.0.0.1:50417 router.home.lan. A local NOERROR
2026-09-15T09:57:29+02:00 127.0.0.1:35694 www.fit.vut.cz. A forwarded NOERROR
2026-09-15T09:57:29Z [fd00::10]:53412 . NS forwarded NOERROR
2026-09-15T09:57:29+02:00 127.0.0.1:1 - - dropped -
2026-09-15T09:57:29+02:00 127.0.0.1:1 a\.b.example. TYPE65534 invalid RCODE11
EOF
while IFS= read -r sample; do
    printf '%s\n' "$sample" | grep -Eq "$LOG_REGEX" && { regex_ok=0; echo "       should not match: $sample"; }
done <<'EOF'
DOH URL: https://dns.example
listening on 0.0.0.0:5300
2026-09-15T09:57:29+02:00 127.0.0.1:50417 Router.home.lan. A local NOERROR
2026-09-15T09:57:29+02:00 127.0.0.1:50417 router.home.lan A local NOERROR
2026-09-15T09:57:29.123+02:00 127.0.0.1:50417 router.home.lan. A local NOERROR
EOF
if [ "$regex_ok" = 1 ]; then pass "query log regex self-check"; else fail "query log regex self-check"; fi

# Runtime check: messages over UDP and TCP; every stdout line must be a valid log line.
next_port
start_proxy -u https://dns.example -p "$port" -w 1
if wait_listening "$ERR" 4 "$PID"; then
    # DNS query "example.com. A" with RD set, ID 0x1234
    query='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
    printf "$query" >"/dev/udp/127.0.0.1/$port" 2>/dev/null
    printf "$query" >"/dev/udp/::1/$port" 2>/dev/null
    printf '' >"/dev/udp/127.0.0.1/$port" 2>/dev/null   # zero-length datagram
    (exec 3<>"/dev/tcp/127.0.0.1/$port"; printf '\x00\x1d'"$query" >&3) 2>/dev/null
    if command -v dig >/dev/null 2>&1; then
        dig @127.0.0.1 -p "$port" +tries=1 +time=1 example.com A >/dev/null 2>&1
    fi
    sleep 0.5
    stop_proxy TERM || fail "proxy exits 0 after messages" "rc=$STOP_RC"
    bad_lines=$(grep -Ev "$LOG_REGEX" "$OUT")
    if [ -z "$bad_lines" ]; then
        pass "stdout contains only valid query log lines ($(wc -l <"$OUT" | tr -d ' ') lines)"
    else
        fail "stdout contains only valid query log lines" "invalid: $(printf '%s' "$bad_lines" | head -n 3)"
    fi
    if grep -q '^listening on ' "$ERR"; then
        pass "'listening on' lines are on stderr"
    else
        fail "'listening on' lines are on stderr"
    fi
else
    kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
    fail "proxy for stdout test starts" "$(head -c 200 "$ERR")"
fi

# ---------------------------------------------------------------------------
echo "== start-up within 5 s (10 zone files, 200 000 blocklist entries) =="
LOAD_DIR="$OUT_DIR/load"
mkdir -p "$LOAD_DIR"
zone_args=()
for n in $(seq 1 10); do
    sed "s/home\.lan\./zone$n.lan./g" "$FILES_DIR/home.lan.zone" >"$LOAD_DIR/zone$n.zone"
    zone_args+=(-z "$LOAD_DIR/zone$n.zone")
done
if [ ! -s "$LOAD_DIR/big_blocklist.txt" ]; then
    # mix of plain names, hosts(5) lines with several names, comments and CRLF endings
    awk 'BEGIN {
        print "# generated blocklist with 200000 entries\r";
        print "127.0.0.1 localhost\r";
        print ":: ip6-localhost ip6-loopback\r";
        for (i = 0; i < 100000; i++) {
            if (i % 2 == 0) printf "ads%d.example%d.com\r\n", i, i % 97;
            else            printf "0.0.0.0 tracker%d.example.net telemetry%d.example.org # comment\r\n", i, i;
        }
    }' >"$LOAD_DIR/big_blocklist.txt"
fi
next_port
start_time=${EPOCHREALTIME/,/.}  # some locales (cs_CZ) use a decimal comma
start_proxy -u https://dns.example -p "$port" "${zone_args[@]}" -b "$LOAD_DIR/big_blocklist.txt"
if wait_listening "$ERR" 4 "$PID"; then
    end_time=${EPOCHREALTIME/,/.}
    elapsed_ms=$(awk -v s="$start_time" -v e="$end_time" 'BEGIN { printf "%d", (e - s) * 1000 }')
    if [ "$elapsed_ms" -le 5000 ]; then
        pass "start-up finished in ${elapsed_ms} ms (limit 5000 ms)"
    else
        fail "start-up finished in ${elapsed_ms} ms (limit 5000 ms)"
    fi
    if [ -s "$OUT" ]; then
        fail "stdout empty during start-up" "$(head -c 120 "$OUT")"
    else
        pass "stdout empty during start-up"
    fi
    stop_proxy TERM || fail "proxy exits 0 after load test" "rc=$STOP_RC"
else
    kill -KILL "$PID" 2>/dev/null; wait "$PID" 2>/dev/null
    fail "start-up within 5 s" "no listening lines within 5 s; stderr: $(head -c 200 "$ERR")"
fi

# ---------------------------------------------------------------------------
echo
echo "passed: $PASSED, failed: $FAILED, skipped: $SKIPPED"
[ "$FAILED" -eq 0 ]
