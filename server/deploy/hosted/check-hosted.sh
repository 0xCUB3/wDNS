#!/usr/bin/env bash
# Runs in the ops container every 10 minutes (cron on the host, as check.sh does
# for the iOS backend) and checks wDNS Everywhere from outside:
#   - the portal's /health answers 200;
#   - DoH for a test profile answers check.wdns.app with 192.0.2.53 and resolves example.com;
#   - DoT on port 853 completes a TLS handshake (ALPN dot), answers check.wdns.app
#     when TEST_PROFILE_ID is set, and has at least 14 days before cert expiry;
#   - plain UDP 53 from this host, which is not linked to any profile, gets no answer
#     (the resolver is not open);
#   - multi.bin is under 48 hours old.
# Alerts only when the set of failing checks changes, including when everything recovers.
#   TEST_PROFILE_ID=<id> check-hosted.sh
set -uo pipefail
DATA_DIR="${DATA_DIR:-/data}"
STATE="$DATA_DIR/check-hosted-state"
PORTAL_HOST="${PORTAL_HOST:-my.wdns.app}"
DNS_HOST="${DNS_HOST:-d.wdns.app}"
DOT_PORT="${DOT_PORT:-853}"
DOT_CERT_MIN_DAYS="${DOT_CERT_MIN_DAYS:-14}"
problems=()   # "check: detail"; the state compares the check names only

# Wire-format DNS helper. Stdin is the response for "answer"; the other modes take arguments.
DNS_PY="$(cat <<'PY'
import base64, socket, ssl, struct, sys, time
def name_bytes(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
def query(name):
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name_bytes(name) + struct.pack(">HH", 1, 1)
def skip_name(msg, i):
    while True:
        n = msg[i]
        if n & 0xC0 == 0xC0:
            return i + 2
        if n == 0:
            return i + 1
        i += n + 1
def answer(msg):
    rcode, qd, an = msg[3] & 0x0F, *struct.unpack(">HH", msg[4:8])
    i = 12
    for _ in range(qd):
        i = skip_name(msg, i) + 4
    ips = []
    for _ in range(an):
        i = skip_name(msg, i)
        typ, _, _, rdlen = struct.unpack(">HHIH", msg[i:i + 10])
        i += 10
        if typ == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(msg[i:i + 4]))
        i += rdlen
    return f"{rcode} {' '.join(ips)}".rstrip()
def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf.extend(chunk)
    return bytes(buf)
mode = sys.argv[1]
if mode == "query":
    print(base64.urlsafe_b64encode(query(sys.argv[2])).decode().rstrip("="))
elif mode == "answer":
    print(answer(sys.stdin.buffer.read()))
elif mode == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(query(sys.argv[3]), (sys.argv[2], 53))
    try:
        s.recvfrom(4096)
        print("answered")
    except socket.timeout:
        print("silent")
elif mode == "dot":
    ip, port, sni, qname = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["dot"])
    try:
        with socket.create_connection((ip, port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                proto = tls.selected_alpn_protocol()
                if proto != "dot":
                    print(f"err alpn={proto or 'none'}")
                    sys.exit(0)
                cert = tls.getpeercert()
                not_after = cert.get("notAfter") if cert else None
                if not not_after:
                    print("err missing cert notAfter")
                    sys.exit(0)
                days = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
                ans = ""
                if qname:
                    q = query(qname)
                    tls.sendall(struct.pack(">H", len(q)) + q)
                    rlen = struct.unpack(">H", recv_exact(tls, 2))[0]
                    ans = answer(recv_exact(tls, rlen))
                print(f"ok {days} {ans}".rstrip())
    except Exception as e:
        print(f"err {e}")
PY
)"
dns() { python3 -I -c "$DNS_PY" "$@"; }

HEALTH="$(curl -sf --max-time 10 "https://$PORTAL_HOST/health" || true)"
if ! python3 -I -c 'import json, sys; d = json.loads(sys.argv[1]); sys.exit(0 if d.get("ok") is True and type(d.get("lists")) is int and d["lists"] > 0 else 1)' "$HEALTH" 2>/dev/null; then
    problems+=("portal: https://$PORTAL_HOST/health (${HEALTH:-unreachable})")
fi

if [ -z "${TEST_PROFILE_ID:-}" ]; then
    # Creating a profile here would use up the portal's per-address limit (10 an hour).
    problems+=("doh: TEST_PROFILE_ID is not set")
else
    Q="$(dns query check.wdns.app)"
    if [ "$(curl -sf --max-time 10 -H 'Accept: application/dns-message' "https://$DNS_HOST/$TEST_PROFILE_ID?dns=$Q" | dns answer)" != "0 192.0.2.53" ]; then
        problems+=("doh: check.wdns.app did not answer 192.0.2.53")
    fi
    Q="$(dns query example.com)"
    OUT="$(curl -sf --max-time 10 -H 'Accept: application/dns-message' "https://$DNS_HOST/$TEST_PROFILE_ID?dns=$Q" | dns answer)"
    if ! [[ "$OUT" =~ ^0\ [0-9.]+ ]] || [[ "$OUT" == *0.0.0.0* ]]; then
        problems+=("doh: example.com does not resolve: $OUT")
    fi
fi

# An unlinked source address must get no answer on port 53.
DNS_IP="${PUBLIC_IPV4:-$(getent ahostsv4 "$DNS_HOST" | awk 'NR==1 {print $1}')}"
if [ -z "$DNS_IP" ] || [ "$(dns udp "$DNS_IP" example.com)" != "silent" ]; then
    problems+=("open resolver: unlinked UDP 53 at ${DNS_IP:-unknown} answered")
fi

# Verify DoT TLS handshake (ALPN dot), certificate expiry, and optional query answer.
DOT_SNI="${TEST_PROFILE_ID:-check}.$DNS_HOST"
DOT_QNAME=""
[ -n "${TEST_PROFILE_ID:-}" ] && DOT_QNAME="check.wdns.app"
if [ -z "$DNS_IP" ]; then
    problems+=("dot: cannot resolve $DNS_HOST")
else
    DOT_OUT="$(dns dot "$DNS_IP" "$DOT_PORT" "$DOT_SNI" "$DOT_QNAME")"
    if [[ "$DOT_OUT" == ok\ * ]]; then
        read -r _ DOT_DAYS DOT_ANS <<< "$DOT_OUT"
        if [ "${DOT_DAYS:-0}" -lt "$DOT_CERT_MIN_DAYS" ]; then
            problems+=("dot cert expiry: expires in $DOT_DAYS days (threshold $DOT_CERT_MIN_DAYS)")
        fi
        if [ -n "$DOT_QNAME" ] && [ "$DOT_ANS" != "0 192.0.2.53" ]; then
            problems+=("dot: $DOT_QNAME did not answer 192.0.2.53 (got ${DOT_ANS:-empty})")
        fi
    else
        problems+=("dot: ${DOT_SNI}:${DOT_PORT} ${DOT_OUT#err }")
    fi
fi

if [ -z "$(find "$DATA_DIR/multi.bin" -mmin -2880 2>/dev/null)" ]; then
    problems+=("multi.bin: missing or older than 48 hours")
fi

NOW="ok"; DETAIL=""
if [ ${#problems[@]} -gt 0 ]; then
    NOW="$(printf '%s\n' "${problems[@]}" | cut -d: -f1 | paste -sd, -)"
    DETAIL="$(printf '%s\n' "${problems[@]}")"
fi
BEFORE="$(cat "$STATE" 2>/dev/null || echo ok)"
# Record the state only once its alert went out, so a failed ntfy post is retried next run.
notify() {
    if [ -n "${NTFY_TOPIC:-}" ]; then
        curl -sf -H "Title: wDNS Everywhere" -d "$1" "https://ntfy.sh/$NTFY_TOPIC" >/dev/null
    else
        echo "alert: $1"
    fi
}
if [ "$NOW" = "$BEFORE" ]; then
    echo "$NOW" > "$STATE"
elif [ "$NOW" = ok ]; then
    notify "Recovered: everything passes again." && echo "$NOW" > "$STATE"
else
    notify "Failing: $DETAIL" && echo "$NOW" > "$STATE"
fi
echo "$NOW"
[ "$NOW" = ok ]
