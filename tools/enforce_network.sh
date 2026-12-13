#!/usr/bin/env bash
# enforce_network.sh — reversible, UID-scoped egress enforcement for cyber-ops.
#
# Creates a dedicated 'cyberops-runner' user and an iptables OUTPUT chain that
# allows that user ONLY: the scope proxy (127.0.0.1:PROXY_PORT), local DNS, and
# explicitly resolved in-scope IPs. Everything else from that UID is REJECTed.
# Other users/containers on this machine are unaffected.
#
# Usage:
#   enforce_network.sh setup                 # create user (once)
#   enforce_network.sh enable <scope.json>   # load allowlist + activate chain
#   enforce_network.sh disable               # remove chain + rules (full cleanup)
#   enforce_network.sh status                # show current state
#   enforce_network.sh run <cmd...>          # run a command as the tool user via proxy

set -euo pipefail

USER_NAME="cyberops-runner"
CHAIN="CYBEROPS_EGRESS"
PROXY_PORT="${CYBEROPS_PROXY_PORT:-8899}"

cmd="${1:-status}"; shift || true

case "$cmd" in
  setup)
    if id "$USER_NAME" >/dev/null 2>&1; then
      echo "user $USER_NAME already exists"
    else
      useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
      echo "created user $USER_NAME"
    fi
    ;;

  enable)
    SCOPE="${1:?usage: enforce_network.sh enable <scope.json>}"
    command -v iptables >/dev/null || { echo "iptables missing"; exit 1; }
    id "$USER_NAME" >/dev/null 2>&1 || { echo "run setup first"; exit 1; }

    # reset chain
    iptables -C OUTPUT -j "$CHAIN" 2>/dev/null && iptables -D OUTPUT -j "$CHAIN"
    iptables -F "$CHAIN" 2>/dev/null || true
    iptables -X "$CHAIN" 2>/dev/null || true
    iptables -N "$CHAIN"

    # 1. always allow loopback + proxy
    iptables -A "$CHAIN" -m owner --uid-owner "$USER_NAME" -o lo -j ACCEPT
    iptables -A "$CHAIN" -m owner --uid-owner "$USER_NAME" -p tcp -d 127.0.0.1 --dport "$PROXY_PORT" -j ACCEPT
    # 2. allow DNS
    iptables -A "$CHAIN" -m owner --uid-owner "$USER_NAME" -p udp --dport 53 -j ACCEPT
    iptables -A "$CHAIN" -m owner --uid-owner "$USER_NAME" -p tcp --dport 53 -j ACCEPT

    # 3. resolve + allow in-scope hosts (skip wildcards; log unresolved)
    python3 - "$SCOPE" <<'PY'
import json, socket, subprocess, sys
scope = json.load(open(sys.argv[1]))
patterns = scope.get("in_scope", [])
ips = set()
for pat in patterns:
    host = pat.strip().split("://")[-1].split("/")[0].split(":")[0]
    if host in ("*", "") or host.startswith("*."):
        print(f"# skip wildcard pattern: {pat} (add literal IPs manually if needed)", file=sys.stderr)
        continue
    if host in ("localhost", "127.0.0.1"):
        continue
    try:
        for info in socket.getaddrinfo(host, None):
            ips.add(info[4][0])
    except Exception as e:
        print(f"# unresolved {host}: {e}", file=sys.stderr)
for ip in sorted(ips):
    print(f"ALLOW_IP={ip}")
PY

    while IFS='=' read -r key ip; do
      [ "$key" = "ALLOW_IP" ] || continue
      iptables -A "$CHAIN" -m owner --uid-owner "$USER_NAME" -d "$ip" -j ACCEPT
      echo "allowed in-scope IP: $ip"
    done < <(python3 - "$SCOPE" <<'PY'
import json, socket, sys
scope = json.load(open(sys.argv[1]))
for pat in scope.get("in_scope", []):
    host = pat.strip().split("://")[-1].split("/")[0].split(":")[0]
    if host in ("*", "") or host.startswith("*.") or host in ("localhost", "127.0.0.1"):
        continue
    try:
        for info in socket.getaddrinfo(host, None):
            print("ALLOW_IP=" + info[4][0])
    except Exception:
        pass
PY
)

    # 4. refuse everything else from this UID
    iptables -A "$CHAIN" -m owner --uid-owner "$USER_NAME" -j REJECT --reject-with icmp-port-unreachable
    iptables -I OUTPUT 1 -j "$CHAIN"
    echo "ENABLED: $CHAIN active for uid $(id -u "$USER_NAME") ($USER_NAME)"
    ;;

  disable)
    iptables -C OUTPUT -j "$CHAIN" 2>/dev/null && iptables -D OUTPUT -j "$CHAIN"
    iptables -F "$CHAIN" 2>/dev/null || true
    iptables -X "$CHAIN" 2>/dev/null || true
    echo "DISABLED: $CHAIN removed"
    ;;

  status)
    if iptables -C OUTPUT -j "$CHAIN" 2>/dev/null; then
      echo "ACTIVE: $CHAIN is in OUTPUT"
      iptables -S "$CHAIN" 2>/dev/null || true
    else
      echo "INACTIVE: $CHAIN not in OUTPUT"
    fi
    ;;

  run)
    id "$USER_NAME" >/dev/null 2>&1 || { echo "run setup first"; exit 1; }
    exec runuser -u "$USER_NAME" -- env \
      HTTP_PROXY="http://127.0.0.1:${PROXY_PORT}" \
      HTTPS_PROXY="http://127.0.0.1:${PROXY_PORT}" \
      http_proxy="http://127.0.0.1:${PROXY_PORT}" \
      https_proxy="http://127.0.0.1:${PROXY_PORT}" \
      no_proxy="" NO_PROXY="" \
      "$@"
    ;;

  *)
    echo "usage: $0 {setup|enable <scope.json>|disable|status|run <cmd...>}" >&2
    exit 2
    ;;
esac
