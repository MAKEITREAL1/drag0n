#!/usr/bin/env bash
# One-shot drag0n self-test: start the local range, scan it, print verdicts, stop.
# Edit these two paths for your machine:
DRAG0N_DIR="${DRAG0N_DIR:-$HOME/drag0n}"
HERE="$(cd "$(dirname "$0")" && pwd)"

set -u
TARGET="http://127.0.0.1:5000"
SCOPE="$HERE/selftest.scope.yaml"

echo "[*] starting self-test target…"
python3 "$HERE/drag0n_selftest_target.py" >/tmp/drag0n_selftest_server.log 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null' EXIT
sleep 2

if ! curl -sf "$TARGET/" >/dev/null; then
  echo "[!] target did not come up — see /tmp/drag0n_selftest_server.log"; exit 1
fi

echo "[*] running drag0n against $TARGET …"
# shellcheck disable=SC1091
source "$DRAG0N_DIR/.venv/bin/activate" 2>/dev/null || true
cd "$DRAG0N_DIR" || { echo "[!] set DRAG0N_DIR to your drag0n checkout"; exit 1; }

drag0n dast "$TARGET" --scope "$SCOPE" --proxy auto \
  --seed-url "$TARGET/search?q=1" \
  --seed-url "$TARGET/echo?name=1" \
  --seed-url "$TARGET/go?url=http://a.test/1" \
  --seed-url "$TARGET/jitter?x=1" \
  --seed-url "$TARGET/canon?p=1" \
  --seed-url "$TARGET/static/app.js?ver=1" \
  --depth 0 --max-requests 500 2>&1 \
  | grep -E "VALIDATED|candidate|surface:|active checks|excluded" | sed 's/[[:space:]]*$//'

echo
echo "[*] PASS = 4 validated (error-SQLi, XSS, UNION, open-redirect) + static param"
echo "         excluded + NO validated finding on /jitter or /canon."
echo "    The boolean-blind SQLi is a 5th validated ONLY when its time-based"
echo "    corroboration is clean this run; otherwise drag0n honestly keeps it as a"
echo "    'candidate' (timing-dependent, conservative — NOT a failure)."
