#!/usr/bin/env bash
# Builds eval/malicious.txt from public threat feeds.
# The URLs are only downloaded as TEXT and analyzed as strings — never open them.
#   OpenPhish community feed: https://openphish.com/feed.txt                (phishing, no key needed)
#   URLhaus recent URLs API:  https://urlhaus-api.abuse.ch/v1/urls/recent/  (malware delivery, needs a free Auth-Key)
#
# URLhaus Auth-Key (create one at https://auth.abuse.ch/), either:
#   - put it in eval/.env as:   URLHAUS_AUTH_KEY=your-key-here     (git-ignored), or
#   - export URLHAUS_AUTH_KEY=your-key-here   before running.
# Without a key, the script still builds the file from OpenPhish only.
#
# Usage: bash eval/get_malicious.sh            (N_PHISH=35 N_MALWARE=15 by default)
set -euo pipefail
cd "$(dirname "$0")"
N_PHISH=${N_PHISH:-35}
N_MALWARE=${N_MALWARE:-15}

# Load the key from eval/.env if it isn't already in the environment.
if [[ -z "${URLHAUS_AUTH_KEY:-}" && -f .env ]]; then
  URLHAUS_AUTH_KEY=$(grep -E '^URLHAUS_AUTH_KEY=' .env | tail -1 | cut -d= -f2- | tr -d '\r"'"'"' ')
fi

# Random sample of N lines from stdin (macOS has no `shuf`, so use Node, already needed for the eval).
sample() {
  node -e '
    const n = +process.argv[1];
    const lines = require("fs").readFileSync(0, "utf8").split("\n").map((l) => l.trim()).filter((l) => /^https?:\/\//.test(l));
    for (let i = lines.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [lines[i], lines[j]] = [lines[j], lines[i]]; }
    process.stdout.write(lines.slice(0, n).join("\n") + (n && lines.length ? "\n" : ""));
  ' "$1"
}

echo "Downloading OpenPhish feed…"
curl -fsSL https://openphish.com/feed.txt -o openphish_raw.txt

: > urlhaus_raw.txt
if [[ -n "${URLHAUS_AUTH_KEY:-}" ]]; then
  echo "Downloading URLhaus recent URLs…"
  # The key is passed on stdin (-H @-) so it never appears in the process list or shell history.
  if printf 'Auth-Key: %s\n' "$URLHAUS_AUTH_KEY" |
       curl -fsS -H @- https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/ -o urlhaus_raw.json; then
    node -e '
      const j = JSON.parse(require("fs").readFileSync("urlhaus_raw.json", "utf8"));
      if (j.query_status !== "ok") { console.error("URLhaus answered: " + j.query_status); process.exit(1); }
      process.stdout.write(j.urls.map((u) => u.url).join("\n") + "\n");
    ' > urlhaus_raw.txt || { echo "URLhaus response was not usable (check your Auth-Key)."; : > urlhaus_raw.txt; }
  else
    echo "URLhaus request failed (HTTP 401/403 usually means a wrong or missing Auth-Key)."
  fi
  rm -f urlhaus_raw.json
else
  echo "No URLHAUS_AUTH_KEY set (eval/.env or environment): skipping URLhaus, using OpenPhish only."
fi

N_URLHAUS_GOT=$(grep -cE '^https?://' urlhaus_raw.txt || true)
if [[ "$N_URLHAUS_GOT" -eq 0 ]]; then N_MALWARE=0; fi

{
  echo "# $(date -u +%F) sample: $N_PHISH OpenPhish + $N_MALWARE URLhaus"
  sample "$N_PHISH" < openphish_raw.txt
  sample "$N_MALWARE" < urlhaus_raw.txt
} > malicious.txt

echo "Wrote $(grep -c '^http' malicious.txt) URLs to eval/malicious.txt"
