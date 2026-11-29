#!/usr/bin/env bash
# Builds eval/malicious.txt from public threat feeds.
# The URLs are only downloaded as TEXT and analyzed as strings — never open them.
#   OpenPhish community feed: https://openphish.com/feed.txt   (phishing)
#   URLhaus recent URLs:      https://urlhaus.abuse.ch/downloads/text_recent/  (malware delivery)
set -euo pipefail
cd "$(dirname "$0")"
N_PHISH=${N_PHISH:-35}
N_MALWARE=${N_MALWARE:-15}

curl -fsSL https://openphish.com/feed.txt -o openphish_raw.txt
curl -fsSL https://urlhaus.abuse.ch/downloads/text_recent/ | grep -v '^#' > urlhaus_raw.txt

{
  echo "# $(date -u +%F) sample: $N_PHISH OpenPhish + $N_MALWARE URLhaus"
  grep -E '^https?://' openphish_raw.txt | shuf -n "$N_PHISH"
  grep -E '^https?://' urlhaus_raw.txt   | tr -d '\r' | shuf -n "$N_MALWARE"
} > malicious.txt

echo "Wrote $(grep -c '^http' malicious.txt) URLs to eval/malicious.txt"
