#!/usr/bin/env bash
# Collects a fresh, defanged sample of malicious links into eval/data/malicious-YYYY-MM-DD.tsv.
# Kept for the old command; the work is done by eval/get_malicious.js (see its header).
#   bash eval/get_malicious.sh
#   N_PHISH=300 N_MALWARE=100 PER_SITE=3 bash eval/get_malicious.sh
# URLhaus needs a free Auth-Key in eval/.env as URLHAUS_AUTH_KEY=... (git-ignored).
set -euo pipefail
exec node "$(dirname "$0")/get_malicious.js" "$@"
