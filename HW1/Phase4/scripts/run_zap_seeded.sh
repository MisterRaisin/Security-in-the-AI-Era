#!/usr/bin/env bash
# Guided ZAP active scan. Builds the seed HAR (with the "__TOKEN__" placeholder, the token is injected
# by ZAP's replacer rule from ZAP_AUTH_TOKEN), runs the plan, then deletes the runtime HAR.
# Usage (from HW1/): bash Phase4/scripts/run_zap_seeded.sh
set -euo pipefail
mkdir -p Phase4/scan/zap/seeded
node Phase4/scripts/build_seed_har.mjs Phase4/scan/zap/seeded/_seed_runtime.har > Phase4/scan/zap/seeded/seed_baseline.md
node Phase4/scripts/build_seed_har.mjs Phase4/scan/zap/seeded/seed_requests.har --redact > /dev/null   # evidence copy
TOK=$(node -e 'console.log(require("./Phase4/config/.tokens.json").scanner.token)')
bash Phase4/scripts/run_zap.sh zap_plan_api_active_seeded.yaml "$TOK"
rm -f Phase4/scan/zap/seeded/_seed_runtime.har
