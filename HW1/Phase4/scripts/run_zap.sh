#!/usr/bin/env bash
# Runs a ZAP Automation Framework plan from Phase4/config/ in the zaproxy/zap-stable container.
# The container joins the network namespace of the running Saleor API container, so
# http://localhost:8000/graphql/ is the API (Host header "localhost" is in ALLOWED_HOSTS, no config
# change needed) and http://dashboard/ is the dashboard service of the same compose project.
# Results are written to Phase4/scan/zap/. Usage (from HW1/): bash Phase4/scripts/run_zap.sh <plan.yaml> [token]
# If a token is given it is passed as ZAP_AUTH_TOKEN and referenced by the plan's replacer rule.
set -euo pipefail
plan="$1"; token="${2:-}"
win() { cygpath -w "$1" 2>/dev/null || echo "$1"; }
cfg="$(win "$PWD/Phase4/config")"
out="$(win "$PWD/Phase4/scan/zap")"
# Saleor's committed SDL (saleor/saleor/graphql/schema.graphql at the pinned commit). ZAP cannot import the
# live introspection result: graphene 2 reports four enum default values as strings, which graphql-java rejects.
schema="$(win "$PWD/saleor/saleor/graphql")"
MSYS_NO_PATHCONV=1 docker run --rm --name "zap-$(basename "$plan" .yaml | tr '_' '-')" \
  --network container:saleor-api-1 \
  -e ZAP_AUTH_TOKEN="$token" \
  -v "$cfg:/zap/plans:ro" -v "$out:/zap/wrk:rw" -v "$schema:/zap/schema:ro" \
  zaproxy/zap-stable zap.sh -Xmx4g -cmd -autorun "/zap/plans/$plan"
