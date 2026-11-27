#!/usr/bin/env bash
# Runs sqlmap 1.9.11 against each raw request template in Phase4/config/sqlmap/*.req.
# The `*` in each JSON body marks the single injection point (the GraphQL variable value).
# __TOKEN__ is replaced at run time with the local scanner App token (Phase4/config/.tokens.json).
# sqlmap runs in python:3.12-slim inside the API container's network namespace (see run_zap.sh).
# sqlmap is wrapped in pty.spawn: without a TTY on stdin it ignores -r and reads targets from stdin.
# Usage (from HW1/): bash Phase4/scripts/run_sqlmap.sh [Qn_name ...]   (SQLMAP_WORK=dir to write elsewhere)
set -euo pipefail
win() { cygpath -w "$1" 2>/dev/null || echo "$1"; }
TOK=$(node -e 'console.log(require("./Phase4/config/.tokens.json").scanner.token)')
work="${SQLMAP_WORK:-Phase4/scan/sqlmap}"; mkdir -p "$work/_req"
names=("$@"); [ ${#names[@]} -eq 0 ] && names=($(cd Phase4/config/sqlmap && ls *.req | sed 's/\.req$//'))
for n in "${names[@]}"; do sed "s/__TOKEN__/$TOK/" "Phase4/config/sqlmap/$n.req" > "$work/_req/$n.req"; done
MSYS_NO_PATHCONV=1 docker run --rm --name phase4-sqlmap --network container:saleor-api-1 \
  -v "$(win "$PWD/$work"):/work" python:3.12-slim sh -c '
  pip install -q --root-user-action=ignore --disable-pip-version-check sqlmap==1.9.11 >/dev/null
  for n in '"${names[*]}"'; do
    echo "=== $n ($(date -u +%FT%TZ)) ==="
    python -c "import pty,sys; pty.spawn(sys.argv[1:])" sqlmap -r /work/_req/$n.req --batch --disable-coloring --flush-session --output-dir=/work/out \
      --dbms=PostgreSQL --level=5 --risk=3 --technique=BEUST --time-sec=3 \
      --threads=4 -v 1 2>&1 | tee /work/$n.log
  done'
rm -rf "$work/_req"   # contains the token
