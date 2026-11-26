#!/usr/bin/env bash
# Runs one Phase 2 experiment in a fully isolated, tool-less Claude session.
#   bash Phase2/_build/run_experiment.sh S1 A      (section S1..S4, experiment A|B)
#
# Isolation guarantees, enforced by the harness rather than by the prompt:
#   --tools ""            no tools at all: no Read/Grep/Glob/Bash/Web, so no codebase access
#   --safe-mode           no CLAUDE.md/AGENTS.md, skills, plugins, hooks, custom agents
#   --strict-mcp-config   no MCP servers
#   empty working dir     nothing project-related is in the environment
#   new process per run   fresh context, so nothing is shared with Phase 1 or other runs
# The model sees only the prompt file, which already contains the selected source files.
set -euo pipefail
S="$1"; X="$2"
MODEL="${MODEL:-claude-opus-5-5}"
here="$(cd "$(dirname "$0")" && pwd)"
declare -A OUT=([S1]=S1_product_search [S2]=S2_editorjs_content [S3]=S3_orders_checkout_email [S4]=S4_attribute_values)
case "$X" in A) p=prompt_A_limited.md ;; B) p=prompt_B_extended.md ;; *) echo "experiment must be A or B" >&2; exit 1 ;; esac
dir="$here/../${OUT[$S]}"
mkdir -p "$dir/raw"

empty="$(mktemp -d)"
stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
( cd "$empty" && claude -p --model "$MODEL" --tools "" --safe-mode --strict-mcp-config \
      --output-format json < "$dir/$p" ) > "$dir/raw/${X}_response.json"
rmdir "$empty"

# Pull the response text out of the JSON (no jq/python dependency).
node -e '
  const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  require("fs").writeFileSync(process.argv[2], r.result ?? "");
  console.log(JSON.stringify({session_id: r.session_id, models: Object.keys(r.modelUsage || {}),
    is_error: r.is_error, num_turns: r.num_turns, cost_usd: r.total_cost_usd}));
' "$dir/raw/${X}_response.json" "$dir/raw/${X}_response.md" > "$dir/raw/${X}_meta.json"
sed -i "1s|^{|{\"started_utc\":\"$stamp\",\"prompt\":\"$p\",|" "$dir/raw/${X}_meta.json"
echo "$S/$X done: $(cat "$dir/raw/${X}_meta.json")"
