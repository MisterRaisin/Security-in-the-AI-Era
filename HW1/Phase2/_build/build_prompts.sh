#!/usr/bin/env bash
# Builds Phase2/<section>/prompt_A_limited.md and prompt_B_extended.md
# from the shared parts in this folder. Run: bash Phase2/_build/build_prompts.sh
#
# A and B are byte-identical except for one difference: B inserts
# 21_architecture_B.md and sections/<S>/context_B.md right after the
# section "B. Application context" header block.
# The selected source files are inlined, with line numbers, in section F,
# because the model runs with NO tools (see run_experiment.sh).
set -euo pipefail
cd "$(dirname "$0")"
REPO="../../saleor"
COMMIT="441357f16bac9cf38005b9447508a7cdfb80cc72"

# Refuse to build from a modified checkout, so the inlined code is exactly the pinned commit.
actual="$(git -C "$REPO" rev-parse HEAD)"
[[ "$actual" == "$COMMIT" ]] || { echo "repo HEAD is $actual, expected $COMMIT" >&2; exit 1; }

declare -A OUT=(
  [S1]=S1_product_search
  [S2]=S2_editorjs_content
  [S3]=S3_orders_checkout_email
  [S4]=S4_attribute_values
)

inline_files() {  # $1 = files.txt ; prints each file as a numbered code block
  grep -o '`[^`]*`' "$1" | tr -d '`' | while read -r f; do
    git -C "$REPO" diff --quiet "$COMMIT" -- "$f" || { echo "$f differs from $COMMIT" >&2; exit 1; }
    case "$f" in *.html) lang=html ;; *.py) lang=python ;; *) lang="" ;; esac
    printf '### File: `%s`\n\n```%s\n' "$f" "$lang"
    awk '{ printf "%5d | %s\n", NR, $0 }' "$REPO/$f" | tr -d '\r'
    printf '```\n\n'
  done
}

for S in S1 S2 S3 S4; do
  dir="../${OUT[$S]}"
  component="$(cat "sections/$S/component.txt")"
  ctx_base="$(sed "s|{{COMPONENT}}|${component//|/\\|}|" 20_context_base.md)"
  inline_files "sections/$S/files.txt" > /tmp/phase2_inline_$$.md
  rules="$(awk -v listf="sections/$S/files.txt" -v inl="/tmp/phase2_inline_$$.md" '
    $0 == "{{FILES}}"        { while ((getline l < listf) > 0) print l; next }
    $0 == "{{FILES_INLINE}}" { while ((getline l < inl) > 0) print l; next }
    { print }' 60_files_rules.md)"
  rm -f /tmp/phase2_inline_$$.md

  build() {  # $1 = A|B
    cat 10_role.md; echo
    printf '%s\n' "$ctx_base"
    if [[ "$1" == "B" ]]; then
      cat 21_architecture_B.md
      cat "sections/$S/context_B.md"
    fi
    echo; cat 30_scope.md
    echo; cat 40_analysis.md
    echo; cat 50_output.md
    echo; printf '%s\n' "$rules"
  }

  build A > "$dir/prompt_A_limited.md"
  build B > "$dir/prompt_B_extended.md"
  echo "built $dir"
done

# Results templates: created only if missing, so filled-in results are never overwritten.
for S in S1 S2 S3 S4; do
  dir="../${OUT[$S]}"
  [[ -f "$dir/results.md" ]] && { echo "kept existing $dir/results.md"; continue; }
  title="$(sed 's/ (.*//' "sections/$S/component.txt")"
  awk -v t="$S – $title" -v listf="sections/$S/files.txt" '
    { gsub(/\{\{SECTION\}\}/, t) }
    $0 == "{{FILES}}" { while ((getline l < listf) > 0) print l; next }
    { print }' results_template.md > "$dir/results.md"
  echo "created $dir/results.md"
done
