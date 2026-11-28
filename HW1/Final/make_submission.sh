#!/usr/bin/env bash
# Assembles the submission folder from the working files.
# Run from HW1/:  bash Final/make_submission.sh
set -euo pipefail
OUT=Submission
PY=.venv/Scripts/python; [ -x "$PY" ] || PY=python3
mkdir -p "$OUT"; rm -rf "${OUT:?}"/*

# a. Report
cp Final/FinalReport.pdf "$OUT/FinalReport.pdf"

# b. Saleor source code at the pinned commit (no local changes)
mkdir -p "$OUT/saleor"
git -C saleor archive --format=tar 441357f16bac9cf38005b9447508a7cdfb80cc72 | tar -x --exclude='CLAUDE.md' --exclude='*/CLAUDE.md' -C "$OUT/saleor"

# c. SAST and DAST scan reports and test evidence
S="$OUT/SAST_DAST_Scans"
mkdir -p "$S/SAST_Bandit" "$S/DAST_ZAP" "$S/DAST_sqlmap" "$S/DAST_manual_tests/screenshots"
cp Phase3/scan/* Phase3/bandit.yaml "$S/SAST_Bandit/"
cp -r Phase4/scan/zap/explore_anon Phase4/scan/zap/explore_anon_noopt Phase4/scan/zap/seeded "$S/DAST_ZAP/"
cp Phase4/scan/sqlmap/* "$S/DAST_sqlmap/"
cp Phase4/manual/*.log Phase4/manual/*.md Phase4/manual/*.txt Phase4/manual/*.json Phase4/manual/*.html "$S/DAST_manual_tests/"
cp Phase4/evidence/screenshots/*.png "$S/DAST_manual_tests/screenshots/"

# d. Exact LLM prompts, and e2. the full LLM conversations
"$PY" Final/make_chats.py "$OUT"

# e. Reproduction: compose file, instructions and test scripts
R="$OUT/Reproduction"
mkdir -p "$R/sast" "$R/dast"
cp docker-compose.local.yml "$R/"
cp Final/REPRODUCE.md "$R/README.md"
cp Phase3/run_bandit.sh Phase3/bandit.yaml "$R/sast/"
cp -r Phase4/config "$R/dast/config"
mkdir -p "$R/dast/scripts" "$R/dast/manual"
cp Phase4/scripts/*.mjs Phase4/scripts/*.sh Phase4/scripts/package*.json "$R/dast/scripts/"
cp Phase7/remediation.patch "$R/fixes.patch"
sed -e 's#\.\./Phase4/scripts/gql\.mjs#./gql.mjs#' -e 's#node Phase7/retest.mjs#node dast/scripts/retest_fixes.mjs#' -e 's#(run with Phase7/remediation.patch applied#(run with fixes.patch applied#' -e 's#Phase7/#dast/manual/#g' Phase7/retest.mjs > "$R/dast/scripts/retest_fixes.mjs"
mkdir -p "$S/Remediation_retest"
cp Phase7/regression_pytest.txt Phase7/retest_results.md Phase7/retest_email_order*_body.html Phase7/bandit_patched_*.txt "$S/Remediation_retest/"
rm -f "$R/dast/config/.tokens.json"
# scripts are run from the Reproduction folder; fix their relative paths
find "$R" -type f \( -name '*.mjs' -o -name '*.sh' -o -name '*.yaml' -o -name '*.json' \) -print0 |
  xargs -0 sed -i \
    -e 's#Phase4/#dast/#g' -e 's#Phase3/#sast/#g' \
    -e 's#from HW1/#from the Reproduction folder#g' -e 's#Run from the HW1 root#Run from the Reproduction folder#g' \
    -e 's#Phase [0-9] - ##g' -e 's#Phase [0-9] input#input#g' -e 's# for Phase [0-9]##g' -e 's# in Phase [0-9]##g' \
    -e 's#the Phase [0-9] #the #g' -e 's#Phase [0-9] ##g' \
    -e 's#TARGET=saleor/saleor#TARGET=../saleor/saleor#' -e 's#BANDIT=.venv/Scripts/bandit#BANDIT=bandit#' \
    -e 's#\$PWD/saleor/saleor/graphql#$PWD/../saleor/saleor/graphql#' \
    -e 's#--name phase4-#--name repro-#g' -e 's#phase4-mailpit#repro-mailpit#g'
sed -i -e 's#the \./saleor submodule#the sibling saleor folder#' -e 's#\./saleor#../saleor#g' -e 's#Local stack for HW1#Local Saleor stack#' \
  -e 's#Run from the HW1 root#Run from the Reproduction folder#' "$R/docker-compose.local.yml"
mkdir -p "$R/sast/scan" "$R/dast/scan/zap" "$R/dast/scan/sqlmap" "$R/dast/evidence/screenshots"
echo "Submission written to $OUT/"
