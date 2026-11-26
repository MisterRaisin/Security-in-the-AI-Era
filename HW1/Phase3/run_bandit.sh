#!/usr/bin/env bash
# Phase 3 - Bandit scan of Saleor (commit 441357f16b). Run from the HW1 root.
# Setup (once): py -m venv .venv && .venv/Scripts/python -m pip install bandit==1.9.4
set -u
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1   # Bandit output fails on non-ASCII paths under cp1252
BANDIT=.venv/Scripts/bandit
CFG=Phase3/bandit.yaml
OUT=Phase3/scan
TARGET=saleor/saleor

# 1) Complete scan: every built-in plugin, all severities and confidences.
$BANDIT -c $CFG -r $TARGET -f json -o $OUT/bandit_full.json -q
$BANDIT -c $CFG -r $TARGET -f txt  -o $OUT/bandit_full.txt  -q

# 2) Scoped scan: injection and XSS plugins only.
INJ_XSS=B102,B307,B308,B313,B314,B315,B316,B317,B318,B319,B601,B602,B603,B604,B605,B606,B607,B608,B609,B610,B611,B612,B701,B702,B703,B704
$BANDIT -c $CFG -r $TARGET -t $INJ_XSS -f json -o $OUT/bandit_injection_xss.json -q
$BANDIT -c $CFG -r $TARGET -t $INJ_XSS -f txt  -o $OUT/bandit_injection_xss.txt  -q
exit 0
