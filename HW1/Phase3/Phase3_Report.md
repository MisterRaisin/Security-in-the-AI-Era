# Phase 3: SAST-Based Vulnerability Discovery

**Application:** Saleor 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72`. **Scope:** injection and XSS. All paths are relative to `saleor/`.
All findings below are **tool-reported**. Phase 5 verifies them.

## 5.1 Tool and Configuration

| Item | Description |
|---|---|
| Tool | Bandit 1.9.4 (PyCQA, Apache-2.0), installed from PyPI into a git-ignored `.venv` |
| Runtime | CPython 3.14.5, Windows 11 |
| Date of scan | 2026-11-27 (13:44 UTC). A first run on 2026-11-26 had been made against a checkout of the `main` branch by mistake; it was repeated on a clean `git archive` export of commit 441357f and the outputs replaced. |
| Target | the `saleor/` Python package, scanned recursively: 2,635 files, 226,990 LOC, 0 parse errors |
| Excluded | test code only (`tests/`, `test_*.py`, `conftest.py`). Migrations, management commands and plugins are included. |
| Config file | `Phase3/bandit.yaml` (exclusions only; no plugins skipped, no severity or confidence threshold) |
| Suppressions | none. The code base has no `# nosec` markers (0 lines skipped). |
| Run script | `Phase3/run_bandit.sh` |

**Two runs over the same target:**
1. **Full scan:** every built-in plugin, all severities and confidences. This is the complete scan output.
2. **Scoped scan:** only the injection and XSS plugins below (`-t`).

| Group | Plugins in the scoped scan | What the rule matches |
|---|---|---|
| SQL injection | B608, B610, B611 | B608: a string literal that matches `select…from`, `insert into…values`, `update…set` or `delete from`, built with `%`, `+`, `.format`, `.replace` or an f-string. Confidence is Medium if the literal is passed directly to `execute`/`executemany`. B610/B611: Django `.extra()` and `RawSQL()` |
| OS command injection | B601–B607, B609 | `subprocess`/`os.system`/`os.popen`/paramiko calls, `shell=True`, partial executable paths, wildcards |
| Code injection | B102, B307, B612 | `exec`, `eval`, `logging.config.listen` |
| XML injection (XXE) | B313–B319 | unsafe stdlib XML parsers |
| XSS / template injection | B308, B701–B704 | Django `mark_safe` / `SafeString`, `markupsafe.Markup`, Jinja2 with `autoescape=False`, Mako templates |

All of these rules are **syntactic AST pattern checks inside a single function**. Bandit does no taint tracking, so no rule knows whether a value is attacker-controlled.

## 5.2 Results

Complete output: `Phase3/scan/bandit_full.{json,txt}` and `Phase3/scan/bandit_injection_xss.{json,txt}`.

**Full scan: 96 results** (High 3, Medium 1, Low 92).

| Rule | Count | In scope? |
|---|---|---|
| B608 `hardcoded_sql_expressions` (CWE-89) | 1 | **Yes**, SQL injection |
| B105 / B106 hardcoded password string / funcarg (CWE-259) | 53 / 2 | No. These are credentials, and are mostly token names such as `"password_reset_link_sent"` |
| B101 `assert_used` (CWE-703) | 20 | No |
| B311 `random` (CWE-330) | 16 | No (cryptography) |
| B324 `hashlib` MD5 (CWE-327) | 3 | No. These are cache keys and query hashes (`graphql/app/dataloaders/app.py:17`, `graphql/utils/__init__.py:276`, `graphql/webhook/utils.py:10`) |
| B112 `try_except_continue` | 1 | No |

**Scoped scan: 1 result**, the same B608 hit. Every other injection and XSS plugin returned zero results.

No Bandit result falls in the Phase 2 component files (C1–C4). The nearest are two out-of-scope B101 `assert` hits in `graphql/order/bulk_mutations/order_bulk_create.py:1351,1651`, which is not one of those files.

## 5.3 Findings Table

Initial assessment is one of: **PV** = potentially valid, **FI** = requires further investigation, **FP** = likely false positive.

| ID | Vulnerability type | File and line | Rule | Source | Sink | Tool explanation | Initial assessment |
|---|---|---|---|---|---|---|---|
| SA1 | SQL injection (CWE-89) | `discount/models.py:477-480` (`PromotionRule.get_old_channel_listing_ids`) | Bandit B608 `hardcoded_sql_expressions` (Medium / Medium) | `qunatity` (sic, Saleor's spelling) parameter, always `len(rules_to_create)` | `cursor.execute(f"SELECT nextval(…) FROM generate_series(1, {qunatity})")` | "Possible SQL injection vector through string-based query construction": an f-string SQL literal is passed directly to `execute` | **FP** |

## 5.4 Analysis

### SA1: f-string SQL in `get_old_channel_listing_ids`
- **Code:** `discount/models.py:473-482`
  ```python
  @staticmethod
  def get_old_channel_listing_ids(qunatity):
      with connection.cursor() as cursor:
          cursor.execute(
              f"""
              SELECT nextval('discount_promotionrule_old_channel_listing_id_seq')
              FROM generate_series(1, {qunatity})
              """
          )
  ```
- **Why the rule fired:** the f-string's constant parts match `select\s.*from\s`, and the f-string is the direct argument of `execute`.
- **Source and data flow:**
  - The only caller is `SaleChannelListingUpdate.add_channels` (`graphql/discount/mutations/sale/sale_channel_listing_update.py:108-110`).
  - It passes `len(rules_to_create)`, which is always a Python `int`, whatever the request contains.
  - The mutation also requires `MANAGE_DISCOUNTS` (`:72`).
- **Assessment: FP.** No attacker-controlled string can reach the interpolation. The pattern is still poor practice; passing the value as `%s` with a parameter list would remove the warning.

### Quality and limitations
- **Precision.** There is 1 in-scope result, and it is a false positive. The other 95 results are outside injection and XSS. Most are noise for this assignment, such as the 53 B105 hits on string constants that contain "password" or "token".
- **No taint analysis.** B608 judges by syntax only. It flagged the harmless `int` interpolation above. It stayed silent on `core/management/commands/populatedb.py:78` (`cursor.execute(commands.getvalue())`), which executes a dynamically built SQL string, because no SQL literal is visible at the call. That case is not exploitable either: Django's `sqlsequencereset` generates the SQL, and the command is CLI-only.
- **Saleor avoids the APIs that Bandit knows.** The non-test code has no `subprocess`/`os.system`, `eval`/`exec`, `.extra()`/`RawSQL`/`.raw()`, `mark_safe`/`format_html`, Jinja2 or Mako. Apart from `populatedb` above, every other non-migration `cursor.execute` uses `%s` parameters (`core/db/locks.py:36-39`) or constant strings (`order/models.py:104`, `discount/models.py:400`). So the empty scoped scan mostly reflects the rule set's narrow coverage.
- **Framework-specific sinks are not modelled.** Injection and XSS in Saleor run through Django ORM lookups, PostgreSQL `tsquery`, nh3 sanitizers, EditorJS JSON and pybars templates. Bandit has no rules for any of these. It also cannot follow data across GraphQL resolvers, Celery tasks or the database.
- **Custom rules.** Bandit supports custom checks only as Python plugins (entry points), not declarative rules. Phase 3 uses the built-in rule set only.

## 5.5 Comparison with LLM Findings (Phase 2)

| LLM finding | Bandit | Why Bandit did or did not report it |
|---|---|---|
| L1 `tsquery` injection (`core/search.py:22`, `:168`) | Not reported | No rule for `SearchQuery(search_type="raw")`, and the value is a bound parameter. Bandit correctly reports no SQL injection, but it cannot see an injection into the `tsquery` language. |
| L2, L6 sanitizer only on the DB copy / `bulk_update` | Not reported | Requires reasoning about object state and Django's `get_db_prep_save` path |
| L3, L4, L5 EditorJS attribute / URL / config sanitization | Not reported | Sanitizer-sufficiency logic (nh3, urllib3). There is no rule for it. |
| L7, L10 `pybars.strlist` bypasses escaping (`plugins/email_common.py:139`, `:191`) | Not reported | This is the pybars equivalent of `mark_safe`, but B308/B703/B704 recognise only Django and markupsafe. |
| L8 `%`-format in `ValidationError` (`graphql/account/i18n.py:95`) | Not reported | No rule |
| L9 `order_details_url` in an email `<a href>` (`confirm_order.html:95`, `staff_confirm_order.html:197`); L11 file-URL prefix check (`type_handlers.py:506-513`) | Not reported | Logic flaw in URL handling, not an API pattern |
| L12, L13 plain-text / derived attribute values | Not reported | Requires data flow to a consumer |
| — | **SA1** (FP) | Not reported by the LLM. `discount/` was not in the Phase 2 file set. |

**Overlap:** none. No issue was reported by both Bandit and the LLM. Bandit adds one finding, SA1, which is a likely false positive.

**Summary.** The LLM found issues in how the application's own logic handles untrusted data, such as a deny-list sanitizer, a helper that bypasses escaping and a URL validator. Bandit cannot express any of these. Bandit's value here is mainly negative evidence: across the whole package it confirmed that the usual dangerous Python APIs are absent. That agrees with the paths Phase 2 judged not vulnerable: SQL injection through `SearchQuery`, SSTI in email templates and OS command injection (Phase 2, list after the §4.5 table).

## 5.6 Appendix: scan files

| File | Content |
|---|---|
| `Phase3/bandit.yaml` | Bandit configuration (exclusions) |
| `Phase3/run_bandit.sh` | Exact commands for both runs |
| `Phase3/scan/bandit_full.json`, `.txt` | Complete scan output (96 results, per-file metrics) |
| `Phase3/scan/bandit_injection_xss.json`, `.txt` | Injection/XSS-only scan output (1 result) |

Reproduce from the HW1 root: `py -m venv .venv`, then `.venv/Scripts/python -m pip install bandit==1.9.4`, then `bash Phase3/run_bandit.sh`.
