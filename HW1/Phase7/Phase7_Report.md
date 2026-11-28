# Phase 7: Remediation

We fixed the two main confirmed vulnerabilities, one injection and one HTML injection, at the root cause. To retest them we applied both fixes, restarted the API and the worker, and repeated the original tests.

### Vulnerability 1: `tsquery` injection (F1)
- **Root cause:** `_sanitize_word` in `core/search.py:22` uses a deny-list that misses the backslash, the `tsquery` escape character.
- **Original code:**
  ```python
  return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
  ```
- **Fixed code:** keep only safe characters, as the function's own docstring describes:
  ```python
  return re.sub(r"[^\w@.\-]", " ", word).strip()
  ```
- **Why it works:** no operator or escape character can reach `to_tsquery`. Prefix, OR, NOT and phrase search still work, because Saleor adds those operators itself after cleaning each word.
- **Regression test:** Saleor's own tests for search and email formatting (`core/tests/test_search.py`, `core/tests/test_postgresql_search.py`, `plugins/tests/test_email_common.py`): 86 passed, 0 failed.
- **DAST retest (M03 inputs):**

| `search` value | Before the fix | After the fix |
|---|---|---|
| `jui` | 4 products | 4 products |
| `jui\` | 0 products | 4 products |
| `"juice\"` | Error: there is no escaped character | 4 products |
| `"apple juice\"` | Error: syntax error in tsquery | 1 product |
| `"apple juice"` | 1 product | 1 product |
| `coffee OR tea` | 3 products | 3 products |

### Vulnerability 2: HTML injection in order emails (F2)
- **Root cause:** `format_address` in `plugins/email_common.py:127-139` returns `pybars.strlist`, which pybars prints without escaping, so customer address fields reach the email as HTML.
- **Original code:**
  ```python
  if inline is True:
      return pybars.strlist([", ".join(address_lines)])
  return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Fixed code:** escape each line before it is marked safe (with `import html` at the top of the module):
  ```python
  address_lines = [html.escape(line) for line in address_lines]
  if inline is True:
      return pybars.strlist([", ".join(address_lines)])
  return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Why it works:** the data is escaped at the exact point where it becomes "safe" HTML. This covers every template and every address field, and the `<br>` line breaks added by the helper still work.
- **Regression test:** the same 86 tests, which include the `format_address` tests.
- **DAST retest (M12):** a new guest checkout with `<b data-p4=1>P4-INJECT</b>` in `firstName` (order #26). The address block in both the customer and the staff email is now:
  ```
  &lt;b data-p4=1&gt;P4-INJECT&lt;/b&gt; Probe<br>1 Main St<br>NEW YORK, NY 10001<br>UNITED STATES<br>+12025550123
  ```

### SAST retest
Bandit 1.9.4 with the same configuration reports 0 results for the two changed files. The scoped injection and XSS scan of the whole package still reports only SA1 (F11), so the fixes add no new result.

The fixes are in `remediation.patch`. Evidence: `regression_pytest.txt`, `retest_results.md` and `retest_email_order26_*_body.html` (from `retest.mjs`), `bandit_patched_files.txt` and `bandit_patched_scoped.txt`. The fixes for the lower-severity issues are listed with each finding in the Phase 5 report.
