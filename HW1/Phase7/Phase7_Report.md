# Phase 7: Remediation

Two confirmed issues from different vulnerability families are fixed at the root cause. Each fix was re-tested with the Phase 4 procedure, checked against Saleor's own unit tests, and followed by a SAST and DAST re-scan. The complete diff against commit 441357f is `Phase7/remediation.patch`. It changes two files, `saleor/core/search.py` and `saleor/plugins/email_common.py`, and is reproduced in full at the end of this report.

| Fix | Finding | Family | Confirmed in |
|---|---|---|---|
| 1 | F1 / L1: injection into the PostgreSQL `tsquery` language | Injection | Phase 4 M03, Phase 5 |
| 2 | F2 / L7: stored HTML injection in order-confirmation emails | XSS / HTML injection | Phase 4 M12 and M12b, Phase 5 |

---

## Vulnerability 1: tsquery injection in product and order search (F1 / L1)

### Root cause
`_sanitize_word` in `saleor/core/search.py` cleaned each search word with a deny-list of tsquery metacharacters, `re.sub(r"[()&|!:<>\'*]", " ", word)`. The list leaves out the backslash, which is the tsquery escape character. The word is then assembled into a raw tsquery string and passed to `SearchQuery(..., search_type="raw")`, which becomes `to_tsquery('simple', <string>)`.

### Original vulnerable code (`core/search.py:22`)
```python
    Preserved: alphanumeric, underscore, hyphen, @, period
    Replaced with space: parentheses, &, |, !, :, <, >, ', *
    """
    return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
```

### Why the original code was insecure
The value is a bound SQL parameter, so this is not SQL injection. It is injection into the tsquery language. A backslash reaches `to_tsquery` and either changes the parsed query or makes PostgreSQL raise a `ProgrammingError`.
- **Changed query:** `jui` matches 4 products, but `jui\` matches 0, because the backslash escapes the `:` of the `:*` prefix operator.
- **Database errors:** in Phase 4 M03, `"apple juice\"` gave *"syntax error in tsquery"* and `"juice\"` gave *"there is no escaped character"*.

With `DEBUG=True`, the error message and stack trace are returned to an anonymous caller.

### Fixed code
The fix replaces the deny-list with the allow-list that the function's docstring already describes ("Preserved: alphanumeric, underscore, hyphen, @, period"):
```python
    Preserved: alphanumeric, underscore, hyphen, @, period
    Replaced with space: everything else (incl. backslash and all tsquery
    metacharacters), using an allow-list so no operator or escape character
    can reach to_tsquery(). See HW1 Phase 7 (L1 / F1).
    """
    return re.sub(r"[^\w@.\-]", " ", word).strip()
```

### Explanation of the fix
Every character outside `\w`, `@`, `.` and `-` is now replaced with a space before the query is assembled. That covers the backslash and any other tsquery operator, current or future. The safety of the function no longer depends on listing every dangerous character. Prefix, OR, negation and phrase search still work, because `parse_search_query` adds those operators itself after sanitizing each word.

There is one known change in behaviour: characters that the old list let through inside a word, such as `+`, `#`, `/` and `,`, are now replaced by a space. For example, `C++` is now searched as `C`, and `+12025550123` as `12025550123`. Accented letters still match `\w` and are kept: `café` is unchanged. We consider this acceptable for product search.

### Regression test
- **Saleor's own tests.** `saleor/core/tests/test_search.py`, `saleor/core/tests/test_postgresql_search.py` and `saleor/plugins/tests/test_email_common.py` were run with pytest inside the API container on the patched code: 86 passed, 0 failed (`Phase7/regression_pytest.txt`). These include the `_sanitize_word` tests and the `parse_search_query` tests: single word, implicit AND, OR, negation, quoted phrase and email.
- **Fix assertions.** `Phase7/scripts/regression_check.py` adds checks for the fix, for example `parse_search_query('"apple juice\"')` now returning `(apple <-> juice)`.

### Security retest (Phase 4 M03 re-run)
`Phase7/scripts/retest_L1.mjs` sends the M03 inputs to the running instance after the fix (`Phase7/retest_L1.log`):

| Input | Before (M03) | After fix |
|---|---|---|
| `"apple juice\"` | `ProgrammingError: syntax error in tsquery` | HTTP 200, `totalCount=1` |
| `"juice\"` | `ProgrammingError: there is no escaped character` | HTTP 200, `totalCount=4` |
| `juice` / `jui` / `"apple juice"` / `coffee OR tea` | 4 / 4 / 1 / 3 | 4 / 4 / 1 / 3 (unchanged) |

### SAST and DAST retest results
- **SAST (Bandit 1.9.4).** The full scan was repeated on the patched tree with the Phase 3 configuration. It returned the same 96 results as the unpatched commit, with no new results and none removed (`Phase7/scan/bandit_full_patched.json`; the two changed files alone are in `Phase7/scan/bandit_patched_files.txt`). Bandit never flagged F1 in the first place, so the re-scan only shows that the fix adds no new SAST finding.
- **DAST (sqlmap 1.9.11).** sqlmap was re-run with the Phase 4 settings (`--level=5 --risk=3 --technique=BEUST`) against the three search parameters that go through the patched code: Q1 `products(search)`, Q3 `productVariants(search)` and Q4 `orders(search)`. All three are still reported "not injectable" (`Phase7/scan/sqlmap/`).
- **ZAP.** The ZAP active scan was not repeated. Its only alerts were false positives unrelated to these code paths (Phase 4 D1, D2), and it never reached the tsquery behaviour. The manual retest above is the relevant DAST check for this fix.

The database error no longer occurs, and ordinary searches return the same results as before.

---

## Vulnerability 2: HTML injection in order-confirmation emails (F2 / L7)

### Root cause
`format_address` in `saleor/plugins/email_common.py` builds the address block by joining raw address lines with `<br>` and returning `pybars.strlist([...])`. `strlist` is pybars' "already safe" type, so `{{format_address …}}` in the email templates outputs it without HTML escaping. It is the pybars equivalent of Django's `mark_safe`. The address fields (`firstName`, `streetAddress1`, …) are plain `CharField`s with no character validation, and they come straight from the anonymous checkout's `shippingAddress` and `billingAddress`.

### Original vulnerable code (`plugins/email_common.py:127-139`)
```python
    phone = address.get("phone")
    if include_phone and phone:
        address_lines.append(str(phone))
    if inline is True:
        return pybars.strlist([", ".join(address_lines)])
    return pybars.strlist(["<br>".join(address_lines)])
```

### Why the original code was insecure
An anonymous customer can put any HTML, such as `<b>…</b>`, `<a href=…>` or `<img src=…>`, into an address field. It is then rendered unescaped in the HTML of the order-confirmation emails sent to the customer and to the store staff. In Phase 4 the marker `<b data-p4=1>P4-INJECT</b>` appeared raw in the customer email for order #21 (M12), and `<b data-p4s=1>P4-STAFF</b>` appeared raw in the staff email for order #22 (M12b). This lets an anonymous customer inject content into emails that staff receive, for example phishing links, tracking pixels or a spoofed layout. Whether a script would run depends on the mail client.

### Fixed code
```python
import html
...
    phone = address.get("phone")
    if include_phone and phone:
        address_lines.append(str(phone))
    # HW1 Phase 7 (L7 / F2): the helper returns pybars.strlist, which pybars emits
    # without escaping. Address fields are attacker-controlled (anonymous checkout),
    # so each line must be HTML-escaped here before it is marked safe.
    address_lines = [html.escape(line) for line in address_lines]
    if inline is True:
        return pybars.strlist([", ".join(address_lines)])
    return pybars.strlist(["<br>".join(address_lines)])
```

### Explanation of the fix
The escaping happens exactly where untrusted data is turned into a trusted `strlist`. It therefore covers every template that uses the helper and every address field at once. It escapes the data rather than blocking particular payloads: any `<`, `>`, `&` or `"` in an address field is neutralised, and normal international addresses are still formatted correctly. The `<br>` separators are HTML that the helper adds itself, so line breaks still render.

### Regression test
- **Saleor's own tests.** `saleor/plugins/tests/test_email_common.py` passes on the patched code, as part of the 86 tests above.
- **Fix assertions.** `Phase7/scripts/regression_check.py` checks that a normal address is formatted as before, and that `<b>x</b>` in `first_name` becomes `&lt;b&gt;x&lt;/b&gt;` with the `<br>` structure kept.

### Security retest (Phase 4 M12 re-run)
After the worker was restarted, a new guest checkout with the same `<b data-p4=1>P4-INJECT</b>` marker produced order #23 (`Phase7/retest_L7_checkout.log`). Both resulting emails were captured from Mailpit:
- **Customer email:** `Phase7/retest_L7_email.json` and `retest_L7_email_body.html`.
- **Staff email:** `Phase7/retest_L7_staff_email.json` and `retest_L7_staff_email_body.html`.

In both emails the address block now reads:

```
&lt;b data-p4=1&gt;P4-INJECT&lt;/b&gt; Probe<br>1 Main St<br>NEW YORK, NY 10001<br>UNITED STATES<br>+12025550123
```

The marker is escaped and no raw `<b>` tag reaches either email. The `<br>` line breaks still render.

### SAST and DAST retest results
- **SAST.** The same Bandit re-scan as for vulnerability 1 applies: no new results, and Bandit never flagged the `strlist` pattern, since it only recognises Django's and markupsafe's "safe string" APIs.
- **DAST.** No scanner can reach this sink, because finding it requires completing a checkout and reading the resulting email. The end-to-end retest above (checkout, then the captured customer and staff emails) is the DAST check for this fix.

---

## Applying and reproducing

The fixes are already applied in the `saleor/` submodule's working tree. To reproduce from a clean checkout, run from `HW1/`:

```bash
git -C saleor apply ../Phase7/remediation.patch
docker compose -f docker-compose.local.yml restart api worker
docker exec saleor-api-1 python -m pytest saleor/core/tests/test_search.py saleor/core/tests/test_postgresql_search.py saleor/plugins/tests/test_email_common.py
docker cp Phase7/scripts/regression_check.py saleor-api-1:/app/phase7_regression_check.py
docker exec saleor-api-1 python /app/phase7_regression_check.py   # fix assertions
node Phase7/scripts/retest_L1.mjs                                 # F1 retest
node Phase4/scripts/m12_email.mjs                                 # F2 retest; read both emails in Mailpit
SQLMAP_WORK=Phase7/scan/sqlmap bash Phase4/scripts/run_sqlmap.sh Q1_products_search Q3_productVariants_search Q4_orders_search
```

Note that `m12_email.mjs` writes its log to `Phase4/manual/M12_email.log`. Move that file afterwards if the Phase 4 evidence should be kept separate.

## Patch (`Phase7/remediation.patch`)

```diff
diff --git a/saleor/core/search.py b/saleor/core/search.py
index b27f79fa0c..2b9b5e07aa 100644
--- a/saleor/core/search.py
+++ b/saleor/core/search.py
@@ -17,9 +17,11 @@ def _sanitize_word(word: str) -> str:
     so that e.g. "22:20" becomes "22 20" (two separate tokens) rather than "2220".
 
     Preserved: alphanumeric, underscore, hyphen, @, period
-    Replaced with space: parentheses, &, |, !, :, <, >, ', *
+    Replaced with space: everything else (incl. backslash and all tsquery
+    metacharacters), using an allow-list so no operator or escape character
+    can reach to_tsquery(). See HW1 Phase 7 (L1 / F1).
     """
-    return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
+    return re.sub(r"[^\w@.\-]", " ", word).strip()
 
 
 def _tokenize(value: str) -> list[dict]:
diff --git a/saleor/plugins/email_common.py b/saleor/plugins/email_common.py
index cdd2a1aaa9..e3979332ce 100644
--- a/saleor/plugins/email_common.py
+++ b/saleor/plugins/email_common.py
@@ -1,3 +1,4 @@
+import html
 import logging
 import operator
 import os
@@ -134,6 +135,10 @@ def format_address(this, address, include_phone=True, inline=False, latin=False)
     phone = address.get("phone")
     if include_phone and phone:
         address_lines.append(str(phone))
+    # HW1 Phase 7 (L7 / F2): the helper returns pybars.strlist, which pybars emits
+    # without escaping. Address fields are attacker-controlled (anonymous checkout),
+    # so each line must be HTML-escaped here before it is marked safe.
+    address_lines = [html.escape(line) for line in address_lines]
     if inline is True:
         return pybars.strlist([", ".join(address_lines)])
     return pybars.strlist(["<br>".join(address_lines)])
```

## Disclosure

F2 (HTML injection by an anonymous customer into emails that staff receive) has the highest impact of the issues found. It should be reported privately to the Saleor maintainers, following the project's `SECURITY.md`, before this report is shared outside the course. All testing was done on a local instance only.
