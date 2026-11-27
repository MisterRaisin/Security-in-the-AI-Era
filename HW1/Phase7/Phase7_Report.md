# Phase 7: Remediation

Two confirmed issues from different vulnerability families are fixed at the **root cause**, re-tested with the Phase 4 procedures, and checked for regressions. The complete diff against the pinned commit is `Phase7/remediation.patch` (also reproduced below); it touches two files, `saleor/core/search.py` and `saleor/plugins/email_common.py`.

| Fix | Finding | Family | Confirmed in |
|---|---|---|---|
| 1 | F1 / L1 — injection into the PostgreSQL `tsquery` language | Injection | Phase 5, Phase 4 M03 |
| 2 | F2 / L7 — stored HTML injection in order-confirmation emails | XSS / HTML injection | Phase 5, Phase 4 M12 |

---

## Vulnerability 1 — tsquery injection in product/order search (F1 / L1)

### Root cause
`saleor/core/search.py:_sanitize_word` cleaned the search term with a **deny-list** that listed the tsquery metacharacters to remove — `re.sub(r"[()&|!:<>\'*]", " ", word)` — but **omitted the backslash `\`**, which is the `tsquery` escape character. The word is then assembled into a raw tsquery string and passed to `SearchQuery(..., search_type="raw")` → `to_tsquery('simple', <word>)`. A deny-list that misses one metacharacter of the target grammar is inherently fragile.

### Why the original code was insecure
The value is a bound SQL parameter, so this is **not** SQL injection — but it *is* injection into the `tsquery` mini-language. A backslash reaches `to_tsquery` and either changes the parsed query (`juice\` neutralises the `:*` prefix operator) or raises a PostgreSQL `ProgrammingError` (Phase 4 M03: `"apple juice\"` → *"syntax error in tsquery"*, `"juice\"` → *"there is no escaped character"*). With `DEBUG=True` the error message and stack trace are returned to an anonymous caller.

### The fix (root cause)
Replace the deny-list with the **allow-list the function's own docstring already describes** ("Preserved: alphanumeric, underscore, hyphen, @, period"):

```python
-    return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
+    return re.sub(r"[^\w@.\-]", " ", word).strip()
```

Now *any* character outside `[A-Za-z0-9_@.\-]` — including the backslash and every current or future tsquery operator — is replaced with a space before assembly. No escape or operator character can reach `to_tsquery`.

### Why the fix addresses the underlying vulnerability
It is a positive-security (allow-list) control: correctness no longer depends on enumerating every dangerous character. The prefix/OR/negation/phrase features are built by `parse_search_query` from the *sanitised* tokens, so they keep working; only raw operator characters embedded **inside a word** are removed, which was already the intent.

### Regression testing
`Phase7/scripts/regression_check.py` (run in the api container) re-asserts the existing Saleor unit tests in `saleor/core/tests/test_search.py` and adds the fix assertions:

```
F1 regression (existing unit tests): PASS
F1 fix (backslash stripped): PASS; parse('"apple juice\"') -> '(apple <-> juice)'
```

The four `_sanitize_word` tests and the `parse_search_query` tests (single word, implicit AND, OR, negation, quoted phrase, email) all still hold — the allow-list is a superset-safe tightening of the deny-list for every existing case.

### Security retest (Phase 4 M03 re-run)
`Phase7/scripts/retest_L1.mjs` against the running instance after the fix (`Phase7/retest_L1.log`):

| input | before (M03) | after fix |
|---|---|---|
| `"apple juice\"` | `ProgrammingError: syntax error in tsquery` | HTTP 200, `totalCount=1` |
| `"juice\"` | `ProgrammingError: there is no escaped character` | HTTP 200, `totalCount=4` |
| `juice` / `jui` / `"apple juice"` / `coffee OR tea` | worked | still worked (4 / 4 / 1 / 3) |

The database error is gone and ordinary search is unaffected. **No longer exploitable.**

---

## Vulnerability 2 — HTML injection in order-confirmation emails (F2 / L7)

### Root cause
`saleor/plugins/email_common.py:format_address` builds the address block by joining raw address lines with `<br>` and returning `pybars.strlist([...])`. A `strlist` is pybars' "already-safe" type, so the Handlebars `{{format_address …}}` call in the email templates emits it **without HTML-escaping** — the pybars equivalent of Django's `mark_safe`. The address fields (`firstName`, `streetAddress1`, …) are plain `CharField`s with no character validation and come straight from the **anonymous** checkout `shippingAddress` / `billingAddress`.

### Why the original code was insecure
An anonymous customer can put `<b>…</b>`, `<a href=…>`, `<img src=…>` — any HTML — into an address field and have it rendered **unescaped** in the HTML body of the order-confirmation emails sent to the customer **and to store staff** (Phase 4 M12: the marker `<b data-p4=1>P4-INJECT</b>` appeared raw in both the customer email #21 and the staff email #22). This is attacker-to-staff HTML/content injection (phishing links, tracking pixels, layout spoofing), with script execution depending on the mail client.

### The fix (root cause)
HTML-escape every address line *before* it is placed into the `strlist`, so the bytes handed to pybars as "safe" are genuinely safe:

```python
     if include_phone and phone:
         address_lines.append(str(phone))
+    # address fields are attacker-controlled (anonymous checkout); escape before
+    # marking safe, because pybars.strlist bypasses Handlebars escaping.
+    address_lines = [html.escape(line) for line in address_lines]
     if inline is True:
         return pybars.strlist([", ".join(address_lines)])
     return pybars.strlist(["<br>".join(address_lines)])
```

(`import html` added at the top of the module.) The `<br>` separators are still literal HTML we add ourselves, so the line breaks render; only the **data** is escaped.

### Why the fix addresses the underlying vulnerability
The escaping is applied at the exact boundary where untrusted data becomes a trusted `strlist`, so it covers every caller and template that uses the helper and every address field at once. It escapes the *data*, not a particular payload, so it is not a block-list of one test string — any `<`, `>`, `&`, `"` in an address field is neutralised while legitimate international address formatting is preserved.

### Regression testing
`Phase7/scripts/regression_check.py` asserts the helper still formats a normal address and now escapes markup:

```
F2 fix (address HTML-escaped): PASS
```

(`<b>x</b>` in `first_name` becomes `&lt;b&gt;x&lt;/b&gt;`, and the surrounding address lines/`<br>` structure is intact.)

### Security retest (Phase 4 M12 re-run)
After restarting the worker, a fresh guest checkout with the same `<b data-p4=1>P4-INJECT</b>` marker produced order #23; the captured email (`Phase7/retest_L7_email_body.html`) now contains:

```
… <td class="address" …>  &lt;b data-p4=1&gt;P4-INJECT&lt;/b&gt; Probe<br>1 Main St…
```

The marker is HTML-escaped; no raw `<b>` tag reaches the email body. **No longer exploitable.**

---

## Applying and reproducing

The fixes are already applied to the `saleor/` submodule working tree. To reproduce from a clean checkout:

```bash
git -C saleor apply ../Phase7/remediation.patch      # or: git -C saleor apply Phase7/remediation.patch from HW1/
docker compose -f docker-compose.local.yml restart api worker
docker cp Phase7/scripts/regression_check.py saleor-api-1:/app/phase7_regression_check.py
docker exec saleor-api-1 python /app/phase7_regression_check.py   # regression + fix assertions
node Phase7/scripts/retest_L1.mjs                                 # security retest, F1
node Phase4/scripts/m12_email.mjs                                 # security retest, F2 (then read Mailpit)
```

## Patch

```diff
--- a/saleor/core/search.py
+++ b/saleor/core/search.py
@@ _sanitize_word
-    Replaced with space: parentheses, &, |, !, :, <, >, ', *
+    Replaced with space: everything else (incl. backslash and all tsquery metacharacters)
-    return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
+    return re.sub(r"[^\w@.\-]", " ", word).strip()

--- a/saleor/plugins/email_common.py
+++ b/saleor/plugins/email_common.py
+import html
@@ format_address
     if include_phone and phone:
         address_lines.append(str(phone))
+    address_lines = [html.escape(line) for line in address_lines]
     if inline is True:
         return pybars.strlist([", ".join(address_lines)])
     return pybars.strlist(["<br>".join(address_lines)])
```

## Disclosure

F2 (anonymous HTML injection into staff-facing emails) is the highest-impact issue and must be reported privately to the Saleor maintainers following the project's `SECURITY.md` before this report is shared outside the course. All testing was performed on a local instance only.
