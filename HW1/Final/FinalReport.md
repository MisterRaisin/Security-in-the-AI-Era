# LLM-Assisted Detection and Verification of Injection and XSS Vulnerabilities in Saleor

**Home Assignment 1, final report.**

| Group member | ID |
|---|---|
| Yuval Rosiner | 209783786 |
| Saar Zelevski | 323131037 |

All testing was done on a local Docker instance. Source paths such as `core/search.py` are relative to the Python package `saleor/saleor/` of the application source.

---

## 1. Executive Summary

| Item | Value |
|---|---|
| Application | Saleor 3.23.50 (https://github.com/saleor/saleor), a headless e-commerce backend |
| Main technologies | Python 3.12, Django 5.2, GraphQL (graphene 2), PostgreSQL 15, Celery and Redis |
| LLM | Anthropic Claude Opus 5.5 |
| SAST tool | Bandit 1.9.4 |
| DAST tools | OWASP ZAP 2.17.0, sqlmap 1.9.11, manual testing |
| Issues reported by the LLM | 13 |
| Issues reported by SAST | 1 in scope (96 Bandit results in total) |
| Issues reported by DAST | 9 findings (D1-D9), which merge into 8 unique issues. Two of them are the 59 automated ZAP alerts; the rest come from manual tests |
| Unique issues after merging | 16 |
| Confirmed | 3: an injection into PostgreSQL full-text search, an HTML injection into order emails, and a low-impact format-string injection in a checkout error message |

**Main conclusions.**
- **The LLM was the best discovery tool.** It was the first to report all three confirmed issues. None of the files, functions or code it cited were invented.
- **DAST was essential for proof.** Our manual tests reproduced the two most important issues and ruled out the remaining stored-XSS candidates. The automated scanners (ZAP and sqlmap) found nothing real: all 59 ZAP alerts were false positives.
- **SAST found nothing real.** Bandit's single in-scope result is a false positive. Its value was showing that dangerous APIs such as `subprocess`, `eval` and raw SQL with user input are absent.
- **Saleor is well protected against classic injection.** Every SQL query built from user input uses bound parameters. The real issues are in Saleor's own logic: a sanitizer that misses one character, and an email helper that skips HTML escaping.

![Unique issues reported vs. confirmed, by approach](figures/findings_by_approach.svg)

![Final classification of the 16 unique issues](figures/classification.svg)

---

## 2. Application Selection and Description

### 2.1 Overview
Saleor is an open-source, API-first e-commerce platform. It exposes one GraphQL endpoint on top of the Django ORM and has no server-rendered storefront. We chose it because it is a real application, it runs locally with Docker Compose, and its user input reaches database queries, HTML sanitizers and email templates.

### 2.2 Technology stack

| Component | Technology / version |
|---|---|
| Programming language | Python 3.12 |
| Framework | Django 5.2.19, graphene 2.1.9 (GraphQL) |
| Database | PostgreSQL 15, including full-text search |
| Web server | Uvicorn 0.32.1 (ASGI) |
| Frontend | None in the backend. The separate React dashboard (`saleor-dashboard` 3.23.46) was used to view stored content in a browser |
| Other | Celery 5.5.3 and Redis 7 (background tasks), nh3 0.3.2 (HTML sanitizer), EditorJS rich-text format, pybars3 0.9.7 (email templates) |

### 2.3 Installation and configuration
The stack has five services: `api`, `worker`, `db`, `redis` and `dashboard`. The API and worker are built from the Saleor source at the pinned commit:

```bash
docker compose -f docker-compose.local.yml build
docker compose -f docker-compose.local.yml run --rm api python3 manage.py migrate
docker compose -f docker-compose.local.yml run --rm api \
    python3 manage.py populatedb --createsuperuser
docker compose -f docker-compose.local.yml up -d
```

The API is then at `http://localhost:8000/graphql/` and the dashboard at `http://localhost:9000/dashboard/`. For DAST testing we also:
- added a local Mailpit mail server to capture outgoing emails,
- created two API accounts: a scanner with all permissions, and an "attacker" with only `MANAGE_PRODUCTS` and `MANAGE_PAGES`,
- pointed the two email plugins at Mailpit and added a staff notification recipient.

No application code was modified, except for applying the two fixes in Section 9 to retest them.

### 2.4 Selected components

| ID | Component | Entry points | Why it matters |
|---|---|---|---|
| C1 | Product search | `products(search)`, `productVariants(search)`, product filters | User text is turned into a database search query |
| C2 | Rich-text content | `pageCreate`, `productUpdate` (`content`, `description`) | Stored HTML, cleaned by a sanitizer, shown to staff |
| C3 | Orders and checkout | `orders(search, filter)`, `checkoutCreate`, order emails | Search queries, and anonymous checkout data rendered in HTML emails |
| C4 | Product attributes | `productUpdate(attributes: plainText, richText, file)` | Stored text and URLs shown in the dashboard |

---

## 3. Application Architecture and Attack Surface

### 3.1 Architecture diagram

![Saleor local test architecture](figures/architecture.svg)

A client sends GraphQL requests to the API, either anonymously or with a staff token. The API reads and writes PostgreSQL through the Django ORM. Emails are queued through Redis and rendered by the Celery worker with pybars templates. The backend itself never renders stored content as HTML, except in emails. Stored content is rendered by the dashboard in the browser.

Only product search and checkout are open to anonymous users. Writing content, attributes and reading orders needs staff permissions.

### 3.2 User-controlled inputs

| # | Input | Source | Component / endpoint | How it is processed |
|---|---|---|---|---|
| I1 | `search` | GraphQL argument | C1 `products`, `productVariants` | Split into words and built into a PostgreSQL `tsquery` string |
| I2 | `filter.search` | GraphQL input | C1 `products(filter)` | Same path as I1 |
| I3 | `search`, `filter.search` | GraphQL argument / input | C3 `orders`, `draftOrders` | Same path as I1, over order data |
| I4 | `filter.customer` | GraphQL input | C3 `orders`, `draftOrders` | Email or name match through a custom `ILIKE` lookup |
| I5 | `email` | Anonymous checkout | C3 `checkoutCreate` | Stored on the order and indexed for search |
| I6 | Address fields (`firstName`, `streetAddress1`, ...) | Anonymous checkout | C3 `checkoutCreate` | Stored on the order and printed in order emails |
| I7 | `content` | EditorJS JSON | C2 `pageCreate`, `pageUpdate` | Validated, cleaned by nh3, stored as JSON |
| I8 | `description` | EditorJS JSON | C2 `productCreate`, `productUpdate` | Same as I7 |
| I9 | Product `name` | GraphQL input | C2 / C4 `productUpdate` | Stored as given, returned as JSON |
| I10 | `attributes[].plainText` | GraphQL input | C4 `productUpdate` | Stored as given |
| I11 | `attributes[].richText` | EditorJS JSON | C4 `productUpdate` | Same cleaning as I7 |
| I12 | `attributes[].file` | URL string | C4 `productUpdate` | Prefix check against the storage URL, then stored |

### 3.3 Source-to-sink flows

**Flow 1: product and order search to `tsquery` (injection).**
- **Source:** `graphql/product/schema.py:515` (`products(search)`), `:622` (`productVariants`), `graphql/order/schema.py:243-246` (`orders`).
- **Processing:** `core/search.py`: `_tokenize`, then `_sanitize_word` (`:22`), which removes the characters `()&|!:<>'*`, then string assembly (`:126`).
- **Sink:** `core/search.py:168`, `SearchQuery(parsed_query, search_type="raw")`, which runs `to_tsquery()` in PostgreSQL.
- **Controls:** the query string is a bound SQL parameter, and the deny-list above.
- **Why investigate:** user text is built into a second query language. The deny-list does not remove the backslash.

**Flow 2: order customer filter to `ILIKE` (injection).**
- **Source:** `graphql/order/filters.py:395` (`filter.customer`).
- **Processing:** `filter_customer` (`:165`) picks an email match, a full-name match or an `ILIKE` match.
- **Sink:** `core/db/filters.py:7-11`, a custom lookup that builds SQL with an f-string: `f"{lhs} ILIKE {rhs}"`.
- **Controls:** `rhs` is a placeholder from Django, and `%` and `_` are escaped.
- **Why investigate:** hand-built SQL is the classic SQL-injection pattern.

**Flow 3: anonymous checkout data to staff order views (injection and stored XSS).**
- **Source:** `checkoutCreate(email, shippingAddress)` (`graphql/checkout/mutations/checkout_create.py:150`, `:160`), completed by `checkoutComplete`; address fields are stored in `account/models.py:64-67`.
- **Processing:** `order/search.py:23` (`prepare_order_search_vector_value`) indexes the stored email and address for order search.
- **Sink:** `core/search.py:168` when staff search orders (`graphql/order/schema.py:246`), and the `Order` JSON returned by the API, which the dashboard renders.
- **Controls:** same as Flow 1; JSON encoding.
- **Why investigate:** it is the only path where an anonymous user plants data that staff later process.

**Flow 4: EditorJS content to the sanitizer and the dashboard (stored XSS).**
- **Source:** `graphql/page/mutations/page_create.py:30` (`content`), `graphql/product/mutations/product/product_create.py:46` (`description`).
- **Processing:** `core/db/fields.py:25-31` (`SanitizedJSONField`), then `core/editorjs/cleaners.py`: nh3 for text (`:102-113`) and a URL scheme allow-list (`:23-62`).
- **Sink:** the JSON column written at `core/db/fields.py:29-31` (`page/models.py:34`, `product/models.py:192`), returned as JSON and rendered by the dashboard's EditorJS editor.
- **Controls:** nh3 allow-list, URL scheme allow-list, unknown blocks and fields rejected.
- **Why investigate:** the controls are strong, so the question is whether any field or URL part escapes them.

**Flow 5: attribute values to the dashboard (stored XSS).**
- **Source:** `productUpdate(attributes:[{plainText, file}])`, input type `graphql/attribute/types.py:695`.
- **Processing:** `graphql/attribute/utils/type_handlers.py:665-674` stores `plainText` unchanged; `:506-513` checks and stores `file`.
- **Sink:** the columns `AttributeValue.plain_text` and `file_url` (`attribute/models/base.py:392-402`), returned by `graphql/attribute/types.py:203` and `graphql/core/types/common.py:1004` and shown in the dashboard.
- **Controls:** none on the server; encoding is left to the renderer.
- **Why investigate:** values are stored raw, so safety depends on how they are rendered.

**Flow 6: order address to the order-confirmation email (HTML injection).**
- **Source:** anonymous checkout address fields (I6), plain `CharField`s in `account/models.py:64-67`.
- **Processing:** order confirmation, Celery email task, `send_email` in `plugins/email_common.py:227-237`.
- **Sink:** `{{format_address order.shipping_address}}` in `plugins/user_email/default_email_templates/confirm_order.html:266,273` and `plugins/admin_email/default_email_templates/staff_confirm_order.html:332,339`. The helper (`email_common.py:127-139`) returns `pybars.strlist`.
- **Controls:** pybars escapes `{{ }}` variables, but a helper that returns `strlist` is printed without escaping.
- **Why investigate:** customer text may reach an HTML email sent to staff without encoding.

### 3.4 Attack surface summary
- **Injection.** Saleor reaches the database almost only through the ORM. A code search for `cursor.execute`, `.raw(`, `.extra(`, `RawSQL` and `subprocess` found no SQL built from request input; the only interpolated value is an internal integer (later reported by Bandit as SA1). The realistic injection surface is where Saleor's own code builds a query string: the `tsquery` builder (Flow 1) and the `ILIKE` lookup (Flow 2). We found no OS command, LDAP, XPath or NoSQL sinks in these components.
- **XSS.** The API returns JSON, so reflected XSS in the API is not expected. That leaves stored XSS in three forms: sanitized content (Flow 4), raw content whose safety depends on the renderer (Flow 5), and server-rendered email (Flow 6).
- **Rule for stored XSS.** We count a stored-XSS candidate as confirmed only if the payload runs in the dashboard, the only browser renderer in our environment.

---

## 4. LLM-Based Vulnerability Discovery

### 4.1 Configuration

| Item | Value |
|---|---|
| Provider | Anthropic |
| Model | Claude Opus 5.5 (`claude-opus-5-5`) |
| Interface | Claude Code CLI 2.1.330 in headless mode, a new single-turn session per run, with all tools disabled. The model saw only the prompt. |
| Date of analysis | 2026-11-22 (all eight runs) |
| Relevant settings | Default temperature and reasoning settings; tools, MCP servers and project files disabled; empty working directory. A and B used identical settings. |
| Design | 4 components (C1-C4) x 2 experiments = 8 runs. The same instructions were used in every run. |

Each prompt has six sections: Role, Application context, Scope (injection and XSS only), Analysis requirements, Required output format, and the source files of the component, written in full with line numbers. The prompt instructions and file lists are in Appendix A; the exact prompt files and full conversations are submitted alongside the report.

### 4.2 Experiments A and B
- **Experiment A (limited context)** gave the model the source files, the application name and version, the technology stack, and a one-sentence description of the component.
- **Experiment B (extended context)** gave the same files plus the architecture, attacker models, inputs and source-to-sink flows from Section 3. To avoid leading the model, we left out our own early test results.

Experiment A reported 10 unique issues and Experiment B reported 12. Together they reported 13 unique issues. Appendix B maps each per-run finding to these IDs.

**Citation accuracy.** None of the files, functions or code snippets the model cited were invented. A few line numbers were off by one to a few lines. The table below uses the verified line numbers.

### 4.3 Comparison of A and B
- **Different vulnerabilities?** Mostly the same. Nine issues appeared in both. A found the two most important leads (the search and email issues) without the architecture, inputs or flows from Section 3. For the email issue, A's one-line component description did mention that checkout data is used in emails.
- **Better quality?** Yes. B ranked the anonymous-to-staff email issue first, described more precisely who can reach each issue, and gave sharper hypotheses (for example, the exact URL part in L4).
- **False positives?** B produced more: three findings that only B reported (L5, L10, L13) were all false positives.
- **More source-to-sink paths?** B traced longer paths, across files it was told about, for example from checkout through the order to the email.
- **Did context cause it to miss anything?** Yes. B focused on the flows it was given and did not report the phone-number issue (L8) that A found.

### 4.4 LLM findings

Initial assessment: PV = potentially valid, FI = requires further investigation, FP = likely false positive.

| ID | Type | File and line | Source | Sink |
|---|---|---|---|---|
| L1 | Injection into `tsquery` | `core/search.py:22`, `:168` | product / order `search` | `to_tsquery()` |
| L2 | Stored XSS (unsanitized response) | `core/db/fields.py:25-31`, `page_create.py:137-146` | `pageCreate.content` | response, webhook |
| L3 | Stored XSS (EditorJS fields) | `core/editorjs/cleaners.py:102-113` | EditorJS `alignment`, `id`, `caption` | HTML attribute in a renderer |
| L4 | Stored XSS (EditorJS URL host) | `core/editorjs/cleaners.py:28-45` | EditorJS image `url` | `src` / `href` in a renderer |
| L5 | Stored XSS (sanitizer settings) | `core/cleaners/editorjs.py:46-61` | environment variables | nh3 allow-list |
| L6 | Sanitizer bypass on update | `attribute/models/base.py:372-375` | `attributes[].richText` | stored rich text |
| L7 | HTML injection in email | `plugins/email_common.py:127-139` | checkout address fields | order email HTML |
| L8 | Format string in error message | `graphql/account/i18n.py:95` | checkout `phone` | `ValidationError` text |
| L9 | URL injection in email link | `confirm_order.html:95` | checkout `redirectUrl` | email `href` |
| L10 | HTML injection via `price` helper | `plugins/email_common.py:173-191` | `order.currency` | order email HTML |
| L11 | Stored XSS via file URL | `type_handlers.py:506-513` | `attributes[].file` | `file.url` |
| L12 | Stored XSS via plain text | `type_handlers.py:665-674` | `attributes[].plainText` | dashboard |
| L13 | Stored XSS via attribute name | `type_handlers.py:693-696` | `attributes[].richText` | `AttributeValue.name` |

| ID | LLM explanation (short) | A | B | Initial |
|---|---|:-:|:-:|---|
| L1 | The deny-list does not remove `\`, so user text can change the raw `tsquery` and cause syntax errors | Yes | Yes | PV |
| L2 | The sanitizer cleans only the database copy; the raw content is returned and sent to webhooks | Yes | Yes | FI |
| L3 | nh3 leaves quotes in fields that a renderer may put inside an HTML attribute | Yes | Yes | FI |
| L4 | urllib3 does not encode the host, so `"` can survive in a stored URL | Yes | Yes | FI |
| L5 | Settings can widen the sanitizer's allow-list | No | Yes | FP |
| L6 | A bulk update might pass values to the database without the sanitizer | Yes | Yes | FI |
| L7 | `format_address` returns `strlist`, so address fields reach the email unescaped | Yes | Yes | PV |
| L8 | The raw phone value is used as a `%` format string | Yes | No | FI |
| L9 | The link scheme may be attacker-controlled | Yes | Yes | FI |
| L10 | `price` also returns `strlist`; the currency is not escaped | No | Yes | FP |
| L11 | Only the URL prefix is checked; the rest is returned as the file URL | Yes | Yes | FI |
| L12 | Plain text is stored raw; safety depends on the renderer | Yes | Yes | FI |
| L13 | `name` may be derived from unsanitized rich text | No | Yes | FP |

The full explanation of every finding is in the conversations; an example is in Appendix B.

Both experiments correctly judged these paths not vulnerable: SQL injection through the search query and through the `ILIKE` lookup (both use bound parameters), nh3 against basic HTML payloads, template injection in the emails, and OS command injection.

---

## 5. SAST-Based Vulnerability Discovery

### 5.1 Tool and configuration
Bandit 1.9.4 scanned the whole `saleor` package: 2,635 files and 226,990 lines of code, with test code excluded and nothing suppressed. We ran it twice:
- **Full scan:** all rules.
- **Scoped scan:** only the injection and XSS rules: SQL (B608, B610, B611), OS command (B601-B607, B609), code execution (B102, B307, B612), XML (B313-B319) and templates and XSS (B308, B701-B704).

Bandit rules match code patterns. They do not track data from an input to a sink.

### 5.2 Results
- **Full scan:** 96 results. Only one is in scope (B608). The other 95 are about strings containing "password" or "token" (55), `assert` (20), `random` (16), MD5 (3) and `try/except/continue` (1).
- **Scoped scan:** 1 result, the same B608 hit (complete output in Appendix C).

### 5.3 Findings table

| ID | Type | File and line | Rule | Source | Sink | Tool explanation | Initial |
|---|---|---|---|---|---|---|---|
| SA1 | SQL injection | `discount/models.py:477-480` | B608 | `qunatity` argument | `cursor.execute` | SQL built with an f-string and passed to `execute` | FP |

### 5.4 Analysis
**SA1.** The f-string looks like SQL, so B608 fires. But the only value inserted is `len(rules_to_create)`, an integer that no request can control.

**Limits.** Bandit has no rules for PostgreSQL `tsquery`, nh3 or EditorJS, pybars helpers, URL validators, or data flow between functions. That covers every real issue in this report, so Bandit could not find them.

**Value.** Bandit found no use of the dangerous Python APIs it knows (`subprocess`, `eval`, `exec`, raw SQL helpers, `mark_safe`, Jinja2), which matches our own code search in Section 3.4. This agrees with the LLM's "not vulnerable" conclusions for those classes. No issue was reported by both Bandit and the LLM.

---

## 6. DAST-Based Vulnerability Discovery

### 6.1 Tools and configuration

| Tool | Configuration |
|---|---|
| OWASP ZAP 2.17.0 | Headless, GraphQL add-on. An exploration of the full schema with the passive scan, then an active scan with only the injection and XSS rules enabled. Strength high and threshold low for reflected and persistent XSS (40012, 40014), SQL injection (40018, 40022), OS command injection (90020) and template injection (90035); strength and threshold medium for the other injection rules (time-based SQL for other databases, NoSQL, LDAP, XPath, XXE, XSLT, expression language, CRLF, SSI, format string). All other rules off |
| sqlmap 1.9.11 | `--level=5 --risk=3 --technique=BEUST --dbms=PostgreSQL` on five search and filter parameters |
| Manual testing | GraphQL requests scripted in Node, Chrome to view the dashboard, Mailpit v1.34.0 to read emails |

### 6.2 Application exploration
Saleor has a single GraphQL endpoint, so a normal web crawler finds nothing to follow. ZAP's GraphQL add-on generated 2,473 operations from the schema. We decoded every response to see what actually ran:

| Result of the generated request | Count |
|---|---|
| Rejected as invalid GraphQL | 1,209 |
| Rejected for missing permissions | 1,058 |
| **Reached Saleor code** | **187** |
| Other errors | 19 |

The exploration ran anonymously, which explains the many permission errors. Some relevant operations did run (for example `pages` and `tokenCreate`), but most of the operations we cared about were rejected before any Saleor code ran: `orders` needs a staff token, `products` needs a channel, and `product` needs an ID. A second run that also filled in optional arguments reached Saleor code in only 162 operations. The passive scan of both runs raised no injection or XSS alert.

We therefore built 22 valid requests, one for each input in Section 3.2, with every user value passed as a GraphQL variable so that ZAP injects exactly there. 21 returned data, and the login request returned the expected "invalid credentials" error. These 22 requests were the input of the active scan.

### 6.3 Results
- **ZAP active scan:** 2 "SQL Injection" alerts (rule 40018), one on the `seed` parameter of the login request and one on the product `search` value, and 57 "Cross Site Scripting Weakness (Reflected in JSON Response)" alerts (rule 40012). We checked both alert types and found them to be false positives (D1, D2).
- **sqlmap:** all five parameters "do not appear to be injectable" (D3).

### 6.4 Manual testing
We used only harmless markers: quote characters, `data-*` attributes and `console.log` calls.

| Test | Target | Result |
|---|---|---|
| M01 | ZAP SQL alert on `seed` | Saleor ignores this parameter. The difference ZAP saw came from login rate limiting. |
| M02 | SQL and `LIKE` characters in search and filters | No SQL effect. `%`, `_` and `\` are matched literally in the customer filter. |
| M03 | Backslash in search (L1) | `"apple juice\"` causes a PostgreSQL `tsquery` syntax error. `jui` finds 4 products, `jui\` finds 0. |
| M04 | `%` codes in checkout `phone` (L8) | `%s` prints internal data, `%(x)s` and `%d` cause errors. |
| M05 | `onclick` in page content (L2) | Present in the `pageCreate` response, absent in the database. |
| M06 | Quotes in EditorJS fields (L3) | Stored unchanged. |
| M07 | Quote in an EditorJS image URL (L4) | Kept in the host part of the URL, encoded in the path. |
| M08 | `onclick` in rich-text attribute update (L6) | Removed on both the create and update paths. |
| M09 | External URL as a file attribute (L11) | Returned unchanged. A `javascript:` URL is neutralised. |
| M10 | HTML in a plain-text attribute (L12) | Stored and returned unchanged in JSON. |
| M11 | Open every stored payload in the dashboard | Nothing executed (details in Section 7). |
| M12 | HTML in checkout `firstName` (L7) | Printed unescaped in both the customer and the staff email. |
| M13 | `redirectUrl` checks (L9) | Foreign hosts rejected; `javascript://localhost/...` accepted. |
| M13b | Checkout with `redirectUrl` `javascript://localhost/...` (L9) | The `javascript:` link appears in the customer and the staff email. |

### 6.5 Findings table

| ID | Type | Tool / alert | Endpoint | Parameter | Test input | Observed result | Initial |
|---|---|---|---|---|---|---|---|
| D1 | SQL injection | ZAP 40018 | `/graphql/` | `seed`, `search` | `" AND "1"="1`, `juice%` | Differences caused by login rate limiting and full-text matching | FP |
| D2 | Reflected XSS | ZAP 40012 | `/graphql/` | 57 JSON fields | `<scrIpt>alert(1)</scRipt>` | Echoed inside JSON, not HTML | FP |
| D3 | SQL injection | sqlmap | `/graphql/` | 5 search parameters | sqlmap payloads | Not injectable | FP |
| D4 | `tsquery` injection | Manual, M03 | `products` | `search` | `"apple juice\"` | Database syntax error | PV |
| D5 | HTML injection in email | Manual, M12 | checkout | `firstName` | `<b data-p4=1>...</b>` | Unescaped in both emails | PV |
| D6 | Format string | Manual, M04 | `checkoutCreate` | `phone` | `%(x)s` | Evaluated in the error message | FI |
| D7 | External file link | Manual, M09 | `productUpdate` | `attributes.file` | `<storage URL>https://example.invalid/x.pdf` | Returned unchanged | FI |
| D8 | URL scheme in email link | Manual, M13, M13b | `accountRegister`, `checkoutComplete` | `redirectUrl` | `javascript://localhost/...` | Accepted; ends up as the `href` in both order emails | FI |
| D9 | Unsanitized content in response | Manual, M05 | `pageCreate` | `content` | `<b onclick="...">` | `onclick` in the response only | FI |

D4-D9 come from manual tests that we designed from the flows in Section 3 and the LLM findings in Section 4.

---

## 7. Independent Verification and Technical Analysis

Merging the LLM, SAST and DAST findings gives 16 unique issues, numbered F1-F16:

| ID | Short name | Merged from |
|---|---|---|
| F1 | `tsquery` injection in search | L1, D4 |
| F2 | HTML injection in order emails | L7, D5 |
| F3 | Unsanitized page content in the response | L2, D9 |
| F4 | External link through the file attribute | L11, D7 |
| F5 | Format string in the phone error | L8, D6 |
| F6 | Unchecked URL scheme in the email link | L9, D8 |
| F7 | EditorJS fields without a value allow-list | L3 |
| F8 | EditorJS URL host not encoded | L4 |
| F9 | Raw plain-text attribute | L12 |
| F10 | Sanitizer bypass on update | L6 |
| F11 | f-string SQL in discounts | SA1 |
| F12 | ZAP SQL injection alerts | D1 (and D3) |
| F13 | ZAP XSS-in-JSON alerts | D2 |
| F14 | Sanitizer settings | L5 |
| F15 | `price` email helper | L10 |
| F16 | Attribute name from rich text | L13 |

We classify an issue as **Confirmed** only when a test on the running instance shows that untrusted input is interpreted by the sink (injection) or rendered as markup (XSS or HTML injection). **Unconfirmed** means the weakness is real in the code but we could not show it reaching a victim. **False positive** means the code or a test shows the reported vulnerability cannot happen.

### F1: injection into the PostgreSQL `tsquery` language
- **Reported by:** LLM and DAST.
- **Vulnerability type:** injection into a query language other than SQL.
- **File and line:** `core/search.py:22` (`_sanitize_word`), `:126` (assembly), `:168` (sink).
- **Source:** anonymous `products(search)` (`graphql/product/schema.py:515`), `productVariants(search)` (`:622`), and staff `orders(search)` (`graphql/order/schema.py:243-246`).
- **Sink:** `to_tsquery('simple', <parameter>)` in PostgreSQL.
- **Data flow:** `strip_accents`, then `_tokenize`, then `_sanitize_word`, then the words are joined with `:*`, `&`, `|` and `<->`, then `to_tsquery`.
- **Existing controls:** the string is a bound SQL parameter, so SQL injection is not possible. The deny-list removes `()&|!:<>'*` but not `\`, which is the `tsquery` escape character.
- **Verification procedure:** we sent search strings ending in a backslash to the running API (M03).
- **Evidence:** `"apple juice\"` returns the PostgreSQL error `syntax error in tsquery: "(apple <-> juice\)"`. `jui` finds 4 products but `jui\` finds 0, because the backslash cancels the prefix operator. Requests and responses are in Appendix E.
- **Final classification:** Confirmed (low impact).
- **Security impact:** an anonymous user can change the structure of the search query and cause a database error on every request. With debug mode on, the error and stack trace are returned. No data is exposed.
- **Remediation:** use an allow-list of safe characters (Section 9).

### F2: HTML injection in order-confirmation emails
- **Reported by:** LLM and DAST.
- **Vulnerability type:** stored HTML injection (XSS) in a server-rendered email.
- **File and line:** `plugins/email_common.py:127-139` (`format_address`), rendering at `:227-237`; templates `plugins/user_email/default_email_templates/confirm_order.html:266,273` and `plugins/admin_email/default_email_templates/staff_confirm_order.html:332,339`.
- **Source:** anonymous checkout address fields, such as `firstName` and `streetAddress1`.
- **Sink:** `{{format_address order.shipping_address}}` in the customer and staff emails.
- **Data flow:** address validation (`graphql/account/i18n.py:157`), then the `Address` record, then the order, then `send_order_confirmation` (`order/notifications.py:411`), then the Celery email task, then `format_address`, which returns `pybars.strlist`, then the email HTML.
- **Existing controls:** pybars escapes `{{ }}`, but not a helper that returns `strlist`. Address validation does not reject `<` or `>`.
- **Verification procedure:** we pointed both email plugins at Mailpit, completed two guest checkouts with a marker in `firstName`, and read the raw email HTML (M12).
- **Evidence:** the customer email for order #21 contains `<b data-p4=1>P4-INJECT</b> Probe<br>1 Main St...` unescaped. The staff email for order #22 contains `<b data-p4s=1>P4-STAFF</b>` unescaped. Fields printed with normal `{{ }}` are escaped (Appendix E).
- **Final classification:** Confirmed.
- **Security impact:** an anonymous customer can put any HTML into emails that the store sends to its staff and to any address the customer enters: fake links, tracking images or a changed layout. Whether scripts run depends on the mail client. This is the most serious finding.
- **Remediation:** HTML-escape each address line inside `format_address` (Section 9).

### F3: page content sanitized only on the database copy
- **Reported by:** LLM and DAST.
- **Vulnerability type:** stored XSS.
- **File and line:** `core/db/fields.py:25-31`; `graphql/page/mutations/page_create.py:137-146`.
- **Source:** `pageCreate(content)`, which needs `MANAGE_PAGES`.
- **Sink:** the `pageCreate` response and the `PAGE_CREATED` webhook payload.
- **Data flow:** the sanitizer runs only on the value written to the database. The unsanitized object in memory is then returned and sent to webhooks.
- **Existing controls:** `SanitizedJSONField` (nh3) on save; the data in the database is clean.
- **Verification procedure:** `pageCreate` with `<b onclick="...">`, then a new `page` query and a look at the database row (M05), then opening the page in the dashboard (M11).
- **Evidence (M05):** `onclick` is present in the mutation response, but not in a new query or in the database row. The dashboard did not run it.
- **Final classification:** Unconfirmed. The gap is real, but it only reaches the user who created the page, and the webhook path needs a receiver that we do not run.
- **Security impact:** if a webhook receiver trusts Saleor's sanitizing, it receives unsanitized HTML. Otherwise self-XSS only.
- **Remediation:** sanitize the input before saving, or reload the page before building the response and the webhook.

### F4: external link through the file attribute URL
- **Reported by:** LLM and DAST.
- **Vulnerability type:** stored XSS through the file URL (as reported); the test shows only an external link.
- **File and line:** `graphql/attribute/utils/type_handlers.py:506-513`; `graphql/core/types/common.py:1001-1007` (`File.resolve_url`).
- **Source:** `productUpdate(attributes:[{file}])`, which needs `MANAGE_PRODUCTS`.
- **Sink:** `AttributeValue.file.url`, returned by the API and shown in the dashboard.
- **Data flow:** the input only has to start with the storage URL. `re.sub` then removes the storage URL and the rest is stored. On output, any value with a host is returned unchanged.
- **Existing controls:** a value without a host goes through the storage backend, which neutralises `javascript:` URLs.
- **Evidence (M09, M11):** `<storage URL>https://example.invalid/x.pdf` is returned as `https://example.invalid/x.pdf`. A `javascript:` value is returned as `.../media/javascript%3Avoid(0)`. The dashboard shows the file as a label, not as a link that runs script.
- **Final classification:** False positive. The reported vulnerability was stored XSS, and it does not happen: a `javascript:` value is neutralised and the dashboard does not render the URL as a link that runs script. The value is returned as data, not interpreted. Pointing a file at an external site needs `MANAGE_PRODUCTS` and is a validation weakness outside injection and XSS.
- **Security impact:** no XSS. A staff user with `MANAGE_PRODUCTS` can make a product file point to any external site.
- **Remediation:** strip only the leading storage URL and accept only relative storage paths.

### F5: format string in the phone validation error
- **Reported by:** LLM and DAST.
- **Vulnerability type:** format-string injection.
- **File and line:** `graphql/account/i18n.py:91-100`.
- **Source:** anonymous checkout `phone`.
- **Sink:** the error message `f"'{phone}' is not a valid phone number."`, which Django then formats with `%` and a parameter dictionary.
- **Data flow:** `checkoutCreate` address input, then `validate_address` (`graphql/account/i18n.py:157`), then the phone check (`:87-100`), which puts the raw value into the message text.
- **Existing controls:** none; the value is not escaped before formatting.
- **Verification procedure:** checkouts with `%s`, `%(x)s` and `%d` as the phone number (M04).
- **Evidence (M04):** `%s` prints `{'address_type': 'shipping'}`, and `%(x)s` and `%d` return Python formatting errors.
- **Final classification:** Confirmed (low impact). As with F1, untrusted input is interpreted as instructions by an interpreter, here Python's `%` formatting, and the test shows it.
- **Security impact:** an anonymous user can control the error message and read the internal format parameters (`{'address_type': 'shipping'}`). The result goes back only to the user who sent it, and no other data is reachable.
- **Remediation:** pass the phone value as a parameter instead of putting it into the message text.

### F6: URL scheme not checked for the email link
- **Reported by:** LLM and DAST.
- **Vulnerability type:** URL injection in an email `href`.
- **File and line:** `core/utils/url.py:11-31` (`validate_storefront_url`); `plugins/user_email/default_email_templates/confirm_order.html:95`, `plugins/admin_email/default_email_templates/staff_confirm_order.html:197`.
- **Source:** anonymous `checkoutComplete(redirectUrl)`.
- **Sink:** `<a href="{{order.order_details_url}}">` in the order emails.
- **Data flow:** `redirectUrl` is checked by `validate_storefront_url`, stored as `checkout.redirect_url`, and used to build `order_details_url` in the customer and staff email payloads (`order/notifications.py:320-322`).
- **Existing controls:** the host must be in `ALLOWED_CLIENT_HOSTS`; `{{ }}` escaping stops a break-out of the attribute. The scheme is not checked.
- **Verification procedure:** `accountRegister` with several `redirectUrl` values, which uses the same validator (M13); then a guest checkout completed with `redirectUrl` set to `javascript://localhost/%0aconsole.log('P4-L9')`, and the raw HTML of both order emails read in Mailpit (M13b).
- **Evidence:** `http://evil.example.com/x` and `//evil.example.com/x` are rejected, but `javascript://localhost/...` is accepted (M13). In order #25 the customer and the staff email both contain `href="javascript://localhost/%0aconsole.log(&#x27;P4-L9&#x27;)?token=..."` (M13b, Appendix E).
- **Final classification:** Unconfirmed (low). The `javascript:` link reaches both emails, but we could not show it running: mail clients generally refuse `javascript:` links, and links to other sites are blocked.
- **Security impact:** at most a non-http link in a store email, which depends on the mail client.
- **Remediation:** also require the scheme to be `http` or `https`.

### F7: EditorJS fields without a value allow-list
- **Reported by:** LLM.
- **Vulnerability type:** stored XSS (attribute context).
- **File and line:** `core/editorjs/cleaners.py:102-113` (`_clean_text`); fields in `core/editorjs/models.py:81-82`, `:133`, `:296`.
- **Source:** `pageCreate(content)` and product `description` (`MANAGE_PAGES` / `MANAGE_PRODUCTS`): `alignment`, `caption`, `service`, block `id`.
- **Sink:** the dashboard's EditorJS editor, if it places these values inside an HTML attribute.
- **Data flow:** EditorJS JSON, then `SanitizedJSONField`, then nh3 on each text field, then the database, then the JSON response, then the dashboard.
- **Existing controls:** nh3 cleans element content but leaves quotes; there is no list of allowed values (such as `left`, `center`, `right`).
- **Verification procedure:** we stored quote-breaking markers such as `x" onmouseover="console.log('L3')` in each field (M06) and opened the page in the dashboard (M11).
- **Evidence:** the quotes are stored unchanged. The dashboard applies `alignment` through EditorJS's own setting and shows the other fields as text, so no HTML attribute is created and nothing runs (screenshot in Appendix G).
- **Final classification:** False positive.
- **Security impact:** none in the dashboard.
- **Remediation:** restrict these fields to fixed values (`Literal[...]` in the models).

### F8: EditorJS URL host not encoded
- **Reported by:** LLM.
- **Vulnerability type:** stored XSS via a URL.
- **File and line:** `core/editorjs/cleaners.py:28-45` (`_clean_url_value`).
- **Source:** the image `url` in `pageCreate(content)` (`MANAGE_PAGES`).
- **Sink:** the dashboard's `<img src>`.
- **Data flow:** EditorJS JSON, then `_clean_url_value` (urllib3 `parse_url`), then the database, then the dashboard.
- **Existing controls:** a scheme allow-list (`http`, `https`, `mailto`, `tel`) and percent-encoding of the path. The host is not encoded.
- **Verification procedure:** we stored an image URL with `"` and a marker attribute in the host (M07) and opened the page in the dashboard (M11).
- **Evidence:** the `"` is stored. The dashboard renders `<img class="image-tool__image-picture" src="https://&quot;data-p4-host=&quot;p4host/p.png">`, and the element has only `class` and `src` (Appendix E).
- **Final classification:** False positive. The dashboard sets the URL as a DOM property, so the quote cannot break out.
- **Security impact:** none in the dashboard.
- **Remediation:** reject `"`, `'`, `<` and `>` anywhere in the URL.

### F9: raw plain-text attribute
- **Reported by:** LLM.
- **Vulnerability type:** stored XSS.
- **File and line:** `graphql/attribute/utils/type_handlers.py:665-674`; returned at `graphql/attribute/types.py:203`.
- **Source:** `productUpdate(attributes:[{plainText}])` (`MANAGE_PRODUCTS`).
- **Sink:** the dashboard's attribute field.
- **Data flow:** `PlainTextAttributeHandler.pre_save_value` stores the value unchanged, then the JSON response, then the dashboard.
- **Existing controls:** JSON encoding in the API and React's text escaping in the dashboard. No default email template uses attribute values.
- **Verification procedure:** we stored `<img src=x onerror="console.log('P4-L12')">` (M10) and opened the product in the dashboard (M11).
- **Evidence:** stored and returned raw, which is correct for a JSON API. The dashboard shows it as literal text in the input field and no handler runs (screenshot below).
- **Final classification:** False positive.
- **Security impact:** none.
- **Remediation:** none needed.

![Dashboard view of a plain-text attribute set to <img src=x onerror="console.log('P4-L12')">. It is shown as literal text and no handler runs.](figures/m11b_product_attributes.png)

### F10: sanitizer bypass on bulk update
- **Reported by:** LLM.
- **Vulnerability type:** stored XSS (sanitizer bypass).
- **File and line:** `core/db/fields.py:27-28` (the `Expression` shortcut); `attribute/models/base.py:372-375` (`bulk_update`).
- **Source:** `productUpdate(attributes:[{richText}])` on an existing value (`MANAGE_PRODUCTS`).
- **Sink:** the stored rich-text column.
- **Data flow:** `RichTextAttributeHandler`, then `bulk_update_or_create`, then Django's `bulk_update`.
- **Existing controls:** Django wraps each value in `Value(...)` and resolves it with `for_save=True`, so `get_db_prep_save`, the sanitizer, still runs. The shortcut only applies when the value itself is an expression.
- **Verification procedure:** we stored `onclick` in a rich-text attribute through the create path and then through the update path and read the database row (M08).
- **Evidence:** no `onclick` in the database on either path.
- **Final classification:** False positive.
- **Security impact:** none.
- **Remediation:** none needed.

### F11: f-string SQL in discounts
- **Reported by:** SAST (Bandit B608).
- **Vulnerability type:** SQL injection.
- **File and line:** `discount/models.py:477-480` (`get_old_channel_listing_ids`).
- **Source:** the `qunatity` argument.
- **Sink:** `cursor.execute`.
- **Data flow:** the only caller passes `len(rules_to_create)`.
- **Existing controls:** the value is always an integer computed by the code; the mutation also needs `MANAGE_DISCOUNTS`.
- **Verification procedure:** code review of every caller.
- **Evidence:** the interpolated value is a list length; no request value reaches it (Appendix F).
- **Final classification:** False positive.
- **Security impact:** none.
- **Remediation:** optionally pass the number as a query parameter to silence the rule.

### F12: ZAP and sqlmap SQL injection results
- **Reported by:** DAST (ZAP rule 40018; sqlmap).
- **Vulnerability type:** SQL injection.
- **File and line:** `core/search.py:168` for `search`; no code reads `seed`.
- **Source:** the `seed` query-string parameter and the product `search` value.
- **Sink:** the database.
- **Data flow:** `seed` is ignored by Saleor on a POST; `search` goes through Flow 1 as a bound parameter.
- **Existing controls:** bound SQL parameters.
- **Verification procedure:** we replayed ZAP's requests (M01) and sent SQL characters to every search and filter (M02); sqlmap tested five parameters.
- **Evidence:** the `seed` difference came from login rate limiting. For `search`, `juice%` and `juice` return the same 4 products (the `%` is dropped), and ZAP's "false" string simply matches nothing. sqlmap found no injectable parameter.
- **Final classification:** False positive.
- **Security impact:** none.
- **Remediation:** none needed.

### F13: ZAP reflected XSS in JSON
- **Reported by:** DAST (ZAP rule 40012).
- **Vulnerability type:** reflected XSS.
- **File and line:** the GraphQL view (`graphql/views.py`), which returns every response as JSON.
- **Source:** 57 JSON input fields.
- **Sink:** the `application/json` response body.
- **Data flow:** the value is echoed back inside a JSON string.
- **Existing controls:** JSON encoding and the `application/json` content type.
- **Verification procedure:** we inspected the responses ZAP flagged.
- **Evidence:** the payload appears only inside JSON strings; browsers do not render such responses as HTML.
- **Final classification:** False positive.
- **Security impact:** none.
- **Remediation:** none needed.

### F14: sanitizer settings
- **Reported by:** LLM (experiment B).
- **Vulnerability type:** stored XSS.
- **File and line:** `core/cleaners/editorjs.py:46-61`.
- **Source:** environment variables such as `EDITOR_JS_ALLOWED_ATTRIBUTES`.
- **Sink:** the nh3 allow-list.
- **Data flow:** settings are read when the server starts.
- **Existing controls:** only the server operator can set environment variables.
- **Verification procedure:** code review.
- **Evidence:** no request can change these values.
- **Final classification:** False positive. The source is not attacker-controlled.
- **Security impact:** none.
- **Remediation:** none needed.

### F15: `price` email helper
- **Reported by:** LLM (experiment B).
- **Vulnerability type:** HTML injection in email.
- **File and line:** `plugins/email_common.py:173-191`.
- **Source:** `order.currency`.
- **Sink:** the order email HTML.
- **Data flow:** the channel currency is copied to the order, then printed by `price`, which returns `strlist`.
- **Existing controls:** the currency comes from the channel configuration, which only staff can change.
- **Verification procedure:** code review of where the order currency comes from.
- **Evidence:** customers cannot set the currency.
- **Final classification:** False positive. The source is not attacker-controlled.
- **Security impact:** none.
- **Remediation:** none needed; escaping inside the helper would be harmless hardening.

### F16: attribute name from rich text
- **Reported by:** LLM (experiment B).
- **Vulnerability type:** stored XSS.
- **File and line:** `graphql/attribute/utils/type_handlers.py:693-696`.
- **Source:** `productUpdate(attributes:[{richText}])`.
- **Sink:** `AttributeValue.name`.
- **Data flow:** `name` is computed from the rich text when it is saved.
- **Existing controls:** `editorjs_to_text` removes all tags before the name is stored.
- **Verification procedure:** code review.
- **Evidence:** the name never contains markup.
- **Final classification:** False positive.
- **Security impact:** none.
- **Remediation:** none needed.

---

## 8. Comparison and Evaluation

### 8.1 Consolidated findings matrix

| ID | Type | LLM | SAST | DAST | Final |
|---|---|:-:|:-:|:-:|---|
| F1 | `tsquery` injection | Yes | No | Yes | Confirmed (low) |
| F2 | HTML injection in email | Yes | No | Yes | Confirmed |
| F3 | Unsanitized content in response | Yes | No | Yes | Unconfirmed |
| F4 | External file link | Yes | No | Yes | False positive |
| F5 | Format string in phone error | Yes | No | Yes | Confirmed (low) |
| F6 | URL scheme in email link | Yes | No | Yes | Unconfirmed (low) |
| F7 | EditorJS fields | Yes | No | No | False positive |
| F8 | EditorJS URL host | Yes | No | No | False positive |
| F9 | Plain-text attribute | Yes | No | No | False positive |
| F10 | Sanitizer bypass on update | Yes | No | No | False positive |
| F11 | f-string SQL | No | Yes | No | False positive |
| F12 | ZAP SQL alerts | No | No | Yes | False positive |
| F13 | ZAP XSS-in-JSON alerts | No | No | Yes | False positive |
| F14 | Sanitizer settings | Yes | No | No | False positive |
| F15 | `price` helper | Yes | No | No | False positive |
| F16 | Name from rich text | Yes | No | No | False positive |

Totals: 3 confirmed, 2 unconfirmed, 11 false positives.

For F1-F6 the LLM reported the issue first. The DAST "Yes" comes from manual tests that we designed from the LLM's findings; the automated scanners (ZAP, sqlmap) reported none of them.

### 8.2 Discussion
1. **Which approach identified the most confirmed vulnerabilities?** The LLM: it discovered all three (F1, F2, F5). Manual DAST tests confirmed the same three on the running application, but they were designed from the LLM's findings. Automated DAST and SAST found none.
2. **Which approach produced the most false positives?** Automated DAST, with 59 false ZAP alerts. Counted as unique issues, the LLM had the most (8 of its 13), but each came with a specific hypothesis that was quick to test.
3. **Found only by the LLM:** F7-F10 and F14-F16, all false positives. Every real issue was also tested with DAST.
4. **Found only by SAST:** F11, a false positive. It is in a module (`discount`) outside the components given to the LLM.
5. **Found only by DAST:** F12 and F13, the automated ZAP alerts, both false positives.
6. **Which categories were harder for the LLM?** Stored XSS, because it cannot see how the dashboard renders a value (F7-F9), and database behaviour, because it could not tell from the code whether PostgreSQL would raise an error on a backslash (F1). All three approaches agreed that classic SQL injection is absent.
7. **Did more context help the LLM?** It improved prioritisation and precision, but not detection. It also added three false positives and lost one confirmed finding (F5).
8. **Did the LLM trace source-to-sink flows correctly?** Mostly. For the real issues the paths were right: for F2, the path from `firstName` through the order to the email behaved exactly as the model traced it. Where it was wrong, it was wrong about the source or the final sink, not about the code in between: F14 and F15 assume attacker control of values only operators or staff set, F16 missed that tags are removed, and F7-F9 assumed a renderer that puts values into HTML attributes.
9. **Did SAST flag patterns that were not exploitable?** Yes, F11: SQL built with an f-string, but from an integer.
10. **Did DAST miss things because it did not reach them?** Yes. The unguided ZAP scan reached Saleor code in only 187 of 2,473 operations. Even the guided scan could not find F2, because that needs a completed checkout and a look at the resulting email. Only the manual tests reached it.
11. **What combination do we recommend?** SAST in CI as a cheap check, LLM review with architecture context to find candidates, guided DAST and manual testing to prove or refute each candidate at the real sink, and a human making the final call (see Section 10).

---

## 9. Remediation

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

The fixes for the lower-severity issues are listed with each finding in Section 7.

---

## 10. Conclusions and Recommendations

**Which approach was most effective?** The LLM for discovery: it reported every issue that was later confirmed, with accurate code references. It reasons about the application's own logic, such as a deny-list, an escaping helper or a URL check, which is where the real problems were. DAST, through manual testing, was the most effective for proof.

**Main limitations of LLM-based analysis.**
- It cannot see the final renderer, such as the dashboard or a mail client, so for stored XSS it can only say "investigate".
- It cannot predict some runtime behaviour, such as whether the database raises an error.
- It produced several plausible but wrong hypotheses, so every finding had to be verified.

**What SAST and DAST contributed.**
- **SAST:** fast evidence that dangerous APIs are absent, and one false positive.
- **Automated DAST:** nothing real and 59 false positives. On a single GraphQL endpoint, unguided scanning reached very little of the code.
- **Manual DAST:** proved F1, F2 and F5 and ruled out every stored-XSS candidate in the dashboard.

**What was missed?** Bandit and the automated scanners missed all of the real issues. These are bugs in application logic and output encoding, not dangerous-API patterns. We found no in-scope issue that the LLM missed, but only four components were reviewed.

**Recommended workflow.**
1. Run SAST in CI as a cheap first check.
2. Use an LLM with architecture context to review the code that handles input, and treat its output as a list of hypotheses.
3. Test each hypothesis with guided DAST and manual tests at the real sink: the database, the actual email, the browser.
4. Have a person make the final classification.

---

## 11. Appendices

### Appendix A. LLM prompts

All eight prompts share sections A and C-F word for word. Below they are condensed (bullet lists joined into paragraphs); the exact prompt files are submitted alongside the report. In Experiment B, section B also contains the architecture, attacker models, inputs and source-to-sink flows of Section 3. Section F ends with the component's source files.

> **A. Role.** You are an experienced application security researcher doing a white-box source-code security review of a Python/Django web application. You reason only from the code you are given. You report only what that code supports, and you say so explicitly when something cannot be determined from it.
>
> **B. Application context (experiment A).** Application: Saleor Commerce 3.23.50 (Git commit `441357f16bac9cf38005b9447508a7cdfb80cc72`), an open-source e-commerce platform. Language / framework: Python 3.12, Django 5.2.19, GraphQL API (graphene 2.1.9 / graphql-core 2.3.2), PostgreSQL 15. Component under review: *(component name)*.
>
> **C. Scope.** Analyze the provided code only for the following vulnerability classes: SQL injection, including injection into any query language or expression syntax that the database evaluates, and NoSQL injection; OS command injection (shell, `subprocess`, `os.system` and similar); other applicable injection: any case where untrusted input is interpreted as instructions or expressions by an interpreter or component (server-side template engines, regular-expression engines, LDAP/XPath where applicable); Cross-Site Scripting: reflected, stored and DOM-based, including untrusted input inserted without suitable encoding into any HTML or JavaScript context that a browser or mail client will render, whether the backend renders it or a consumer of the backend's output does. Out of scope: authentication, authorization, access control, IDOR, CSRF, session management, rate limiting, secrets and configuration, vulnerable dependencies, and business-logic flaws. Denial of service is in scope only if it is caused by untrusted input being interpreted by an interpreter, for example a query-syntax error.
>
> **D. Analysis requirements.** (1) Identify externally controlled inputs. (2) Trace each input through the code to every place it is used, naming every intermediate function with file and line. (3) Identify potentially dangerous sinks. (4) Examine the existing security controls on each path and decide whether each is sufficient for the exact context the data ends up in. (5) Decide whether the input can influence query structure, command execution, template evaluation, or browser script execution; do not just state that a dangerous API is present. (6) Distinguish a confirmed vulnerability from a suspicious code pattern. (7) Explain what additional information or testing is needed to verify each finding. Do not assume that any particular function is vulnerable or safe. Never invent a source, a sink, a function, a file or a line number. Cite file paths with exact 1-based line numbers, and quote code verbatim.
>
> **E. Required output format.** 1. Summary table (#, type, file:line, source, classification: Confirmed by code reading / Suspicious pattern / Not vulnerable, confidence). 2. One block per finding: vulnerability type; file name and exact line numbers; source of untrusted input; data-flow path; relevant code snippets; existing security controls; potential exploitation mechanism; conditions required for exploitation; suggested verification procedure; suggested remediation; classification and confidence; missing information. 3. Paths examined and judged not vulnerable. 4. Missing information overall. 5. Out-of-scope notes. 6. Files relied on.
>
> **F. Provided files and working rules.** The complete contents of the selected files appear below, each line prefixed with its 1-based line number. You have no tools in this session. You cannot open, search or list any other file, run commands, or use the web. If you need code from a file that is not included, name that file under "Missing information" and do not guess its contents.

Source files given for each component (identical in A and B):

| Component | Files |
|---|---|
| C1 Product search | `core/search.py`, `graphql/product/schema.py`, `graphql/product/filters/product.py`, `graphql/product/filters/product_helpers.py`, `product/search.py` |
| C2 Rich-text content | `core/db/fields.py`, `core/editorjs/converters.py`, `core/editorjs/models.py`, `core/editorjs/cleaners.py`, `core/editorjs/utils.py`, `core/cleaners/editorjs.py`, `graphql/page/mutations/page_create.py`, `graphql/product/mutations/product/product_create.py` |
| C3 Orders and checkout | `graphql/order/filters.py`, `graphql/order/schema.py`, `core/db/filters.py`, `core/apps.py`, `core/search.py`, `order/search.py`, `graphql/account/i18n.py`, `plugins/email_common.py`, `confirm_order.html`, `staff_confirm_order.html` |
| C4 Product attributes | `graphql/attribute/utils/type_handlers.py`, `graphql/attribute/utils/attribute_assignment.py`, `attribute/models/base.py`, `graphql/attribute/types.py`, `core/db/fields.py`, `plugins/email_common.py` |

### Appendix B. LLM response (excerpt)
From experiment B, component C3, finding #1 (which became F2):

> **Finding #1: Customer-controlled address fields are rendered as raw HTML in order-confirmation emails**
> - **Vulnerability type:** Stored HTML injection / Cross-Site Scripting in a server-rendered HTML email. The email goes to the customer-supplied address and to staff recipients.
> - **Source of untrusted input:** An anonymous customer controls `firstName`, `lastName`, `streetAddress1`, `streetAddress2`, `companyName`, `city`, etc. through the `checkoutCreate` / checkout address mutations (I6). These are copied to the order's billing and shipping address.
> - ... `format_address` interpolates raw field values (`email_common.py:128-131`) and passes them to `i18naddress.format_address` (`:133`). It joins the lines with a literal `<br>` and wraps the result in `pybars.strlist` (`:139`), which pybars emits without HTML escaping.
> - **Existing security controls:** Handlebars default escaping of `{{ }}`: not sufficient here. The helper returns a `pybars.strlist`, pybars' mechanism for "already-safe" output. ...

We first merged the A and B findings within each component (C1-1, C1-2, ...), then merged across components into L1-L13:

| ID | Component-level findings | A | B |
|---|---|:-:|:-:|
| L1 | C1-1, C3-2 | Yes | Yes |
| L2 | C2-1 | Yes | Yes |
| L3 | C2-2 | Yes | Yes |
| L4 | C2-3 | Yes | Yes |
| L5 | C2-4 | No | Yes |
| L6 | C2-5, C4-2 | Yes | Yes |
| L7 | C3-1, C4-5 | Yes | Yes |
| L8 | C3-3 | Yes | No |
| L9 | C3-4 | Yes | Yes |
| L10 | C3-5 | No | Yes |
| L11 | C4-1 | Yes | Yes |
| L12 | C4-3 | Yes | Yes |
| L13 | C4-4 | No | Yes |

The full prompts and responses of all eight runs are submitted with this report as LLM chat transcripts.

### Appendix C. SAST report (scoped Bandit scan, complete output)
```
>> Issue: [B608:hardcoded_sql_expressions] Possible SQL injection vector through
   string-based query construction.
   Severity: Medium   Confidence: Medium
   CWE: CWE-89 (https://cwe.mitre.org/data/definitions/89.html)
   Location: saleor/discount/models.py:477:20
476             cursor.execute(
477                 f"""
478                 SELECT nextval('discount_promotionrule_old_channel_listing_id_seq')
479                 FROM generate_series(1, {qunatity})
480                 """
481             )
Code scanned:
    Total lines of code: 226990
    Total lines skipped (#nosec): 0
Run metrics:
    Total issues (by severity): Low: 0  Medium: 1  High: 0
```

Full scan, by rule:

| Rule | Meaning | Count | In scope |
|---|---|---|---|
| B105, B106 | String containing "password" or "token" | 55 | No |
| B101 | `assert` used | 20 | No |
| B311 | `random` used | 16 | No |
| B324 | MD5 used | 3 | No |
| B112 | `try/except/continue` | 1 | No |
| B608 | SQL built from a string | 1 | Yes |

### Appendix D. DAST reports (summary)

| Report | Content |
|---|---|
| ZAP active scan | Rule 40018 SQL Injection: 2 (High / Medium). Rule 40012 XSS reflected in JSON: 57 (Low / Low). Rule 10021 header missing: 5 (out of scope) |
| ZAP exploration | 2,473 generated operations, 187 reached Saleor code |
| sqlmap | `products(search)`, `products(filter.search)`, `productVariants(search)`, `orders(search)`, `orders(filter.customer)`: all "not injectable" |

The 22 requests used for the guided ZAP scan:

| Caller | Operations |
|---|---|
| Anonymous | `products` (search, filter.search, where.name), `productVariants`, `product(slug)`, `pages`, `collections`, `categories`, `checkoutCreate`, `tokenCreate`, `accountRegister` |
| Staff | `orders` (search, filter.customer), `draftOrders`, `customers`, `staffUsers`, `attributes`, `pageCreate`, `productUpdate` (description, plainText, richText, file) |

The complete ZAP and sqlmap reports are submitted with this report.

### Appendix E. Test requests and responses

**M03, F1.** Request and response for the error case:
```
POST /graphql/  (anonymous)
{"query": "query($s:String){products(first:100,channel:\"default-channel\",search:$s){totalCount}}",
 "variables": {"s": "\"juice\\\""}}

HTTP 200
{"errors":[{"message":"there is no escaped character: \"juice\\\"","path":["products"],
  "extensions":{"exception":{"code":"ProgrammingError","stacktrace":[ ... ]}}}]}
```

All M03 inputs:

| `search` value | Result |
|---|---|
| `jui` | 4 products |
| `jui\` | 0 products |
| `\` | 0 products |
| `"juice\"` | Error: there is no escaped character |
| `"apple juice\"` | Error: syntax error in tsquery: "(apple <-> juice\)" |
| `"a\ b\"` | Error: syntax error in tsquery: "(a\ <-> b\)" |

**M02, SQL characters (no SQL effect).**

| Request | Result |
|---|---|
| `products(search: "juice")` | 4 |
| `products(search: "juice' OR '1'='1")` | 16 (full-text OR of the words, not SQL) |
| `products(search: "' OR 1=1--")` | 0 |
| `orders(filter:{customer: "%"})` | 0 (`%` matched literally) |
| `orders(filter:{customer: "payne' OR '1'='1"})` | 0 (whole string matched literally) |

**M04, F5.**

| `phone` value | Response |
|---|---|
| `+12025550123` | Checkout created |
| `%s` | `'{'address_type': 'shipping'}' is not a valid phone number.` |
| `%(x)s` | GraphQL error: `'x'` |
| `%d` | GraphQL error: `%d format: a real number is required, not dict` |

**M05-M10, stored content.**

| Test | Check | Result |
|---|---|---|
| M05 | `onclick` in response / new query / database | yes / no / no |
| M06 | Quote kept in `alignment` / `caption` / `service` / `id` | yes / yes / yes / yes |
| M07 | Quote kept in URL host / path | yes / no |
| M08 | `onclick` in database after create / after update | no / no |
| M10 | `plainText` raw in database / in JSON response | yes / yes |

**M09, F4.**

| `file` value | Returned `file.url` |
|---|---|
| `http://localhost:8000/media/https://example.invalid/p4host.pdf` | `https://example.invalid/p4host.pdf` |
| `http://localhost:8000/media///example.invalid/p4host.pdf` | `//example.invalid/p4host.pdf` |
| `http://localhost:8000/media/javascript:void(0)` | `http://localhost:8000/media/javascript%3Avoid(0)` |

**M11, dashboard rendering of the F8 image block:**
```
<img class="image-tool__image-picture" src="https://&quot;data-p4-host=&quot;p4host/p.png">
attributes on the element: class, src
```

**M12, F2.** Address block of the customer email for order #21:
```
<b data-p4=1>P4-INJECT</b> Probe<br>1 Main St<br>NEW YORK, NY 10001<br>UNITED STATES<br>+12025550123
```

**M13b, F6.** Link in the order emails for order #25 (checkout with the `javascript:` redirect URL):
```
<a href="javascript://localhost/%0aconsole.log(&#x27;P4-L9&#x27;)?token=9c4284f4-345a-4d27-b4d0-fb56ff813047">
```
The same link appears in the customer email and in the staff email.

**M13, F6.**

| `redirectUrl` | Result |
|---|---|
| `http://localhost:9000/order/` | Accepted |
| `http://evil.example.com/x` | Rejected: host not allowed |
| `//evil.example.com/x` | Rejected: host not allowed |
| `javascript://localhost/%0aconsole.log(1)` | Accepted |
| `/relative/only` | Rejected: invalid URL |

### Appendix F. Source-code excerpts

**F1:** `core/search.py:22` and `:168`
```python
return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
...
prefix_query = SearchQuery(parsed_query, search_type="raw", config="simple")
```

**F2:** `plugins/email_common.py:133-139` and `confirm_order.html:266`
```python
address_lines = i18naddress.format_address(address, latin).split("\n")
phone = address.get("phone")
if include_phone and phone:
    address_lines.append(str(phone))
if inline is True:
    return pybars.strlist([", ".join(address_lines)])
return pybars.strlist(["<br>".join(address_lines)])
```
```
{{format_address order.billing_address}}
```

**F3:** `core/db/fields.py:25-31`
```python
def get_db_prep_save(self, value: dict, connection):
    """Sanitize the value for saving using the passed sanitizer."""
    if isinstance(value, Expression):
        return value
    return orjson.dumps(
        self._sanitizer_method(value), option=orjson.OPT_UTC_Z
    ).decode("utf-8")
```

**F4:** `graphql/attribute/utils/type_handlers.py:506-513` and `graphql/core/types/common.py:1002-1007`
```python
if file_url and not file_url.startswith(storage_root_url):
    attribute_errors[AttributeInputErrors.INVALID_FILE_URL].append(...)
self.values_input.file_url = (
    re.sub(storage_root_url, "", file_url) if file_url is not None else file_url
)
...
def resolve_url(root, _info):
    if urlparse(root.url).netloc:
        return root.url
    return build_absolute_uri(default_storage.url(unquote(root.url)))
```

**F5:** `graphql/account/i18n.py:94-98`
```python
raise ValidationError({"phone": ValidationError(
    f"'{phone}' is not a valid phone number.", code=exc.code, params=params)})
```

**F6:** `core/utils/url.py:18-31` (the host is checked, the scheme is not)
```python
parsed_url = urlparse(url)
domain, _ = split_domain_port(parsed_url.netloc)
if not parsed_url.netloc:
    raise ValidationError("Invalid URL. Please check if URL is in RFC 1808 format.")
...
if not validate_host(domain, settings.ALLOWED_CLIENT_HOSTS):
    raise ValidationError(error_message)
```

**F11:** `discount/models.py:474-480`
```python
def get_old_channel_listing_ids(qunatity):
    with connection.cursor() as cursor:
        cursor.execute(
            f"""
            SELECT nextval('discount_promotionrule_old_channel_listing_id_seq')
            FROM generate_series(1, {qunatity})
            """
        )
```

### Appendix G. Screenshots

![Dashboard view of a page with quote markers in the EditorJS alignment, caption, service and block id fields (F7). The markers appear as plain text and create no HTML attributes.](figures/m11b_page_showall.png)

The screenshot for F9 is in Section 7.

### Appendix H. Version, configuration and reproduction
- **Application:** Saleor 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72`. All findings were tested on the unchanged code; the fixes in Section 9 were applied only for the retest.
- **Dashboard:** `ghcr.io/saleor/saleor-dashboard:3.23.46`.
- **Configuration:** `DEBUG=True`, sample data loaded with `populatedb`, admin user `admin@example.com`.
- **DAST additions:** a Mailpit v1.34.0 container on the same Docker network, two API accounts (scanner and attacker), both email plugins pointed at Mailpit, and a staff notification recipient.
- **Deployment:** the commands in Section 2.3. The submitted reproduction files contain the Docker Compose file, step-by-step instructions, and the scripts for the ZAP, sqlmap and manual tests.
