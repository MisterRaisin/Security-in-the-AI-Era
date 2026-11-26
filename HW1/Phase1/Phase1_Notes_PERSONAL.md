# Phase 1: personal notes (NOT for submission)

These notes explain what the official report says and why, with links to the code.
- **Local links** (`[search.py:168](../saleor/saleor/core/search.py#L168)`) open the file at that line from the VS Code Markdown preview (Ctrl+Shift+V) or with Ctrl+click.
- **[gh]** links are GitHub permalinks pinned to our commit `441357f16b…`. They are useful for the report or for sharing.

GH base: `https://github.com/saleor/saleor/blob/441357f16bac9cf38005b9447508a7cdfb80cc72/`

---

## 0. Files

| Item | Where |
|---|---|
| Application selection (4 components) | `Application_Selection.md/.html` |
| Webhooks component | Not selected. It needs an external consumer to prove anything |
| Phase 1 official report | `Phase1/Phase1_Report.md` and `Phase1/Phase1_Report.html`. The HTML has an inline SVG diagram, so print it to PDF from the browser |
| Evidence scripts and outputs | `Phase1/evidence/p1..p4` |

### Pitfalls to keep straight
1. **`%` / `_` are escaped in `__ilike`.** On the live DB the param is `'%50\\%\\_off%'`, so the wildcards are escaped and the value is bound. Treat it as something we test, not a finding.
2. **`saleor/attribute/models.py` does not exist.** The model file is [attribute/models/base.py:386](../saleor/saleor/attribute/models/base.py#L386).
3. **There are no storefront HTML templates.** Saleor is headless.
4. **The search issue is not "NoSQL injection".** It is PostgreSQL full-text (tsquery), so the label is SQL / full-text injection.
5. **There is no `docker-compose.yml` in the repo**, only our own `docker-compose.local.yml`.

---

## 1. Architecture in plain words

- There is **one door**: `POST /graphql/` → [views.py:162](../saleor/saleor/graphql/views.py#L162) ([gh](https://github.com/saleor/saleor/blob/441357f16bac9cf38005b9447508a7cdfb80cc72/saleor/graphql/views.py#L162)). GET only shows the Playground page.
- All routes are in [urls.py](../saleor/saleor/urls.py). Besides GraphQL there are plugin webhooks, thumbnails, and JWKS. None of these are in our scope.
- **No HTML frontend.** This is the most important fact for XSS. Saleor itself almost never produces HTML; it returns JSON. XSS can only happen when someone else renders that JSON (the React dashboard, a storefront) or when Saleor renders HTML itself, which happens only in **emails**.
- Versions were taken from the running container (`docker exec saleor-api-1 python -c ...`). They are not copied from `pyproject.toml`.

**Why the diagram looks like that:** each box is a place where data changes form: GraphQL args → filter functions → query string → DB; mutation input → sanitizer → JSONB → JSON out → renderer. Each arrow into "HTML renderers" is a potential XSS sink.

---

## 2. Flow-by-flow explanation

### F1: Product search → raw tsquery (the most interesting injection candidate)
Code path:
1. [product/schema.py:509](../saleor/saleor/graphql/product/schema.py#L509) `search = kwargs.get("search")` is the source. It is public: no token needed, and `channel` is optional (it falls back to the default channel). `productVariants(search:)` (schema.py:616 → :627) reaches the same sink.
2. [product/schema.py:525](../saleor/saleor/graphql/product/schema.py#L525) calls `prefix_search(qs.qs, search)`.
3. [core/search.py:159](../saleor/saleor/core/search.py#L159) `strip_accents`. NFKD normalization is why `＆ｂａｒ` (full-width) became `bar`: NFKD turns the full-width `＆` into an ASCII `&`, which is then sanitized away.
4. [core/search.py:22](../saleor/saleor/core/search.py#L22) `_sanitize_word` uses the regex `[()&|!:<>\'*]`. **Not in the list:** `\`, `-`, `=`, `"` (handled by the tokenizer), `%`.
5. [core/search.py:126](../saleor/saleor/core/search.py#L126) `f"{neg}{token['word']}:*"`. This is where user text is **concatenated into the tsquery language**.
6. [core/search.py:168](../saleor/saleor/core/search.py#L168) `SearchQuery(..., search_type="raw")` means Django calls `to_tsquery(config, %s)` with **our string as a bound parameter**.

**What "bound parameter" means here:** the classic `' OR 1=1--` SQL injection is impossible because PostgreSQL never parses our string as SQL. Probe p1 showed that `x' OR 1=1--` becomes the tsquery `x:* | 1=1--:*`. The `OR` became a tsquery OR (by design, websearch syntax), and the quote was stripped. **However**, the string *is* parsed as tsquery. That is a mini-language with operators `& | ! <-> :* \` and quoting. This is an "injection into an interpreter other than SQL", which the assignment explicitly allows ("other injection vulnerabilities…").

**Preliminary lead (p2):** the backslash is not stripped. `a\` becomes `a\:*`, and PostgreSQL treats `\:` as an escaped colon, so the prefix operator `:*` is lost and the result is `'a'` instead of `'a':*`. Impact is low: results change and no error is raised. It still demonstrates that **user input changes query operators**, which is good material for Phase 5 (classify it honestly, e.g., "Confirmed, low impact" or "Unconfirmed as security impact"). Ideas to try in Phase 2/5:
- a backslash before a space or a quote inside a phrase, e.g. `"a\ b"`;
- very long inputs or many `OR`s (cost/DoS);
- inputs that make `to_tsquery` **raise** an error. A 500 response would be a stronger finding. So far everything we tried was handled (NOTICE only).

### F2: Order `customer` filter → `ILIKE`
- Source: [order/filters.py:372](../saleor/saleor/graphql/order/filters.py#L372) `customer = CharFilter(method=filter_customer)`.
- Logic: [order/filters.py:163-171](../saleor/saleor/graphql/order/filters.py#L163). A valid email uses `iexact`. Otherwise the name path splits on a space, at [:143](../saleor/saleor/graphql/order/filters.py#L143). If there is no space, it uses `__ilike` at [:134-140](../saleor/saleor/graphql/order/filters.py#L134).
- The scary-looking line: [core/db/filters.py:11](../saleor/saleor/core/db/filters.py#L11) `return f"{lhs} ILIKE {rhs}", params`. An f-string that builds SQL is what Semgrep will probably flag.
- **Why it is safe (so far):** `rhs` is not the user value. It is the placeholder `%s` that Django produced in `process_rhs`, and the user value is in `params`. Django's `IContains` also escapes `%`, `_` and `\` (`prep_for_like_query`) and wraps the value with `%…%`. p1 output: `ILIKE %s` with param `'%50\\%\\_off%'`.
- It is registered globally at [core/apps.py:17-18](../saleor/saleor/core/apps.py#L17), so **every** CharField/TextField has `__ilike`. Other users: `graphql/checkout/filters.py`, `giftcard/filters.py`, `product/filters/*`, and more (`grep -rn ilike saleor/graphql`).
- **Expected Phase 5 result:** most likely a well-argued **False positive** for SAST/LLM, which earns full credit.

### F3: Anonymous checkout → order data
- The point of this flow is the **attacker model**. A random customer controls `email`, names and addresses. Staff later search and view them in the dashboard (`orders` requires MANAGE_ORDERS).
- Indexing: [order/search.py:23](../saleor/saleor/order/search.py#L23) `prepare_order_search_vector_value`.
- Staff search: [order/schema.py:246](../saleor/saleor/graphql/order/schema.py#L246), which uses the same `prefix_search` as F1.

### F4: EditorJS rich content → nh3
- Field definition: [page/models.py:34](../saleor/saleor/page/models.py#L34), [product/models.py:189](../saleor/saleor/product/models.py#L189).
- The sanitizer runs **at save time**, inside the DB field: [core/db/fields.py:25-31](../saleor/saleor/core/db/fields.py#L25). Nice design: any code path that saves the model gets sanitized, not just GraphQL.
- [converters.py:43](../saleor/saleor/core/editorjs/converters.py#L43) `clean_editorjs` → pydantic [models.py:499](../saleor/saleor/core/editorjs/models.py#L499).
- `extra="ignore"` at [models.py:52](../saleor/saleor/core/editorjs/models.py#L52) silently drops unknown fields. The docstring above it explicitly mentions XSS.
- `Text = Annotated[str, AfterValidator(_clean_text)]` at [models.py:25](../saleor/saleor/core/editorjs/models.py#L25) and `URL` at [:26](../saleor/saleor/core/editorjs/models.py#L26). **Phase 2 idea:** look for any block field typed as plain `str` instead of `Text`/`URL`. That would be a bypass.
- URL cleaner: [cleaners.py:23-62](../saleor/saleor/core/editorjs/cleaners.py#L23). Unknown scheme becomes `#invalid`.
- nh3 call: [cleaners.py:107](../saleor/saleor/core/editorjs/cleaners.py#L107). The allow-list can be widened by the env vars `EDITOR_JS_ALLOWED_ATTRIBUTES` and `EDITOR_JS_ALLOWED_ATTRIBUTE_VALUES` ([cleaners/editorjs.py:42-62](../saleor/saleor/core/cleaners/editorjs.py#L42)). Our deployment does not set them.
- p3 probe: all basic payloads were neutralized. **Expectation:** likely False positive or Unconfirmed, unless Phase 2 finds a field without a validator.

### F5: plainText attribute stored raw
- Handler: [type_handlers.py:665-674](../saleor/saleor/graphql/attribute/utils/type_handlers.py#L665). Compare with the rich-text handler at [:688-697](../saleor/saleor/graphql/attribute/utils/type_handlers.py#L688).
- Model: [attribute/models/base.py:397](../saleor/saleor/attribute/models/base.py#L397) is a plain `TextField`.
- **Key point for the report:** "stored raw" is **not** a vulnerability by itself for a JSON API. Encoding is the renderer's job (OWASP: "encode on output"). It only becomes XSS if some renderer inserts it as HTML. The dashboard is React and escapes by default. So in Phase 5 this will likely be **Unconfirmed / False positive (for the backend)**, unless we find a server-side HTML sink. This is a nice discussion point: LLMs and SAST often flag "unsanitized input stored" as XSS.
- Side note on the `file` attribute handler (GraphQL field `file`): [type_handlers.py:506-513](../saleor/saleor/graphql/attribute/utils/type_handlers.py#L506) uses `re.sub(storage_root_url, "", file_url)`, so the **server's** URL is used as a regex pattern. That is not attacker-controlled, so it is not regex injection. However, only the prefix is checked: the remainder after the root URL is stored unvalidated (raised by both Phase 2 runs, S4-L1).

### F6: email `format_address`, our strongest lead
- Helper: [email_common.py:127-139](../saleor/saleor/plugins/email_common.py#L127). It joins address lines with `<br>` and returns a `pybars.strlist`. pybars treats a helper's `strlist` result as **already-safe HTML**, so it is not escaped. A normal `{{variable}}` *is* escaped.
- p4 proves the difference: variable gives `&lt;i&gt;PROBE&lt;/i&gt;`, helper gives `<i>PROBE</i>`.
- Templates: [confirm_order.html:266](../saleor/saleor/plugins/user_email/default_email_templates/confirm_order.html#L266) (customer email) and [staff_confirm_order.html:332](../saleor/saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html#L332) (**staff** email).
- Render: [email_common.py:227-237](../saleor/saleor/plugins/email_common.py#L227). Tasks: [user_email/tasks.py:170](../saleor/saleor/plugins/user_email/tasks.py#L170), [admin_email/tasks.py:61](../saleor/saleor/plugins/admin_email/tasks.py#L61).
- **To confirm in Phase 5 (end to end):**
  1. Enable the User emails / Admin emails plugin in the dashboard and point SMTP at a local catcher (e.g., add a `mailpit` service to `docker-compose.local.yml`, SMTP 1025, UI 8025). Record this as a configuration change.
  2. `checkoutCreate` with `shippingAddress.firstName = "<a href='https://example.com'>CLICK</a>"`. Does address validation accept `<`/`>`? Unknown yet; check [i18n.py:157](../saleor/saleor/graphql/account/i18n.py#L157).
  3. `checkoutComplete` → open the email in mailpit → look at the HTML source.
  - Impact: most clients don't run JS in email, so this is "HTML injection in email" (phishing link inside a legitimate store email sent to staff). Be precise about this in the report and don't oversell it as XSS.
  - Scope note: email is technically outside our 4 components. We framed it as the **downstream sink of C3's order data**. Mention that in the report as we did.
- **Disclosure:** the assignment says to report vulnerabilities to the project owner **before** publishing. If this is confirmed, follow Saleor's [SECURITY.md](../saleor/SECURITY.md) and do not post it publicly.

---

## 3. Why there is no "reflected XSS" and no "command injection"
- Reflected XSS needs the server to echo input into HTML. The API returns `application/json`, and the only HTML view (the Playground) doesn't use request input. [views.py:182-189](../saleor/saleor/graphql/views.py#L182) passes only `api_url` and `plugins_url`. The template's `{% if query %}` branch is never fed, because no `query` is in the context.
- Command injection: there is no `subprocess` / `os.system` in non-test code (grep in the report). It is good to state this explicitly; the TA wants to see that we looked.

---

## 4. Rubric check for Phase 1 (part of the 25 pts)
| Requirement | Where |
|---|---|
| Architecture diagram | §3.1 (Mermaid in .md, SVG in .html) |
| Components and endpoints | §3.2 (4 components with operations, privileges, code) |
| ≥10 user-controlled inputs | §3.3 has **12** (I1–I12) |
| ≥5 source-to-sink flows with all 5 required fields | §3.4 has **6** (F1–F6); each has source, processing, sink, controls, reason |
| Initial attack-surface explanation | §3.5 |
| Version and local modifications recorded | Header (commit, `docker-compose.local.yml` only) |

## 5. Suggested next steps (Phase 2)
- **Experiment A (limited context):** give the LLM only the files: `core/search.py`, `core/db/filters.py`, `graphql/order/filters.py`, `core/editorjs/{cleaners,models,converters}.py`, `core/db/fields.py`, `graphql/attribute/utils/type_handlers.py`, `plugins/email_common.py`. Use the same analysis instructions in both experiments.
- **Experiment B (extended context):** same files, plus §3.1–3.4 of this report (architecture, inputs table, flows). Do **not** tell it that F6 is our lead (Tip 6: don't lead the model).
- Run A and B in fresh model sessions with no prior context about these findings, and record model name, date and settings.
