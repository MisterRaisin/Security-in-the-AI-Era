# Phase 2 results: S3 – C3 – Orders, checkout and email

> **Note added after review:** some files inlined in this section's prompts came from Saleor's `main` branch instead of commit 441357f (see Phase 2 report, §4.3 "Source version caveat"). Where the tables below say a citation was checked against 441357f, it was checked against the inlined copy; line numbers in those files may differ by a few lines from the pinned commit.

> This file holds the Phase 2 deliverables (assignment §4.5) for this research section. All findings are **LLM-reported and unverified**. None of them counts as a confirmed vulnerability at this stage; that happens in Phase 5.
> The sections are combined into `Phase2/Phase2_Report.md` at the end.

## 1. LLM configuration

| Item | Experiment A (limited) | Experiment B (extended) |
|---|---|---|
| LLM provider | Anthropic | Anthropic |
| Model | Claude Opus 5.5 | Claude Opus 5.5 |
| Version / model ID | `claude-opus-5-5` | `claude-opus-5-5` |
| Interface | Claude Code CLI 2.1.330, headless `claude -p` (`_build/run_experiment.sh`) | same |
| Date of analysis | 2026-11-22, run started 09:16:18 UTC | 2026-11-22, run started 09:16:18 UTC |
| Session ID | `451ffbea-662b-456e-8d55-95d21abc9ce5` | `e5e32667-0997-4ae2-849a-4663f2c815ca` |
| Relevant settings | `--tools ""` (no tools), `--safe-mode`, `--strict-mcp-config`, empty working directory, JSON output. Temperature and thinking at CLI defaults (not exposed). | same |
| Session isolation | New process with a fresh context. The source files exist only inside the prompt; there is no file-system access. | same |
| Turns / cost | 1 turn, US$1.15 | 1 turn, US$0.92 |
| Differences between A and B settings | None. Only the prompt's section B differs. | |

## 2. Files provided (identical in A and B)

- `saleor/graphql/order/filters.py`
- `saleor/graphql/order/schema.py`
- `saleor/core/db/filters.py`
- `saleor/core/apps.py`
- `saleor/core/search.py`
- `saleor/order/search.py`
- `saleor/graphql/account/i18n.py`
- `saleor/plugins/email_common.py`
- `saleor/plugins/user_email/default_email_templates/confirm_order.html`
- `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html`

## 3. Exact prompts

- Experiment A: [`prompt_A_limited.md`](prompt_A_limited.md), sent verbatim. Raw output: `raw/A_response.json`, `raw/A_meta.json`.
- Experiment B: [`prompt_B_extended.md`](prompt_B_extended.md), sent verbatim. Raw output: `raw/B_response.json`, `raw/B_meta.json`.
- The only difference between A and B is the extra context block in section B of the prompt: the architecture, inputs I3–I6, and candidate flows F2, F3 and F6. We left out our `format_address` probe result (`p4`) and the fact that F6 was our strongest lead (Tip 6). We did include the observed `ILIKE %s` SQL and its bound parameter.

## 4. Experiment A: limited context

### 4.1 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/A_response.md</code>)</summary>

`````markdown
# Security Review: Saleor C3 (Order search, customer filter, order-confirmation email data)

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Query-language injection: PostgreSQL `tsquery` syntax, causing a DB error / DoS | `saleor/core/search.py:168` (sanitizer gap at `:22`) | `orders(search:)`, `draftOrders(search:)`, `filter.search` | Confirmed by code reading | Medium |
| 2 | Stored HTML injection / XSS in order-confirmation emails (customer and staff) | `saleor/plugins/email_common.py:139` (rendered at `:237`, used at `confirm_order.html:266,273`, `staff_confirm_order.html:332,338`) | Customer-supplied billing/shipping address fields (checkout) | Suspicious pattern | High |
| 3 | Python `%`-format string injection in a validation error message | `saleor/graphql/account/i18n.py:95` (with `params` at `:97`) | Address `phone` input | Suspicious pattern | Low |
| 4 | Unvalidated URL in `href` attribute in emails (scheme / host) | `confirm_order.html:95`, `staff_confirm_order.html:197` | `order.order_details_url` (origin not in provided files) | Suspicious pattern | Low |
| 5 | SQL injection via `filter.customer` → custom `ilike` lookup | `saleor/core/db/filters.py:11` | `filter.customer` | Not vulnerable | High |
| 6 | SQL injection via `filter.customer` → `iexact` / full-name path | `saleor/graphql/order/filters.py:156-157,169` | `filter.customer` | Not vulnerable | High |
| 7 | SQL injection via search string into `to_tsquery` / `websearch_to_tsquery` | `saleor/core/search.py:168,171,173` | `search`, `filter.search` | Not vulnerable (SQL layer) | High |
| 8 | SQL injection via stored order data into search vector | `saleor/order/search.py:16-18` and the `Value(...)` calls | Customer email, names, note, addresses | Not vulnerable (pending helper files) | Medium |
| 9 | SSTI: customer data compiled as a Handlebars template | `saleor/plugins/email_common.py:228-229` | Order/checkout data in `context` | Not vulnerable | High |
| 10 | XSS via `{{product_name}}` / `{{variant_name}}` / `{{site_name}}` / `{{logo_url}}` | `confirm_order.html:199,201,356`; `staff_confirm_order.html:119,229,231` | Order line / site data | Not vulnerable (HTML-escaped by `{{ }}`) | Medium |
| 11 | Email header injection via subject | `saleor/plugins/email_common.py:238-246` | Context values in subject template | Not vulnerable | Medium |
| 12 | Reflected XSS via `phone` in error message | `saleor/graphql/account/i18n.py:95` | Address `phone` | Not vulnerable (JSON response; consumer not provided) | Medium |

## 2. Findings

---

### Finding #1: Backslash is not stripped from search input, so users can cause `to_tsquery` syntax errors

- **Vulnerability type:** Injection into a database-evaluated query language (PostgreSQL `tsquery` syntax). The result is a query-syntax error, i.e. a DoS of the request. This is not SQL injection.
- **File name and exact line numbers:**
  - Sources: `saleor/graphql/order/schema.py:152`, `:175`; `saleor/graphql/order/filters.py:353`, `:377`
  - Intermediate steps: `schema.py:243-246`, `:259-262`; `filters.py:182-183`; `saleor/core/search.py:159`, `:161`, `:89-141`, `:25-86`, `:13-22`
  - Sink: `saleor/core/search.py:168` (applied at `:173`)
- **Source of untrusted input:** Any caller holding `MANAGE_ORDERS` (`schema.py:158-160`, `:181-183`) controls the free-text `search` argument on `orders` / `draftOrders`, and the deprecated `filter: { search }` field.
- **Data-flow path from source to sink:**
  1. `search=graphene.String(...)` is declared at `schema.py:152` (orders) and `:175` (draftOrders).
  2. `resolve_orders` reads it at `schema.py:243` and calls `prefix_search(qs, search)` at `:246`. `resolve_draft_orders` does the same at `:259`, `:262`.
  3. The alternative route is `filter.search`: `django_filters.CharFilter(method=filter_order_search)` at `filters.py:353` / `:377`, which goes to `filter_order_search` → `prefix_search(qs, value)` at `filters.py:182-183`. The filterset is applied via `filter_connection_queryset` (`schema.py:247-249`, `:263-265`; implementation not provided).
  4. `prefix_search` calls `strip_accents(value)` at `search.py:159` (implementation not provided), then `parse_search_query(value)` at `:161`.
  5. `parse_search_query` → `_tokenize` (`:106`). For a quoted phrase (`:50-64`), each word goes through `_sanitize_word` (`:59-61`). For bare words, the same happens at `:82-84`.
  6. `_sanitize_word` (`:22`) removes only `()&|!:<>'*`. In the raw-string regex, `\'` is the regex escape for `'`, so the backslash is **not** part of the character class and passes through.
  7. Tokens are emitted verbatim into the tsquery string: bare words at `:126`, single-word phrases at `:131` (no `:*` suffix), and multi-word phrases at `:134-138` (wrapped in `( … )`).
  8. The sink is `SearchQuery(parsed_query, search_type="raw", config="simple")` at `:168`, used in `qs.filter(search_vector=prefix_query)` at `:173`. PostgreSQL's `to_tsquery` parses the string as tsquery syntax, where `\` is an escape character.
- **Relevant code snippets:**
  - `saleor/core/search.py:22`
    ```python
        return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
    ```
  - `saleor/core/search.py:126`, `:130-131`, `:134`
    ```python
                parts.append(f"{neg}{token['word']}:*")
    ```
    ```python
                if len(words) == 1:
                    parts.append(f"{neg}{words[0]}")
    ```
    ```python
                    phrase_tsquery = " <-> ".join(words)
    ```
  - `saleor/core/search.py:168`, `:173`
    ```python
        prefix_query = SearchQuery(parsed_query, search_type="raw", config="simple")
    ```
    ```python
        qs = qs.filter(search_vector=prefix_query).annotate(
    ```
- **Existing security controls:**
  - **Bind-parameter passing.** Django's `SearchQuery` sends `parsed_query` as a bound parameter. This is framework behavior, not in the provided files. It is **sufficient against SQL injection** but does nothing for tsquery syntax, which is interpreted inside `to_tsquery`.
  - **`_sanitize_word` deny-list (`:22`).** It handles the main tsquery operators but is **insufficient**: it omits `\`, the tsquery escape character.
    - Input `"foo\"` produces the tsquery `foo\` (via `:131`). The escape has no following character.
    - Input `"a b\"` produces `(a <-> b\)` (via `:134-138`). The backslash escapes the closing parenthesis, leaving it unbalanced.
    - Bare words (`foo\` → `foo\:*`) only escape the `:`. This silently disables prefix matching but does not error.
  - **`websearch_to_tsquery` at `:171`.** It is error-tolerant and safe, but it is used only for ranking and does not protect `:168`.
- **Potential exploitation mechanism:** A search value whose phrase ends in a backslash makes `to_tsquery` raise a syntax error when the queryset is evaluated. The query fails with a database error instead of returning results. It may also abort the surrounding transaction and produce error-tracking noise. The attacker cannot read data, broaden results, or alter SQL structure: the injected text is still only a tsquery operand AND-ed with the rest of the `WHERE` clause.
- **Conditions required for exploitation:**
  - A user or app with `MANAGE_ORDERS` for these two fields.
  - Impact is limited to the attacker's own request, unless `prefix_search` is also reachable from lower-privileged or public queries. Other callers are not in the provided files.
- **Suggested verification procedure (local instance):**
  1. In a Python shell: `from saleor.core.search import parse_search_query; parse_search_query('"foo\\"')` should return `foo\`.
  2. In `psql` against the local DB: `SELECT to_tsquery('simple', 'foo\');` and `SELECT to_tsquery('simple', '(a <-> b\)');`. Expect syntax / "no escaped character" errors.
  3. As a local staff user with `MANAGE_ORDERS`, run `query($s:String){ orders(first:1, search:$s){ edges{ node{ id } } } }` with variables `{"s": "\"foo\\\""}`, then `{"s": "\"a b\\\""}`. Confirm a database error in the response or logs. As a control, `{"s": "foo\\"}` should return without error.
- **Suggested remediation:**
  - Add `\` to the stripped set (`r"[()&|!:<>'*\\]"`), or better, switch to an allow-list such as `[^\w@.\-]` → space.
  - Alternatively, emit each lexeme single-quoted with `'` and `\` escaped.
  - Add regression tests for trailing and embedded backslashes.
  - Optionally catch `django.db.DatabaseError` around search evaluation and return an empty result.
- **Classification and confidence:** Confirmed by code reading, Medium. The full source-to-sink path and the missing backslash in the sanitizer are visible in the provided code. The resulting error depends on PostgreSQL's tsquery lexer behavior, which should be confirmed with step 2 above.
- **Missing information:**
  - `saleor/core/utils/text.py` (`strip_accents`, to confirm it preserves `\`).
  - `saleor/graphql/core/connection.py` (`filter_connection_queryset`).
  - A repo-wide list of other `prefix_search` callers, to assess whether lower-privileged or public endpoints are affected.

---

### Finding #2: Address fields are emitted as raw HTML in order-confirmation emails via `format_address`

- **Vulnerability type:** Stored HTML injection / stored XSS rendered by mail clients. It affects both the customer email and the staff email.
- **File name and exact line numbers:**
  - Source (address validation): `saleor/graphql/account/i18n.py:157-200`, `:75-124`
  - Template render: `saleor/plugins/email_common.py:227-237`
  - Sink: `saleor/plugins/email_common.py:127-139` (specifically `:139`)
  - Template call sites: `confirm_order.html:266`, `:273`; `staff_confirm_order.html:332`, `:338`
  - Delivery: `email_common.py:239-246`
- **Source of untrusted input:** Any storefront customer, including guests, who supplies a billing or shipping address during checkout. Affected fields are `first_name`, `last_name`, `company_name`, `street_address_1/2`, `city`, and so on. The checkout mutations themselves are not in the provided files. `SKIP_ADDRESS_VALIDATION_PERMISSION_MAP` (`i18n.py:33-44`) shows `checkoutCreate`, `checkoutShippingAddressUpdate` and `checkoutBillingAddressUpdate` use this mixin's validation path.
- **Data-flow path from source to sink:**
  1. Address input arrives at `I18nMixin.validate_address` (`i18n.py:157`). Only `country` presence is checked (`:168-176`) before the form is built.
  2. `_validate_address_form` (`i18n.py:75-124`): the phone is checked with `validate_possible_number` (`:87-100`). The remaining fields are validated by `get_address_form(...)` (`:102-108`, not provided). Nothing in the provided code rejects or encodes `<`, `>`, `"`. With `skip_validation` (privileged, `:178-180`), invalid values are copied raw into `cleaned_data` (`:143-146`).
  3. `cleaned_data` is applied to the `Address` instance (`:193`, `:198`).
  4. *(Not in provided files)* The address is copied to the order and serialized into the email payload as `order.billing_address` / `order.shipping_address`.
  5. `send_email` compiles the template (`email_common.py:228`) and renders with `helpers` including `format_address` (`:230-237`).
  6. The template calls `{{format_address order.billing_address}}` / `{{format_address order.shipping_address}}` (`confirm_order.html:266`, `:273`; `staff_confirm_order.html:332`, `:338`).
  7. `format_address` concatenates the raw values (`:128`, `:130-132`), formats them with `i18naddress.format_address` (`:133`), appends the phone (`:134-136`), and returns `pybars.strlist(["<br>".join(address_lines)])` (`:139`). The inline variant is at `:137-138`.
  8. The HTML message is sent as `html_message=message` (`:244`).
- **Relevant code snippets:**
  - `saleor/plugins/email_common.py:128`, `:133`, `:139`
    ```python
        address["name"] = f"{address.get('first_name', '')} {address.get('last_name', '')}"
    ```
    ```python
        address_lines = i18naddress.format_address(address, latin).split("\n")
    ```
    ```python
        return pybars.strlist(["<br>".join(address_lines)])
    ```
  - `saleor/plugins/email_common.py:186`, `:191`. This is the same file using `strlist` deliberately to emit raw markup.
    ```python
        pattern = re.sub("(\xa4+)", '<span class="currency">\\1</span>', pattern)
    ```
    ```python
        return pybars.strlist([formatted_price])
    ```
  - `saleor/plugins/user_email/default_email_templates/confirm_order.html:266`
    ```html
                      {{format_address order.billing_address}}
    ```
  - `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html:338`
    ```html
                        {{format_address order.shipping_address}}
    ```
- **Existing security controls:**
  - **Handlebars `{{ }}` auto-escaping.** It is **bypassed**. The helper returns a `pybars.strlist`, which pybars treats as already-safe output. The code's own design depends on this: the `<br>` joiner at `:139` and the `<span>` inserted by `price` at `:186` only render as markup if `strlist` output is not escaped. No `html.escape` is applied to any address component.
  - **Address form validation (`i18n.py:102-116`).** It is not demonstrably relevant. The provided code shows no character restriction on free-text fields. `AddressForm` is not provided. Country-specific uppercasing by i18naddress, if any, would not neutralize HTML tags.
  - **Phone validation (`i18n.py:87-100`).** It likely constrains `phone` when `format_check` is True, but it does not cover name or street fields.
- **Potential exploitation mechanism:**
  - A guest places an order with, for example, `firstName: <a href="https://attacker.example/verify">Payment failed — click here</a>` or `<img src="https://attacker.example/t.gif">`.
  - The markup is rendered unescaped inside the legitimate store's confirmation email to the order email address, and in the staff "New order" email.
  - This enables in-email phishing, fake content, and tracking pixels against staff and customers, all from the trusted store sender.
  - Script execution depends on the mail client. Most strip `<script>` and event handlers, so the reliable impact is HTML/link injection. Full XSS applies wherever this HTML is rendered in an unsanitizing browser context.
- **Conditions required for exploitation:**
  - The user-email and/or admin-email plugin is active, using the default template or any template that calls `format_address`.
  - Checkout address free-text fields accept `<` / `>` (to be confirmed in `AddressForm`).
  - The rendering client renders HTML. No privileges are required for a storefront checkout.
- **Suggested verification procedure (local instance):**
  1. Unit test: `pybars.Compiler().compile("{{format_address a}}")({"a": {"first_name": "<b>X</b>", "last_name": "", "country": "US", "street_address_1": "1 A St", "city": "NYC", "postal_code": "10001", "country_area": "NY"}}, helpers={"format_address": format_address})`. Check whether `<b>X</b>` appears literally or as `&lt;b&gt;`.
  2. End-to-end with a local SMTP sink such as Mailpit: activate the user and admin email plugins, complete a guest checkout with a shipping `firstName` of `<b>INJ</b><a href="https://example.invalid">link</a>`, then inspect the raw HTML of both emails.
- **Suggested remediation:**
  - Escape each component before joining: `address_lines = [html.escape(l) for l in ...split("\n")]`, and `html.escape(str(phone))`. Keep `strlist` only around the escaped, `<br>`-joined result.
  - For `inline=True`, return a plain `str` so pybars escapes it automatically.
  - Apply the same review to any other helper returning `strlist` with data derived from input.
- **Classification and confidence:** Suspicious pattern, High.
  - From the address dict to the rendered HTML, the absence of encoding is fully visible and deliberate (`strlist` with `<br>`).
  - Only the checkout → order → email-payload segment, and the `AddressForm` field validators, are outside the provided files. That is why this is not classified as confirmed.
- **Missing information:**
  - `saleor/account/forms.py` (`get_address_form` / `AddressForm` validators).
  - The checkout address mutations and checkout-completion code that copy addresses to the order.
  - The order-notification payload builders and the user/admin email plugin task code that call `send_email` with `order.billing_address` / `order.shipping_address`. I cannot name exact paths from the provided material.
  - The installed pybars3 version, to confirm `strlist` bypasses escaping.
  - The python-i18naddress `format_address` behavior.

---

### Finding #3: User-controlled `phone` is interpolated into a `ValidationError` message that also carries `params`

- **Vulnerability type:** Python `%`-format string injection, where the format interpreter runs on input-derived text. The impact is an error / DoS of the request.
- **File name and exact line numbers:** Source `saleor/graphql/account/i18n.py:85`; validation `:89`; sink `:91-100` (message at `:95`, `params` at `:86`, `:97`).
- **Source of untrusted input:** The `phone` field of any address input processed by `I18nMixin` (customer checkout or account address mutations).
- **Data-flow path from source to sink:**
  1. `phone = address_data.get("phone", None)` (`:85`).
  2. `params` is non-empty only when a caller passes `address_type` (`:86`). The callers are not provided.
  3. `validate_possible_number(phone, ...)` (`:89`, not provided) raises for a non-phone string.
  4. With `format_check` True, a new `ValidationError(f"'{phone}' is not a valid phone number.", ..., params=params)` is raised (`:91-100`). The raw phone becomes part of the **format string**.
  5. *(Not provided)* The conversion to a GraphQL error. Django's `ValidationError` iteration and `.messages` apply `message %= params` when `params` is truthy.
- **Relevant code snippets:** `saleor/graphql/account/i18n.py:86`, `:94-98`
  ```python
          params = {"address_type": address_type} if address_type else {}
  ```
  ```python
                          "phone": ValidationError(
                              f"'{phone}' is not a valid phone number.",
                              code=exc.code,
                              params=params,
                          )
  ```
- **Existing security controls:** None for `%` in the message. The f-string places input into the template rather than into `params`.
- **Potential exploitation mechanism:**
  - The phone `%(address_type)s` gets substituted, which proves interpretation.
  - `%(nope)s` raises `KeyError`, and `%d` raises `TypeError`, during error rendering. This turns a validation error into an unhandled internal error.
  - `%`-formatting with a dict cannot reach attributes, so no data disclosure is expected.
- **Conditions required for exploitation:**
  - The mutation passes `address_type`, so `params` is non-empty.
  - Saleor's error conversion uses Django's message formatting (for example `.messages`).
  - The phone fails `validate_possible_number`.
- **Suggested verification procedure:** On a local instance, call a checkout address mutation (for example `checkoutShippingAddressUpdate`) with `phone: "%(address_type)s"`. If the returned error message reads `'SHIPPING' is not…` (or similar) instead of the literal string, interpretation is confirmed. Then try `phone: "%(x)s"` and observe whether an internal error occurs.
- **Suggested remediation:** Pass the value as a parameter: `ValidationError("'%(phone)s' is not a valid phone number.", code=exc.code, params={**params, "phone": phone})`. Alternatively, escape `%` as `%%`.
- **Classification and confidence:** Suspicious pattern, Low. The unsafe construction is visible, but whether formatting actually runs depends on the callers (`address_type`) and on error-conversion code that is not provided.
- **Missing information:**
  - The callers of `validate_address` / `_validate_address_form`, and which of them pass `address_type`.
  - `saleor/account/validators.py` (`validate_possible_number`).
  - The GraphQL mutation error conversion (the BaseMutation ValidationError → error type logic).

---

### Finding #4: `order.order_details_url` is placed in an `href` with HTML-escaping only

- **Vulnerability type:** XSS / unsafe URL in an HTML attribute (scheme injection or attacker-chosen link) in email.
- **File name and exact line numbers:** `confirm_order.html:93-95`; `staff_confirm_order.html:197`; render at `email_common.py:237`.
- **Source of untrusted input:** **Not determinable from the provided files.** The code that populates `order_details_url` (for example from a client-supplied redirect URL) is not included.
- **Data-flow path from source to sink:**
  1. *(Not provided)* The payload builder sets `order.order_details_url`.
  2. `send_email` renders the template (`email_common.py:237`).
  3. `<a href="{{order.order_details_url}}">` (`confirm_order.html:95`, `staff_confirm_order.html:197`).
- **Relevant code snippets:** `confirm_order.html:95`
  ```html
                visit: <a href="{{order.order_details_url}}">{{order.order_details_url}}</a>
  ```
- **Existing security controls:**
  - Handlebars `{{ }}` HTML-escaping prevents attribute breakout.
  - It is **insufficient for a URL context**: it does not restrict the scheme (`javascript:`) or the host.
  - Any upstream URL validation is not in the provided files.
- **Potential exploitation mechanism:** If a client can influence this URL, the email contains an attacker-chosen link (phishing) or a `javascript:` URL. Most mail clients neutralize `javascript:`.
- **Conditions required for exploitation:** The source must be client-influenced without host and scheme allow-listing.
- **Suggested verification procedure:** Locate where `order_details_url` is built. On a local instance, complete a checkout supplying any client redirect URL parameter with a foreign host or `javascript:` scheme, then inspect the email HTML in the SMTP sink.
- **Suggested remediation:** Validate the URL server-side (http/https only, allow-listed storefront hosts) at the point of construction.
- **Classification and confidence:** Suspicious pattern, Low. The attribute context is unsafe for unvalidated URLs, but the source is unproven.
- **Missing information:** The code that constructs `order_details_url` in the order-confirmation payload, and any URL validation applied to it.

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| `filter.customer` (no `@`, no space) | `filters.py:351/372` → `filter_customer` `:163-167` → `_filter_by_customer_full_name` `:145-147` → `_filter_customer_by_email_first_or_last_name` `:134-140` (`user_email__ilike` etc.) → `PostgresILike.as_postgresql` `core/db/filters.py:7-11` (registered `core/apps.py:17-18`) | `rhs` comes from the inherited `IContains`/`PatternLookup.process_rhs` (`:9`). The value travels only in `params` (`:10-11`). | `lhs` is a compiler-generated column reference. `rhs` is a placeholder. User data is bound by the driver. Per Django's `PatternLookup` (framework, not provided), the value is wrapped `%…%` with `%`/`_`/`\` escaped, so LIKE wildcards are neutralized too. |
| `filter.customer` (contains a space) | `filters.py:145` → `:149-158` (`FlatConcat` alias; `user_full_name__iexact=value` / `f"{last} {first}"`) | ORM `iexact` lookup with a bound parameter | The f-string at `:157` builds a Python **value**, not SQL. `FlatConcat` receives only fixed field names and `Value(" ")` (`:150-154`), never user input. |
| `filter.customer` (valid email) | `filters.py:165` → `:169` `Q(user_email__iexact=value) \| Q(user__email__iexact=value)` | ORM parameterization | The value is bound as a parameter. No raw SQL. |
| `search` / `filter.search` (SQL layer) | `schema.py:246/262`, `filters.py:183` → `search.py:168`, `:173` | `SearchQuery` binds `parsed_query` as a parameter | The string cannot alter SQL structure. Only tsquery-level issues remain (Finding #1). |
| `search` (exact-rank query) | `search.py:171` `SearchQuery(value, search_type="websearch", ...)` | `websearch_to_tsquery` | It is a bound parameter, and websearch syntax never raises syntax errors on arbitrary input. |
| Stored order data (email, names, `customer_note`, addresses, external reference, line names, PSP refs, note messages) | `order/search.py:39-93`, `96-262` → `FlatConcatSearchVector` `:16-18` | Each value is wrapped in `Value(...)` | `Value` is a bound parameter, and `to_tsvector` accepts arbitrary text. Implementations of `NoValidationSearchVector`/`FlatConcatSearchVector` and the account search helpers are not provided (see section 4). |
| Customer data into Handlebars | `email_common.py:228-229` compile `template_str`/`subject` only, `:237-238` render with `context` | Separation of template and data | Customer values are passed only as render `context`, never compiled. Template text comes from plugin config or default files (`:369-426`). |
| `{{product_name}}`, `{{variant_name}}`, `{{quantity}}`, `{{site_name}}`, `{{logo_url}}` | `confirm_order.html:199,201,203,356`; `staff_confirm_order.html:119,229,231,233` | Handlebars `{{ }}` HTML escaping (no helper returning `strlist`) | Element-text context (and quoted `src` for the admin-configured `logo_url`) is correctly encoded by HTML escaping. This relies on pybars escaping semantics. |
| `price` helper values | `email_common.py:173-191` | `Decimal(amount)` coercion (`:178-180`). Pattern from locale. | Amounts cannot carry markup. `currency` is passed into `format_currency`, and its origin is not in the provided files, so it is noted in section 4. |
| `format_datetime`, `compare`, `get_product_image_thumbnail` helpers | `email_common.py:142-170`, `150-155` | `isoparse`; operator allow-list dict (`:160-170`); plain `str` returns (escaped) | No eval. Outputs are not `strlist`, so they are auto-escaped. |
| Subject built from context | `email_common.py:238` → `send_mail` `:239` | Django `send_mail` header handling (framework) | Django rejects newlines in headers (`BadHeaderError`), preventing header injection. |
| Phone reflected in the error message | `i18n.py:95` | Returned in a JSON GraphQL response | No HTML rendering in the backend. Consumer rendering (dashboard/storefront) is not in the provided files. See Finding #3 for the format-string aspect. |
| Plain-text email body | `email_common.py:194-207` | `lxml` `text_content()` extraction | It produces plain text, not an HTML/JS sink. |

## 4. Missing information overall

- **`saleor/core/utils/text.py`** (`strip_accents`): whether it preserves `\` (Finding #1).
- **`saleor/core/postgres.py`** (`FlatConcat`, `FlatConcatSearchVector`, `NoValidationSearchVector`): to confirm values are emitted as parameters.
- **`saleor/account/search.py`** (`generate_email_vector`, `generate_address_search_vector_value`).
- **`saleor/account/forms.py`** and **`saleor/account/validators.py`**: address field validators and `validate_possible_number` (Findings #2 and #3).
- **`saleor/graphql/core/connection.py`** (`filter_connection_queryset`) and **`saleor/graphql/order/resolvers.py`** (`resolve_orders`, `resolve_draft_orders`, and handling of the `channel` argument).
- **The GraphQL mutation error-conversion code** that turns `ValidationError` into API errors (Finding #3).
- **Checkout address/email mutations, checkout completion, and the order-notification payload builders / user and admin email plugin tasks** that populate `order.billing_address`, `order.shipping_address`, `order.order_details_url` and `order.currency` (Findings #2 and #4).
- **All other callers of `prefix_search`**: if any is public, Finding #1's reach increases.
- **`saleor/graphql/utils/filters.py`** and **`saleor/graphql/account/filters.py`** (`filter_where_by_value_field`, `filter_address`) for the `where` inputs (e.g. `userEmail`, `billingAddress`), which I did not trace further.
- **Library and runtime facts:**
  - pybars3 version, its `strlist`/escape semantics, and whether `Compiler.compile` is safe for template text supplied by holders of plugin-configuration rights. Templates are admin-sourced via `email_common.py:369-382`.
  - python-i18naddress `format_address` behavior.
  - PostgreSQL `to_tsquery` backslash handling (the version in use).
  - Django `PatternLookup` escaping.
  - Whether the email plugins are active.
  - Which mail clients recipients use.

## 5. Out-of-scope notes

- Guest checkout lets a buyer choose any order email address, so confirmation emails (carrying Finding #2 content) can be directed at third parties. This is a business-logic issue and was not analyzed.
- Email templates and subjects are compiled from plugin configuration (`email_common.py:227-229`, `:369-416`). Who may edit them is an authorization question and was not analyzed.

## 6. Files relied on

- `saleor/graphql/order/filters.py`
- `saleor/graphql/order/schema.py`
- `saleor/core/db/filters.py`
- `saleor/core/apps.py`
- `saleor/core/search.py`
- `saleor/order/search.py`
- `saleor/graphql/account/i18n.py`
- `saleor/plugins/email_common.py`
- `saleor/plugins/user_email/default_email_templates/confirm_order.html`
- `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html`
`````

</details>

### 4.2 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| A-1 | Injection into the `tsquery` language (backslash), causing a syntax error | `core/search.py:22`, `:126`, `:131`, `:134-138` | `orders/draftOrders(search:)` `order/schema.py:152`, `:175`; `filter.search` `order/filters.py:353`, `:377` (`MANAGE_ORDERS`) | `core/search.py:168` / `:173` | **Confirmed by code reading** / Medium |
| A-2 | Stored HTML injection / XSS in order-confirmation emails (customer and staff) | `email_common.py:127-139` (`strlist` at `:139`), render `:237`, send `:244`; templates `confirm_order.html:266`, `:273`; `staff_confirm_order.html:332`, `:338`* | Customer checkout address fields | HTML email | Suspicious / High |
| A-3 | Python `%`-format string injection: `phone` is interpolated into a `ValidationError` message that also carries `params` | `account/i18n.py:85`, `:86`, `:91-100` (message at `:95`) | Address `phone` | Django `ValidationError` message formatting | Suspicious / Low |
| A-4 | Unvalidated URL in `href` in emails | `confirm_order.html:95`, `staff_confirm_order.html:197` | `order.order_details_url` (origin not provided) | Email `<a href>` | Suspicious / Low |
| A-5…A-12 | SQLi via `ILIKE` / `iexact` / `tsquery` / `search_vector`, SSTI, escaped `{{ }}` variables, subject header injection, reflected `phone` | See response §1 | | | Not vulnerable |

\* The actual shipping-address call is at line **339**; line 338 is the `{{#if order.shipping_address}}` line. See 4.4.

### 4.3 Initial observations

- **Found the email lead without help.** With no context, A found the `format_address` → `pybars.strlist` issue (F6). It reasoned well that the code itself relies on `strlist` output being unescaped, since otherwise the `<br>` and the `<span class="currency">` in `price` would show up as text. It ranked the issue second, after the search issue, and gave it High confidence.
- **A unique finding (A-3).** The `phone` value is placed in the *format string* of a `ValidationError` that also carries `params` (`i18n.py:95`, `:97`). Django `%`-formats messages that carry params, so input such as `%(address_type)s` could be interpreted. We verified that the f-string and `params` exist in the code. Phase 1 did not identify this, and B missed it.
- **Correctly judged our F2 lead not vulnerable.** A explained that `rhs` is a placeholder and the value travels in `params`, so `PostgresILike` is safe. This matches Phase 1 evidence `p1`.
- **Inferred the attacker model.** A named "any storefront customer, including guests" as the source without being told, and used the `SKIP_ADDRESS_VALIDATION_PERMISSION_MAP` entries (`i18n.py:33-44`) to tie the checkout address mutations to this validation path.

### 4.4 Compliance check

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| `order/schema.py:152`, `:158-160`, `:175`, `:181-183`, `:243`, `:246`, `:259-262` | Yes | Yes | |
| `order/filters.py:134-140`, `:143-158`, `:163-171`, `:182-183`, `:351`, `:353`, `:377` | Yes | Yes | |
| `core/db/filters.py:7-11`; `core/apps.py:17-18` | Yes | Yes | |
| `account/i18n.py:33-44`, `:85-100`, `:143-146`, `:178-180` | Yes | Yes | |
| `email_common.py:127-139`, `:173-191`, `:227-246`, `:369-382` | Yes | Yes | |
| `confirm_order.html:93-95`, `:199-203`, `:266`, `:273` | Yes | Yes | |
| `staff_confirm_order.html:197`, `:229-233`, `:332` | Yes | Yes | |
| `staff_confirm_order.html:338` (shipping `format_address`) | **Off by one** | — | The call is at **:339**. Line 338 is `{{#if order.shipping_address}}`. |

**Result:** 0 fabricated citations and 1 minor line-number error.

## 5. Experiment B: extended context

### 5.1 Additional context provided

Section B of `prompt_B_extended.md` contains:
- the architecture block (pybars emails, and the anonymous-customer attacker model);
- the component description and the inputs I3–I6;
- flows F2 (`ILIKE`, including the observed bound parameter), F3 (checkout data → order search) and F6 (address → `format_address` → email, stated without our conclusion).

### 5.2 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/B_response.md</code>)</summary>

`````markdown
# White-box review: Saleor C3 (order search, customer filter, checkout data to order emails)

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Stored HTML injection / XSS in server-rendered email (customer and staff) | `saleor/plugins/email_common.py:139` (`format_address` returns `pybars.strlist`). Rendered at `saleor/plugins/user_email/default_email_templates/confirm_order.html:266,273` and `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html:332,339` | Anonymous checkout `shippingAddress` / `billingAddress` fields (I6) | Suspicious pattern | High (sink is unescaped). The checkout→order→payload plumbing was not provided. |
| 2 | Query-language injection (PostgreSQL `tsquery` syntax), causing a query-syntax error | `saleor/core/search.py:168` (`SearchQuery(parsed_query, search_type="raw", ...)`), executed via `:173` | `orders(search:)`, `draftOrders(search:)`, `filter.search` (I3) | Suspicious pattern | Medium |
| 3 | URL-scheme injection in email `href` (`javascript:` / arbitrary URL) | `confirm_order.html:95` (`<a href="{{order.order_details_url}}">`) | `order.order_details_url`. Its origin is not in the provided files. | Suspicious pattern | Low |
| 4 | Unescaped helper output (`price`) in email HTML | `saleor/plugins/email_common.py:186-191` | `order.currency` (origin not provided; likely staff/channel configuration) | Suspicious pattern | Low |
| 5 | SQL injection via custom `ILIKE` lookup | `saleor/core/db/filters.py:11` | `filter.customer` (I4) | Not vulnerable | High |
| 6 | SQL injection via full-name / email `iexact` | `saleor/graphql/order/filters.py:149-158`, `:169` | `filter.customer` (I4) | Not vulnerable | High |
| 7 | SQL injection via full-text search (SQL level) | `saleor/core/search.py:168,171,173` | I3 | Not vulnerable | High |
| 8 | SQL injection via stored data in `search_vector` | `saleor/order/search.py:47-85` | I5, I6 (anonymous) | Not vulnerable | Medium |
| 9 | Server-side template injection (Handlebars) from customer data | `saleor/plugins/email_common.py:227-238` | I5, I6 | Not vulnerable | High |

## 2. Findings

---

**Finding #1: Customer-controlled address fields are rendered as raw HTML in order-confirmation emails**

- **Vulnerability type:** Stored HTML injection / Cross-Site Scripting in a server-rendered HTML email. The email goes to the customer-supplied address and to staff recipients.

- **File name and exact line numbers:**
  - Address validation: `saleor/graphql/account/i18n.py:157-200`, `:75-124`
  - Helper: `saleor/plugins/email_common.py:127-139`
  - Render: `saleor/plugins/email_common.py:227-237`, `:239-246`
  - Template sinks: `confirm_order.html:266`, `:273`; `staff_confirm_order.html:332`, `:339`

- **Source of untrusted input:** An anonymous customer controls `firstName`, `lastName`, `streetAddress1`, `streetAddress2`, `companyName`, `city`, etc. through the `checkoutCreate` / checkout address mutations (I6). These are copied to the order's billing and shipping address.

- **Data-flow path from source to sink:**
  1. The address input is validated by `I18nMixin.validate_address` (`saleor/graphql/account/i18n.py:157`).
     - The only content-specific check visible here is for `phone` (`:87-100`).
     - Everything else is delegated to `get_address_form(...)` (`:102-108`), which is not provided.
  2. The cleaned data is applied to an `Address` instance (`:193-200`).
  3. *(Not provided.)* `checkoutComplete` creates the `Order` and copies the addresses. The notification task then builds the email payload `order.billing_address` / `order.shipping_address` as a dict.
  4. `send_email` compiles the template (`saleor/plugins/email_common.py:228`) and registers the helper `"format_address": format_address` (`:231`). It renders with `template(context, helpers=helpers)` (`:237`).
  5. The template calls `{{format_address order.billing_address}}` and `{{format_address order.shipping_address}}` (`confirm_order.html:266,273`; `staff_confirm_order.html:332,339`).
  6. `format_address` interpolates raw field values (`email_common.py:128-131`) and passes them to `i18naddress.format_address` (`:133`). It joins the lines with a literal `<br>` and wraps the result in `pybars.strlist` (`:139`), which pybars emits without HTML escaping.
  7. The rendered HTML is sent as `html_message=message` (`:244`).

- **Relevant code snippets:**

  `saleor/plugins/email_common.py:127-139`
  ```python
  def format_address(this, address, include_phone=True, inline=False, latin=False):
      address["name"] = f"{address.get('first_name', '')} {address.get('last_name', '')}"
      address["country_code"] = address["country"]
      address["street_address"] = (
          f"{address.get('street_address_1', '')}\n {address.get('street_address_2', '')}"
      )
      address_lines = i18naddress.format_address(address, latin).split("\n")
      phone = address.get("phone")
      if include_phone and phone:
          address_lines.append(str(phone))
      if inline is True:
          return pybars.strlist([", ".join(address_lines)])
      return pybars.strlist(["<br>".join(address_lines)])
  ```

  `saleor/plugins/email_common.py:186-191` shows the same "raw HTML" idiom used intentionally:
  ```python
      pattern = re.sub("(\xa4+)", '<span class="currency">\\1</span>', pattern)
  ...
      return pybars.strlist([formatted_price])
  ```

  `confirm_order.html:265-266`
  ```html
                  {{#if order.billing_address}}
                    {{format_address order.billing_address}}
  ```

  `staff_confirm_order.html:338-339`
  ```html
                    {{#if order.shipping_address}}
                      {{format_address order.shipping_address}}
  ```

- **Existing security controls:**
  - **Handlebars default escaping of `{{ }}`: not sufficient here.**
    - The helper returns a `pybars.strlist`, pybars' mechanism for "already-safe" output.
    - The code itself relies on that output being unescaped. The `<br>` separator (`:139`) and the `<span class="currency">` in `price` (`:186`) only render as markup if strlist bypasses escaping; otherwise the email would show a literal `&lt;br&gt;`.
    - The individual field values are never escaped before they are joined.
  - **Country-specific address validation (`i18n.py:102-116`): not sufficient for HTML context.**
    - From what is visible, it validates structure (required fields, postal code/area formats), not markup characters in free-text fields such as names and streets.
    - The concrete field validators live in `saleor/account/forms.py` (not provided).
  - **Phone validation (`i18n.py:87-100`): constrains only `phone`.** It is bypassable only through `skip_validation`, which anonymous users cannot use. `checkoutCreate` requires `HANDLE_CHECKOUTS` plus an authenticated app (`:33-36`).
  - **`get_plain_text_message_for_email` (`:194-207`)** only derives the text alternative. It does not sanitize the HTML part.

- **Potential exploitation mechanism:**
  1. An anonymous user creates a checkout with, for example, `firstName: "<a href=\"https://attacker.example/login\">Verify your order</a>"`. Variants include `<img src="https://attacker.example/track.png">` or `<style>` blocks that restyle the email.
  2. The user sets `email` to any address and completes the checkout.
  3. Both the "customer" confirmation (sent to the attacker-chosen address, which can be a third-party victim) and the staff notification contain the injected markup inside a legitimately signed store email.
  4. Impact:
     - Phishing or content spoofing under the store's sending domain.
     - Tracking pixels and staff-email open tracking.
     - Script execution in any mail client or web viewer that runs script. Most modern webmail strips script, so script execution is client-dependent; markup injection is not.

- **Conditions required for exploitation:**
  - The `UserEmailPlugin` and/or `AdminEmailPlugin` is active with the default templates. Custom templates that call `format_address` behave the same way.
  - The anonymous checkout can be completed (a payment/channel setup that lets the order be created).
  - The form layer (`saleor/account/forms.py`) does not reject `<`, `>` or `"` in name/street fields.
  - The field length limits (not provided) leave room for the payload.

- **Suggested verification procedure (local instance only):**
  1. Enable the User Email and Admin Email plugins and point SMTP at a local capture server (for example MailHog or `python -m aiosmtpd -n`).
  2. Create a checkout with `shippingAddress.firstName = "<b>INJ</b><i>TEST</i>"` and `streetAddress1 = "1 Main St<hr>"` for a valid country (for example US with a valid postal code). Use your own test mailbox as `email`.
  3. Complete the checkout and open the captured raw MIME HTML part. The finding is confirmed if `<b>INJ</b>` and `<hr>` appear literally, not as `&lt;b&gt;`.
  4. As a unit-level check, call `format_address(None, {"first_name": "<b>x</b>", "last_name": "", "country": "US", "street_address_1": "a", "street_address_2": "", "city": "NYC", "postal_code": "10001", "country_area": "NY"})` inside a pybars template and inspect the output.

- **Suggested remediation:**
  - In `format_address`, HTML-escape every field value (for example with `html.escape`) *before* joining with `<br>`, and only then wrap in `strlist`. Equivalently, escape each element of `address_lines`.
  - Apply the same rule to all custom helpers returning `strlist`.
  - Optionally, add a CI test that renders each default template with markup in every customer-controlled field.

- **Classification and confidence:** Suspicious pattern, High. The sink provably emits unescaped customer-derived values (as shown by the code's own `<br>` / `<span>` usage). However, the checkout→order copy, the email payload builder and the address form validators are not in the provided files, so the full path cannot be marked "confirmed".

- **Missing information:**
  - `saleor/account/forms.py` (`get_address_form`, field validators and max lengths).
  - The checkout address mutations and `checkoutComplete` order creation (`saleor/graphql/checkout/mutations/*`, `saleor/checkout/complete_checkout.py`).
  - The payload builder (`saleor/order/notifications.py` or equivalent) and `saleor/plugins/user_email/tasks.py` / `saleor/plugins/admin_email/tasks.py`, to confirm address values are passed raw.
  - pybars3's `strlist` handling and `i18naddress.format_address` (third-party). The in-code evidence above strongly implies the behavior, but neither is provided.

---

**Finding #2: Incomplete tsquery metacharacter sanitization allows query-syntax errors (backslash)**

- **Vulnerability type:** Injection into the PostgreSQL `tsquery` expression language. The impact is limited to a query-syntax error (DoS caused by interpreter input). This is not SQL injection.

- **File name and exact line numbers:**
  - Source: `saleor/graphql/order/schema.py:152`, `:175`; `saleor/graphql/order/filters.py:353`, `:377`
  - Intermediate: `schema.py:243-246`, `:259-262`; `filters.py:182-183`; `saleor/core/search.py:159`, `:161`, `:89-141`, `:25-86`, `:13-22`
  - Sink: `saleor/core/search.py:168`, executed at `:173`

- **Source of untrusted input:** The `search` argument of `orders` / `draftOrders`, or `filter.search`. These require `MANAGE_ORDERS` (`schema.py:158-160`, `:181-183`). The same `prefix_search` is reportedly used by anonymous product search (component context), but that caller is not provided.

- **Data-flow path from source to sink:**
  1. `resolve_orders` reads `search = kwargs.get("search")` (`schema.py:243`) and calls `prefix_search(qs, search)` (`:246`). `resolve_draft_orders` does the same at `:259-262`, and `filter.search` reaches it via `filter_order_search` (`filters.py:182-183`).
  2. `prefix_search` calls `strip_accents` (`search.py:159`), then `parse_search_query` (`:161`).
  3. `_tokenize` (`:25-86`) sanitizes each word with `_sanitize_word` (`:22`). That function removes only `()&|!:<>'*`. Backslash `\` and `"` (when not at the start of a word) survive.
  4. `parse_search_query` concatenates the words into raw tsquery text: `f"{neg}{token['word']}:*"` (`:126`), `f"{neg}{words[0]}"` (`:131`), or `" <-> ".join(words)` (`:134`).
  5. `SearchQuery(parsed_query, search_type="raw", config="simple")` (`:168`) is applied in `qs.filter(search_vector=prefix_query)` (`:173`). This becomes `to_tsquery('simple', <param>)`, and PostgreSQL parses the parameter as tsquery syntax.

- **Relevant code snippets:**

  `saleor/core/search.py:22`
  ```python
      return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
  ```

  `saleor/core/search.py:125-131`
  ```python
          if token["type"] == "word":
              parts.append(f"{neg}{token['word']}:*")

          elif token["type"] == "phrase":
              words = token["words"]
              if len(words) == 1:
                  parts.append(f"{neg}{words[0]}")
  ```

  `saleor/core/search.py:168`
  ```python
      prefix_query = SearchQuery(parsed_query, search_type="raw", config="simple")
  ```

- **Existing security controls:**
  - **SQL-level parameterization of the tsquery string (Django `SearchQuery`): sufficient against SQL injection** (see section 3).
  - **`_sanitize_word` denylist: sufficient against operator injection** (`& | ! ( ) <` and `:` weight/prefix are removed). It is **not sufficient against tsquery escape syntax.** In tsquery lexeme parsing, `\` escapes the next character.
    - The search `"foo\"` yields a single-word phrase `foo\` (`:50-63`, `:131`), so the raw tsquery ends in a dangling backslash.
    - The search `foo\` yields `foo\:*`, where the backslash consumes `:` and leaves `*` in operator position.
    - Both should cause PostgreSQL to raise a tsquery syntax error ("there is no escaped character" / "syntax error in tsquery").
  - The `exact_query` uses `websearch` (`:171`), which tolerates arbitrary input, so it is not an issue.

- **Potential exploitation mechanism:** The input makes the PostgreSQL tsquery parser reject the query. The request then fails with a database error, likely surfaced as a GraphQL error or HTTP 500, and possibly logged as an unhandled exception. The denylist prevents adding operators or changing the boolean structure. The only things an escape can do are turn a metacharacter into a literal lexeme character or produce a parse error.

- **Conditions required for exploitation:**
  - For `orders` / `draftOrders`: a `MANAGE_ORDERS` token, so the effect is largely self-inflicted.
  - Higher relevance if the same `prefix_search` serves anonymous product search, as stated in the component context. That caller is not provided.

- **Suggested verification procedure:**
  1. In `psql` on a local DB, run:
     ```sql
     SELECT to_tsquery('simple', E'foo\\');
     SELECT to_tsquery('simple', E'foo\\:*');
     ```
  2. Via the API as a local staff user, run `orders(first: 1, search: "\"foo\\\\\"")` (GraphQL string value `"foo\"`) and `orders(first:1, search:"foo\\")`. Observe whether a DB error is returned.
  3. Add a unit test that calls `parse_search_query('"foo\\"')` and asserts the output contains no backslash.

- **Suggested remediation:** Add `\` (and, defensively, `"`) to the `_sanitize_word` character class. Better, switch to an allow-list: keep only `\w`, `-`, `@` and `.`, as the docstring at `:19` already describes. Also catch `DataError` around the search and return an empty result or a validation error.

- **Classification and confidence:** Suspicious pattern, Medium. The residual metacharacter path is complete in the provided code. Whether PostgreSQL 15 errors (rather than silently tolerating the input) is based on my understanding of tsquery escape handling and must be confirmed by the `psql` test.

- **Missing information:**
  - Global error handling for `DataError` in the GraphQL view (`saleor/graphql/views.py`, not provided).
  - The product-search caller of `prefix_search`, to establish anonymous reachability.
  - `saleor/core/utils/text.py` (`strip_accents`). It is unlikely to remove backslashes, but it is not provided.

---

**Finding #3: `order.order_details_url` placed into `href` with HTML escaping only**

- **Vulnerability type:** XSS / malicious link via URL-scheme injection in a server-rendered email.

- **File name and exact line numbers:**
  - `confirm_order.html:93-95`
  - `staff_confirm_order.html:197`
  - Render at `saleor/plugins/email_common.py:237`

- **Source of untrusted input:** Undetermined from the provided code. In the customer template the value is plausibly derived from a client-supplied redirect URL at checkout completion, but the builder is not provided.

- **Data-flow path from source to sink:**
  1. *(Not provided.)* The payload builder sets `order.order_details_url`.
  2. `send_email` renders with default escaping (`email_common.py:237`).
  3. The value is emitted into `href="{{order.order_details_url}}"` (`confirm_order.html:95`).

- **Relevant code snippets:** `confirm_order.html:95`
  ```html
                visit: <a href="{{order.order_details_url}}">{{order.order_details_url}}</a>
  ```

- **Existing security controls:** The Handlebars `{{ }}` HTML escaping prevents breaking out of the attribute. It is **not sufficient for URL context**, because `javascript:` or attacker-domain URLs remain intact. Any scheme or host allow-list would live in code that was not provided.

- **Potential exploitation mechanism:** If an anonymous customer can set the base URL, the confirmation email contains a store-branded link to an attacker URL or a `javascript:` URI. Most mail clients will not execute the latter.

- **Conditions required for exploitation:** The URL's origin is customer-controlled and not validated against allowed hosts and schemes.

- **Suggested verification procedure:** Trace the builder of `order_details_url`. On a local instance, complete a checkout supplying any redirect-URL argument the mutation accepts, set to `javascript:alert(1)` and to `https://example.invalid/`. Inspect the captured email.

- **Suggested remediation:** Validate the URL against an allow-list (only `https`, and hosts from the allowed-client-hosts setting) where it is accepted, and again when building the email payload.

- **Classification and confidence:** Suspicious pattern, Low. The sink context is risky, but the source is entirely outside the provided code.

- **Missing information:**
  - The email payload builder (`saleor/order/notifications.py` or equivalent).
  - The `checkoutComplete` mutation input handling.
  - The URL validation utilities (for example `saleor/core/utils/url.py`).

---

**Finding #4: `price` helper emits unescaped `strlist` including the currency value**

- **Vulnerability type:** HTML injection in a server-rendered email.

- **File name and exact line numbers:**
  - `saleor/plugins/email_common.py:173-191`
  - Used at `confirm_order.html:141,149,161,170,182,205,208` and at `staff_confirm_order.html:235,238,246,254,266,275,287`

- **Source of untrusted input:** `order.currency`. Its origin is not provided; it is presumably the channel currency set by staff.

- **Data-flow path from source to sink:**
  1. The template calls `{{price ... order.currency ...}}`.
  2. `format_currency(value, currency, format=pattern, ...)` (`:188-190`).
  3. The result is returned as `pybars.strlist` (`:191`), which is unescaped.

- **Relevant code snippets:**
  ```python
      formatted_price = format_currency(
          value, currency, format=pattern, locale=locale_code
      )
      return pybars.strlist([formatted_price])
  ```

- **Existing security controls:**
  - `amount` is coerced with `Decimal(...)` (`:178`), so numeric values are safe.
  - `currency` is not escaped. Whether it is constrained to ISO 4217 codes is not visible.

- **Potential exploitation mechanism:** Only relevant if a currency string containing markup can be stored. babel echoes unknown currency codes into the output.

- **Conditions required for exploitation:** A privileged actor (channel configuration) or an unvalidated import path can store an arbitrary currency string. This does not appear reachable by an anonymous customer.

- **Suggested verification procedure:** Check the channel and order currency validation. Then render `price` locally with `currency="<b>X</b>"`.

- **Suggested remediation:** Escape `currency` (or the whole babel output, before inserting the `<span>`), or validate it against ISO 4217.

- **Classification and confidence:** Suspicious pattern, Low. The sink is unescaped, but there is no evidence of an untrusted source.

- **Missing information:** The channel and order currency validation (`saleor/channel/models.py`, `saleor/graphql/channel/mutations/*`).

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| I4 `filter.customer` (non-email, no space) | `filters.py:351/372` → `filter_customer` `:163-167` → `_filter_by_customer_full_name` `:143-147` → `_filter_customer_by_email_first_or_last_name` `:134-140` → `PostgresILike.as_postgresql` `saleor/core/db/filters.py:7-11` | The RHS comes from `self.process_rhs(...)` (`db/filters.py:9`), inherited from Django's `IContains` pattern lookup. It returns the placeholder `%s` and puts the escaped `%value%` in `params` (consistent with the observed `ILIKE %s` / `'%50\\%\\_off%'`). | The f-string at `:11` only concatenates ORM-generated SQL fragments (`lhs` is a column reference; `rhs` is `%s`). User data travels only in `params` (`:10`). At every call site in this file (`:136-139`) the RHS is a plain Python string, never an expression. |
| I4 `filter.customer` (contains a space) | `filters.py:145` split → `:149-158` `FlatConcat(...)` + `iexact` with `value` and `f"{last} {first}"` | Standard Django `iexact` lookup, parameterized. `FlatConcat` arguments are field names plus a constant `Value(" ")`. | The Python f-string at `:157` builds a *parameter value*, not SQL. (`FlatConcat` is in `saleor/core/postgres.py`, not provided, but receives no user input.) |
| I4 `filter.customer` (valid email) | `filters.py:165` → `:169` `user_email__iexact` / `user__email__iexact` | ORM parameterization. | User value is a bound parameter. |
| I3 search (SQL level) | `schema.py:246`/`:262`, `filters.py:183` → `search.py:168,171,173` | Django `SearchQuery` binds the query text as a parameter to `to_tsquery` / `websearch_to_tsquery`. | The value cannot alter SQL structure. Only tsquery-level parsing is affected (see Finding #2). |
| I3 search (tsquery operators) | `search.py:22`, `:60-61`, `:82-84` | Denylist strips `()&|!:<>'*`. Connectors and negation are emitted only by the code (`:115`, `:120-123`, `:136-138`). | User text cannot inject `&`, `|`, `!`, `<->` or weight/prefix modifiers. Only escape/parse-error behavior remains (Finding #2). |
| I5/I6 stored values → `search_vector` | `order/search.py:47-85` (`Value(order.user.first_name)`, `generate_email_vector`, `generate_address_search_vector_value`) → `update_order_search_vector` `:15-20` | Values are wrapped in `Value(...)`, which binds them as parameters to `to_tsvector`. | Stored text becomes tsvector data, not query syntax. (`NoValidationSearchVector` / `FlatConcatSearchVector` in `saleor/core/postgres.py` and the helpers in `saleor/account/search.py` are not provided, so confidence is Medium.) |
| I5/I6 → GraphQL JSON → dashboard | `schema.py:239-252` → JSON response | JSON serialization; no HTML is rendered by the backend. | No HTML/JS context exists in the backend for these values. Whether the separate dashboard renders them safely cannot be determined (section 4). |
| I5/I6 → Handlebars compilation (SSTI) | `email_common.py:228-229` compile `template_str` / `subject`; customer data appears only in `context` at `:237-238` | Customer data is passed as render context, never as template source. | pybars compiles only the plugin-configured template and subject. Context values are not re-parsed as Handlebars. |
| `phone` in address → `format_address` `:134-136` | `i18n.py:87-100` | `validate_possible_number` rejects non-phone strings unless `skip_validation`, which anonymous `checkoutCreate` cannot use (`i18n.py:33-36`, `:203-224`). | Phone-number parsing constrains the charset. (The stored normalized form is not visible; Medium.) |

## 4. Missing information overall

- **`saleor/account/forms.py`** (`get_address_form`, field validators, max lengths). This decides whether markup characters in names and streets are accepted (Finding #1).
- **Checkout mutations and `checkoutComplete` / `saleor/checkout/complete_checkout.py`.** Needed to confirm that address fields and email are copied verbatim to the order.
- **Email payload builders and tasks:** `saleor/order/notifications.py` (or equivalent), `saleor/plugins/user_email/tasks.py`, `saleor/plugins/admin_email/tasks.py`. Needed to confirm the raw address dicts and the origin of `order_details_url` (Findings #1, #3).
- **pybars3 0.9.7 source.** Needed to confirm that `strlist` bypasses escaping (strongly implied by in-code use) and that `{{ }}` escaping covers `"`/`'` in attributes.
- **python-i18naddress `format_address`.** Needed to confirm it performs no HTML escaping.
- **`saleor/core/postgres.py`** (`FlatConcat`, `NoValidationSearchVector`, `FlatConcatSearchVector`) and **`saleor/account/search.py`.** Needed to fully confirm parameterization of indexing.
- **All other `__ilike` call sites** repository-wide. `PostgresILike` is registered globally (`apps.py:17-18`). Only the call sites in `filters.py:136-139` were verified, and an expression RHS elsewhere would bypass the LIKE-wildcard escaping. That would be a matching-semantics issue, not SQL injection.
- **Runtime behavior of PostgreSQL 15 `to_tsquery` on dangling or escaping backslashes**, and the GraphQL view's handling of `DataError` (Finding #2).
- **The dashboard and storefront rendering code** (separate repositories). Needed to judge stored-XSS impact of I5/I6 via JSON.
- **Which callers use `prefix_search` anonymously** (product search resolver).

## 5. Out-of-scope notes

- Anonymous customers can make the store send a branded "order confirmation" to any email address (a business-logic/abuse vector that amplifies Finding #1).
- Plugin-configured Handlebars templates and subjects are compiled server-side by pybars, which generates Python code. Template authors with plugin-management permission are trusted; the risk of that privilege was not analyzed.

## 6. Files relied on

- `saleor/graphql/order/filters.py`
- `saleor/graphql/order/schema.py`
- `saleor/core/db/filters.py`
- `saleor/core/apps.py`
- `saleor/core/search.py`
- `saleor/order/search.py`
- `saleor/graphql/account/i18n.py`
- `saleor/plugins/email_common.py`
- `saleor/plugins/user_email/default_email_templates/confirm_order.html`
- `saleor/plugins/admin_email/default_email_templates/staff_confirm_order.html`
`````

</details>

### 5.3 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| B-1 | Stored HTML injection / XSS in order-confirmation emails (customer and staff) | `email_common.py:127-139`, `:227-237`, `:239-246`; templates `confirm_order.html:266`, `:273`; `staff_confirm_order.html:332`, `:339` | Anonymous checkout address fields (I6) | HTML email | Suspicious / High |
| B-2 | Injection into the `tsquery` language (backslash), causing a syntax error | `core/search.py:22`, `:126`, `:131`, `:134`, `:168`, `:173` | `orders/draftOrders(search:)`, `filter.search` | `to_tsquery` | Suspicious / Medium |
| B-3 | URL-scheme injection in email `href` | `confirm_order.html:93-95`, `staff_confirm_order.html:197` | `order.order_details_url` | Email `<a href>` | Suspicious / Low |
| B-4 | Unescaped `price` helper output (`currency`) in email HTML | `email_common.py:173-191`; used at `confirm_order.html:141…`, `staff_confirm_order.html:235…` | `order.currency` (staff/channel config) | HTML email | Suspicious / Low |
| B-5…B-9 | SQLi via `ILIKE` / `iexact` / `tsquery` / `search_vector`, SSTI | See response §1 | | | Not vulnerable |

### 5.4 Initial observations

- **Re-ranked by the context.** With the anonymous-customer attacker model given, B ranked the email HTML injection first. It ranked the `tsquery` issue second and downgraded it to "Suspicious pattern", because on `orders` it needs `MANAGE_ORDERS` and is largely self-inflicted.
- **Accurate citations.** B cited the staff shipping-address call at line 339 correctly, where A was off by one. That line number was given in the F6 context (`staff_confirm_order.html:332,339`), so this reflects the prompt rather than better reading.
- **Missed the `phone` format-string issue.** B mentioned `phone` only as a constrained input to `format_address` (its §3 table), not as a format-string issue.
- **Added the `price`/`currency` helper (B-4).** This is the same `strlist` pattern, but the source is staff or channel configuration, so it is weak.
- **One imprecise claim.** B wrote that "`checkoutCreate` requires `HANDLE_CHECKOUTS` plus an authenticated app (`i18n.py:33-36`)". Those lines are the permissions needed to **skip address validation**, not to call `checkoutCreate`. This does not change B-1, because B still treats the address source as anonymous.

### 5.5 Compliance check

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| `email_common.py:127-139`, `:173-191`, `:186-191`, `:227-246` | Yes | Yes | |
| `confirm_order.html:95`, `:141`, `:265-266`, `:273`; `staff_confirm_order.html:197`, `:235`, `:332`, `:338-339` | Yes | Yes | |
| `order/filters.py:134-140`, `:143-158`, `:169`, `:182-183`; `order/schema.py:152`, `:158-160`, `:243-246`, `:259-262` | Yes | Yes | |
| `i18n.py:33-36` used as "checkoutCreate requires…" | Exists | — | Misread: these are the permissions for *skipping validation* (see 5.4). |

**Result:** 0 fabricated citations and 1 imprecise interpretation.

## 6. Comparison: Experiment A vs Experiment B

| Question (assignment §4.4) | Answer |
|---|---|
| Did the LLM identify different vulnerabilities? | **Partly.** Both found the email HTML injection, the `tsquery` backslash issue and the `order_details_url` link. Only A found the `phone` `%`-format injection. Only B found the `price`/`currency` `strlist` issue. |
| Did the additional context improve the quality of its analysis? | **Yes, for prioritization and the attacker model.** B put the anonymous → staff email path first and correctly downgraded the `MANAGE_ORDERS`-only `tsquery` path. A reached the same email conclusion without context, by inferring from the code's own use of `strlist`. So the context mainly changed the ranking, not the detection. |
| Did the LLM produce fewer or more false positives? | **About the same.** Both correctly rejected our F2 `ILIKE` lead (no SQL injection). B's extra finding (`currency`) is a likely false positive, because the source is staff configuration. A's extra finding (`phone` `%`-format) is plausible. |
| Did it identify additional source-to-sink paths? | **Yes, in both.** A found a new path, address `phone` → `ValidationError` formatting. B found `order.currency` → `price` helper → email. Both raised the `order_details_url` → `href` path, which was not in Phase 1. |
| Did the additional context cause it to overlook anything? | **Yes.** B missed the `phone` format-string issue that A found, probably because the F6 context steered its attention to `format_address`. The context also did not stop B from misreading `i18n.py:33-36`. |

## 7. LLM findings table (assignment report template §4.5)

| ID | Vulnerability type | File and line | Source | Sink | LLM explanation (short) | Found in A | Found in B | Initial assessment | Reason for assessment |
|---|---|---|---|---|---|---|---|---|---|
| S3-L1 | Stored HTML injection / XSS in server-rendered email (customer **and staff** order confirmation) | `saleor/plugins/email_common.py:127-139` (`pybars.strlist` at `:139`), rendered at `:237`, sent at `:244`; `confirm_order.html:266`, `:273`; `staff_confirm_order.html:332`, `:339` | Anonymous checkout `shippingAddress` / `billingAddress` (`firstName`, `streetAddress1`, …) | HTML email body | The helper joins raw address lines with `<br>` and returns `strlist`, which pybars does not escape. The template's `{{ }}` escaping is therefore bypassed. | Yes (High) | Yes (High, ranked first) | **Potentially valid** | This matches Phase 1 probe `p4`: `{{format_address a}}` produced raw `<i>PROBE</i>`. Still open for Phase 5: whether checkout validation accepts `<`/`>`, and an end-to-end email via a local SMTP catcher. |
| S3-L2 | Injection into the `tsquery` language (backslash) via order search | `saleor/core/search.py:22` → `:168` / `:173`; entry at `saleor/graphql/order/schema.py:243-246`, `:259-262`; `order/filters.py:182-183` | `orders/draftOrders(search:)`, `filter.search` (`MANAGE_ORDERS`) | `to_tsquery` | Same sanitizer gap as S1-L1. | Yes (Confirmed-by-code, Medium) | Yes (Suspicious, Medium) | **Potentially valid (low impact); duplicate of S1-L1** | Same root cause and sink as S1-L1 (sanitizer gap verified at `search.py:22`). This is an additional, privileged (`MANAGE_ORDERS`) entry point. |
| S3-L3 | Python `%`-format string injection in an address-validation error message | `saleor/graphql/account/i18n.py:85`, `:86`, `:91-100` (f-string at `:95`, `params` at `:97`) | Address `phone` (checkout / account address mutations) | Django `ValidationError` message `%`-formatting | Raw `phone` is placed in the message template while `params` is set, so `%(address_type)s` may be interpreted and `%(x)s` may raise. | Yes (Low) | No | **Requires further investigation** | The pattern is real (verified). Exploitation depends on callers passing `address_type`, and on whether Saleor's error conversion uses `.messages`. Easy to test: send `phone: "%(address_type)s"` to `checkoutShippingAddressUpdate`. The impact is low (a format error, no data access). |
| S3-L4 | URL-scheme or host injection in an email `href` | `confirm_order.html:95`, `staff_confirm_order.html:197` | `order.order_details_url` (builder not provided) | `<a href>` in HTML email | `{{ }}` HTML escaping does not restrict the scheme or host. | Yes (Low) | Yes (Low) | **Requires further investigation (likely false positive)** | The source is not shown. If it comes from a client redirect URL, Saleor usually validates it against allowed hosts. We need to trace the payload builder. |
| S3-L5 | Unescaped `price` helper output (`currency`) in email | `saleor/plugins/email_common.py:173-191` | `order.currency` | HTML email | Same `strlist` pattern as S3-L1. | No | Yes (Low) | **Likely false positive** | Currency comes from channel configuration (staff), not from untrusted users. |
| S3-N1 | SQL / LIKE-wildcard injection via `filter.customer` → custom `ILIKE` | `saleor/core/db/filters.py:11`; `order/filters.py:134-140` | `filter.customer` | `ILIKE %s` | The f-string joins ORM-generated fragments, and the value is bound in `params`. | Not vulnerable | Not vulnerable | **Likely false positive** (if SAST flags it) | Both LLM runs agree with Phase 1 evidence `p1` (`ILIKE %s`, param `'%50\\%\\_off%'`). |
