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