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