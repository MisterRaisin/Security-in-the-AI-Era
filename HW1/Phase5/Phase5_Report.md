# Phase 5: Independent Verification and Technical Analysis

**Application:** Saleor 3.23.50, commit `441357f16b…`, local Docker instance only, with the dashboard `saleor-dashboard` 3.23.46 at `http://localhost:9000/dashboard/`. All paths are relative to `saleor/`.

**Scope.** This table covers every unique finding from the three approaches: the 13 LLM findings (Phase 2), the Bandit result SA1 (Phase 3) and the DAST findings D1–D9 (Phase 4, scanners and manual tests). Merged, they give the 16 unique issues F1–F16 used in the final report (mapping in the summary table).
- **Detailed write-ups:** the nine LLM findings that both Phase 2 experiments reported have a full section below.
- **Shorter entries:** the remaining findings are covered in "Other findings" at the end.
- **Merged findings:** the manual DAST findings D4, D5, D6, D7, D8 and D9 are the same issues as L1, L7, L8, L11, L9 and L2, so those issues were reported by both the LLM and DAST.
- **Scanner coverage:** neither Bandit nor the automated ZAP and sqlmap scans reported any of the LLM findings.

**Method.**
- Each finding was traced in the code: source, data flow, sink and controls.
- Each of the nine main findings was also tested on the local instance in Phase 4. The scripts are in `../Phase4/scripts/`, and the evidence is in `../Phase4/manual/` and `../Phase4/evidence/`.
- A stored XSS finding counts as confirmed only when the payload executes in a browser. Phase 4 test M11 opened each stored item in the dashboard (3.23.46) as the superuser and watched the DOM and console. No stored payload executed, and the reason is visible in each case: React writes the value as text or as a DOM property. These candidates are therefore classified from that evidence, not from a failure to reproduce.
- Each finding names its attacker and the permission required. Only product search and checkout are open to anonymous users.

## Summary

| ID | Final ID | Vulnerability type | Attacker (permission) | Reported by | Verification | Final classification |
|---|---|---|---|---|---|---|
| L1 | F1 | Injection into the `tsquery` language (product/order search) | Anonymous (product search); staff `MANAGE_ORDERS` (order search) | LLM and DAST (D4) | Code + Phase 1 `p2` + M03: DB `syntax error in tsquery` reproduced | Confirmed (low impact) |
| L2 | F3 | Stored XSS (downstream): unsanitized in-memory page `content` | Staff `MANAGE_PAGES` | LLM and DAST (D9) | Code + M05: raw in the response only; DB/re-query clean | Unconfirmed (self-XSS / webhook-consumer dependent) |
| L3 | F7 | Stored XSS: attribute-context mismatch in EditorJS fields | Staff `MANAGE_PAGES` / `MANAGE_PRODUCTS` | LLM | Code + M06/M11: stored raw, not executed in the dashboard | False positive (in the dashboard) |
| L4 | F8 | Stored XSS: EditorJS URL host not encoded | Staff `MANAGE_PAGES` / `MANAGE_PRODUCTS` | LLM | Code + M07/M11c: `"`→`&quot;` in `src`, no breakout | False positive (in the dashboard) |
| L6 | F10 | Sanitizer bypass on `bulk_update` | Staff `MANAGE_PRODUCTS` | LLM | Code + M08: sanitizer runs on the update path too | False positive |
| L7 | F2 | HTML injection / XSS in order-confirmation email | Anonymous (checkout) | LLM and DAST (D5) | Code + Phase 1 `p4` + M12: unescaped in customer and staff email | Confirmed (HTML injection) |
| L9 | F6 | URL injection in the email `href` (`order_details_url`) | Anonymous (checkout) | LLM and DAST (D8) | Code + M13 + M13b: foreign host blocked; scheme unchecked; `javascript:` link reaches both order emails | Unconfirmed (low) |
| L11 | F4 | Off-storage / scheme URL stored as the file attribute URL | Staff `MANAGE_PRODUCTS` | LLM and DAST (D7) | Code + M09/M11: off-storage URL returned verbatim; dashboard shows label only | False positive (no XSS; external link only) |
| L12 | F9 | Stored XSS via `plainText` attribute values | Staff `MANAGE_PRODUCTS` | LLM | Code + M10/M11: literal text in the dashboard input | False positive |
| L5, L8, L10, L13, SA1, D1–D3 | F14, F5, F15, F16, F11, F12–F13 | see "Other findings" below | | | |

---

## Findings settled mainly by code review

### L6: Sanitizer bypass on `bulk_update`
- **Reported by:** LLM. **Final ID:** F10. **Type:** stored XSS (sanitizer bypass).
- **File and line:** `core/db/fields.py:25-31` (`SanitizedJSONField.get_db_prep_save`, `Expression` short-circuit at `:27-28`); `attribute/models/base.py:331-333`, `:372-375` (`bulk_update`).
- **Source:** `productUpdate(input:{attributes:[{id, richText}]})` on an existing value, which takes the update branch. `MANAGE_PRODUCTS` is required.
- **Sink:** the stored `attribute_attributevalue.rich_text` column.
- **Data flow:** `RichTextAttributeHandler.pre_save_value` (`graphql/attribute/utils/type_handlers.py:688-697`) → `AttributeValue.objects.bulk_update_or_create` (`graphql/attribute/utils/attribute_assignment.py:570`) → `setattr(record, "rich_text", raw)` → `QuerySet.bulk_update`.
- **Existing controls / analysis:**
  - Django 5.2.19 wraps each value as `Value(attr, output_field=field)` inside `Case`/`When` (`django/db/models/query.py:913-917`).
  - The update query resolves that expression with `for_save=True` (`sql/subqueries.py:120`).
  - Django passes `for_save` through `When` and down to every source expression (`expressions.py:300` in `BaseExpression.resolve_expression`; `When.resolve_expression` `:1609-1611`; `Value.resolve_expression` stores it at `:1184-1187`).
  - So `Value.as_sql` calls `output_field.get_db_prep_save(...)` (`expressions.py:1170-1171`), which is the sanitizer.
  - The `Expression` short-circuit applies only when the *field value itself* is an expression. Here the value is the raw dict inside `Value`.
- **Verification procedure:** code trace of the Django 5.2.19 source above, confirmed live.
- **Evidence:** the code trace above, plus **Phase 4 test M08**: a `richText` attribute was updated via the create path and then the `bulk_update` path with an `onclick` marker; the `attribute_attributevalue.rich_text` DB row contains **no `onclick` on either path** (`../Phase4/manual/M05_10_stored_content_summary.md`), i.e. the sanitizer runs on `bulk_update` as well.
- **Classification: False positive.** The sanitizer runs on the update path.
- **Impact:** none.

### L9: URL injection in the email `href` (`order_details_url`)
- **Reported by:** LLM and DAST (D8). **Final ID:** F6. **Type:** URL injection / XSS in an email `href`.
- **File and line:** `plugins/user_email/default_email_templates/confirm_order.html:95`, `plugins/admin_email/default_email_templates/staff_confirm_order.html:197` (sink: `<a href="{{order.order_details_url}}">`); `order/notifications.py:320-322`, `:403-405`; `core/utils/url.py:34-41` (`prepare_url`).
- **Attacker:** an anonymous customer.
- **Source:** `checkoutComplete(redirectUrl:)`, which is anonymous. The value is stored on the checkout only after `validate_storefront_url` (`checkout/complete_checkout.py:935-945`). It is the only writer of `checkout.redirect_url`, and draft orders validate the same way (`graphql/order/mutations/draft_order_cleaner.py:19`).
- **Data flow:** `redirectUrl` → `checkout.redirect_url` → `send_order_confirmation(order_info, checkout.redirect_url, …)` (`checkout/complete_checkout.py:912`) → `prepare_order_details_url` → `order_details_url` in both the customer and the staff payload.
- **Existing controls:**
  - `validate_storefront_url` (`core/utils/url.py:11-31`) requires a host component, and that host must be in `ALLOWED_CLIENT_HOSTS`. This **rules out the attacker-chosen domain** the LLM described.
  - It does **not** check the scheme, so a non-http scheme with an allowed host passes the check.
  - `{{ }}` escaping prevents breaking out of the attribute.
- **Verification procedure / evidence:** code review of the validator and its callers (above), plus **Phase 4 test M13**: `validate_storefront_url` rejects `http://evil.example.com/x` and `//evil.example.com/x` (host not allowed) but **accepts** `javascript://localhost/%0aconsole.log(1)` (host allowed, scheme unchecked). See `../Phase4/manual/M13_url_validation_summary.md`.
- **Classification: Unconfirmed (low).** The phishing-host variant is prevented. A non-http scheme with an allowed host is accepted and reaches both the customer and the staff email, but mail clients typically refuse such links.
- **Impact if exploitable:** a link with a non-http scheme in a store-branded email; script execution depends on the mail client.
- **Remediation:** in `validate_storefront_url`, also require `scheme in {"http", "https"}`.

---

## Findings verified by code review and a controlled test


### L1: Injection into the PostgreSQL `tsquery` language
- **Reported by:** LLM and DAST (D4). **Final ID:** F1. **Type:** injection (non-SQL interpreter: `tsquery`).
- **File and line:**
  - Sanitizer: `core/search.py:22` (`_sanitize_word`).
  - Query assembly: `:126`, `:131`, `:134-138`.
  - Sink: `:168` (`SearchQuery(..., search_type="raw")`), evaluated at `:173`.
- **Source:**
  - Anonymous: `products(search:)` (`graphql/product/schema.py:515` → `:531`), `productVariants(search:)` (`:622` → `:633`), `products(filter:{search})` (`graphql/product/filters/product.py:143` → `product_helpers.py:342-343`).
  - Staff (`MANAGE_ORDERS`): `orders/draftOrders(search:)` (`graphql/order/schema.py:243-246`, `:259-262`).
- **Data flow:** `strip_accents` (`core/utils/text.py:4-7`; NFKD plus removal of combining marks, which **keeps `\`**) → `_tokenize` → `_sanitize_word` → string assembly → `to_tsquery('simple', <bound param>)`.
- **Existing controls:**
  - The value is a bound SQL parameter, so **SQL injection is not possible** (Phase 1 `p1`).
  - The deny-list removes `()&|!:<>'*` but not `\`, which is the `tsquery` escape character. This control is insufficient for the `tsquery` context.
- **Evidence:** Phase 1 `p2` shows that user input changes the operator structure. The input `a\` becomes `a\:*`, which PostgreSQL evaluates as `'a'`: the prefix operator `:*` is neutralized and no error is raised.
- **Verification procedure (error variant):** inputs where `\` precedes a closing parenthesis or ends a quoted phrase, which the LLMs predict raise a syntax error. Use the procedure in `Phase2/S1_product_search/results.md` (Experiment B response, "Suggested verification procedure": unit, `psql` and API levels).
  - A database error at evaluation time would reach `format_error` (`graphql/utils/__init__.py:280`, `:303-318`). With `DEBUG=False` it returns "Internal Server Error"; with DEBUG on it also shows the message and a stack trace.
- **Phase 4 result (M03):** the error variant was reproduced.
  - `products(search: "apple juice\")` returns a PostgreSQL `ProgrammingError` in the GraphQL `errors` array: *"syntax error in tsquery: `(apple <-> juice\)`"*.
  - `products(search: "juice\")` returns *"there is no escaped character"*.
  - The change in query structure is also visible without an error: `jui` matches 4 products, but `jui\` matches 0, because the backslash escapes the `:` of the `:*` prefix operator.
  - See `../Phase4/manual/M01_04_api_injection.log` and `M01_04_api_injection_summary.md`.
- **Classification: Confirmed (low impact).** User input alters the structure of an interpreted query and can raise a database error. There is no data access and no SQL injection (sqlmap: not injectable; M02: `%`,`_`,`;--`,quotes are inert or change only full-text semantics).
- **Impact:** changed search semantics plus a per-request `tsquery` syntax error (information disclosure of the error/stack trace when `DEBUG=True`).
- **Remediation:** use an allow-list in `_sanitize_word` (`[^\w@.\-]` → space, as its own docstring describes), or emit each operand as a quoted `tsquery` literal.

### L2: Stored XSS (downstream) via the unsanitized in-memory page `content`
- **Reported by:** LLM and DAST (D9). **Final ID:** F3. **Type:** stored XSS (downstream).
- **File and line:** `core/db/fields.py:25-31`; `graphql/page/mutations/page_create.py:137-140` (event), `:143-146` (response); `webhook/payloads.py:1001-1016` (`generate_page_payload` serializes `content`); `plugins/webhook/plugin.py:2205-2218`.
- **Source:** `pageCreate(input:{content})`, which requires `MANAGE_PAGES`.
- **Sink:** the `PAGE_CREATED` webhook payload and the `pageCreate` response.
- **Existing controls:** `SanitizedJSONField` sanitizes only the value written to the database.
- **Data flow:** the mutation sets the raw dict on the instance → `save()`. `get_db_prep_save` sanitizes only the SQL parameter and never writes the cleaned value back. The same instance then goes to `page_created` (legacy webhook payload built from it) and to the response (`Page.content` uses the default resolver). `ProductCreate` re-fetches the product before emitting its event (`product_create.py:191`); `PageCreate` does not.
- **Verification procedure:**
  1. Run `pageCreate` with a paragraph containing a harmless marker, for example `<b onclick="x">probe</b>`, and select `page { content }`.
  2. Query `page(id:) { content }` again.
  3. Optionally, register a local App with a `PAGE_CREATED` webhook pointing at a local listener and compare its payload.
  - The sanitizer gap is shown if `onclick` appears in the response or webhook but not in the fresh query.
  - It counts as confirmed XSS only if it executes in a browser. In the dashboard the unsanitized response reaches at most the creator (self-XSS); the webhook path needs a consumer we do not run.
- **Phase 4 result (M05):** `pageCreate` with `<b onclick="…">` returns the `onclick` **in the mutation response**, while an immediate `page(id:){content}` re-query and the `page_page.content` DB row are **both clean** (`../Phase4/manual/M05_10_stored_content_summary.md`). This proves the sanitizer runs only on the DB copy and the raw instance is returned/emitted, as the finding describes.
- **Classification:** **Unconfirmed.** The gap is real, but on the response path it is self-XSS for the creator (the dashboard did not execute it, M11), and the webhook-consumer path needs a consumer we do not run.
- **Impact if confirmed:** webhook consumers that trust Saleor-sanitized content receive unsanitized HTML. On its own, the response path is self-XSS.
- **Remediation:** sanitize in `clean_input`, or re-fetch the instance before emitting the event and building the response.

### L3: Stored XSS via an attribute-context mismatch in EditorJS fields
- **Reported by:** LLM. **Final ID:** F7. **Type:** stored XSS (attribute-context mismatch).
- **File and line:** `core/editorjs/cleaners.py:102-113` (`_clean_text`); `core/editorjs/models.py:81-82`, `:98-99`, `:115-116`, `:133`, `:296`.
- **Source:** EditorJS JSON in `pageCreate(input:{content})`, product/category/collection `description`, and `richText` attribute values.
- **Attacker:** a staff user or app with `MANAGE_PAGES` (pages) or `MANAGE_PRODUCTS` (products, categories, collections, attributes). The victim is a higher-privileged staff user who opens the item in the dashboard.
- **Sink:** the dashboard's EditorJS editor (in our environment), or a storefront renderer (outside it), if it places these fields in an HTML attribute.
- **Data flow:** EditorJS JSON → `SanitizedJSONField.get_db_prep_save` → pydantic models with `Text` fields → `_clean_text` (nh3) → stored → returned as JSON.
- **Existing controls / analysis:**
  - `alignment`, `align`, `service`, `caption` and block `id` are typed `Text`, so they go through nh3 HTML-content sanitization. That is correct for element content but leaves `"` and `'` in place, and there is no value allow-list (for example `left|center|right`).
  - The backend never renders EditorJS. It is only returned as JSON (see L12).
  - Exploitation needs a renderer that places these values in an HTML attribute without encoding. The dashboard is in our environment and is tested below; storefronts are not.
- **Verification procedure:**
  - Code review; nh3 0.3.2 in the API container returns `a" onmouseover='x' <b>t</b>` unchanged for that input.
  - Dashboard test (run in Phase 4 as M11):
    1. With `pageCreate` (or `productUpdate`), store blocks where `alignment`, `caption`, `service` and the block `id` each hold a quote-breaking marker, for example `x" onmouseover="console.log('L3')`.
    2. As the superuser, open the page or product in the dashboard and inspect the editor DOM and the browser console.
    3. Confirmed only if the marker creates an attribute that runs. An encoded value, or a field the dashboard does not render, stays unconfirmed.
- **Phase 4 result (M06 + M11):** the quote characters are **stored raw** in `alignment`, `caption`, `service` and the block `id` (M06), confirming the backend weakness. But in the dashboard (M11) the EditorJS read renderer applies `alignment` through its own block tune and shows the other fields as text; **no attribute breakout node was created and no handler fired** (`../Phase4/manual/M11_dashboard_summary.md`, screenshot `m11b_page_showall.png`).
- **Classification:** **False positive in the dashboard.** The storage-level weakness is real (no value allow-list), but the only in-environment renderer does not place these values into an HTML attribute, so there is no execution. We classify it as a false positive rather than unconfirmed because the test explains why it does not execute (no HTML attribute sink), instead of simply failing to reproduce it. A different storefront renderer could still be at risk, but none exists in this environment.
- **Impact if confirmed on another renderer:** script runs in a higher-privileged staff user's session (privilege escalation from `MANAGE_PAGES` / `MANAGE_PRODUCTS`).
- **Remediation:** constrain these fields with `Literal[...]` or regex validators in `models.py`.

### L4: Stored XSS, EditorJS URL host not encoded
- **Reported by:** LLM. **Final ID:** F8. **Type:** stored XSS via URL fields.
- **File and line:** `core/editorjs/cleaners.py:28-45` (`_clean_url_value`, returns `parse_url(...).url` for http/https at `:44-45`); URL fields at `core/editorjs/models.py:130-131` (embed `embed`, `source`), `:142` (`file.url`), `:169`, `:437` (image `url`).
- **Source:** EditorJS JSON in `pageCreate(input:{content})` (and other EditorJS fields).
- **Attacker:** a staff user or app with `MANAGE_PAGES` or `MANAGE_PRODUCTS`. The victim is a higher-privileged staff user who opens the item in the dashboard.
- **Sink:** the dashboard (in our environment) or a storefront (outside it), where an image or embed block places the URL in `src`/`href`.
- **Data flow:** EditorJS JSON → pydantic `URL` fields → `_clean_url_value` → stored → returned as JSON.
- **Existing controls (urllib3 2.8.0 source):**
  - The host is rejected only for control characters and spaces (`_HOST_INVALID_CHAR_RE = [\x00-\x20\x7f]`).
  - ASCII hosts are only lower-cased (`_normalize_host`).
  - The path and query are percent-encoded (`_encode_invalid_chars`), but **the host is not**, so `"`, `'`, `<`, `>` and `=` survive in the host.
  - The comment at `cleaners.py:40-43` assumes urllib3 quotes `"`. That holds for the path only.
- **Verification procedure:**
  1. Store an image block whose `file.url` puts a `"` and a benign marker attribute in the host component, via `pageCreate`.
  2. Read `content` back and check whether the `"` is stored unencoded.
  3. As the superuser, open the page in the dashboard and inspect the rendered `src`/`href`. Confirmed only if the `"` breaks out of the attribute and a marker handler runs.
  - The procedure is in `Phase2/S2_editorjs_content/results.md` (Experiment B, Finding #3).
- **Phase 4 result (M07 + M11c):** the `"` **survives in the URL host** (not in the path, which is percent-encoded), confirming the urllib3 analysis (M07). In the dashboard the image block renders as `<img class="image-tool__image-picture" src="https://&quot;data-p4-host=&quot;p4host/p.png">` — the `"` is a literal character in the `src` property, the element has only `class` and `src`, and **no breakout attribute is created** (`../Phase4/manual/M11c_l4_img.txt`).
- **Classification:** **False positive in the dashboard.** The backend control is insufficient by code, but the dashboard sets the URL via a DOM property, so the embedded quote cannot break out. As with L3, the test shows why it is not exploitable here. A storefront that builds the tag as an HTML string could still be at risk, but none exists in this environment.
- **Impact if confirmed on another renderer:** attribute injection in a higher-privileged staff user's session, or in a storefront that renders the URL.
- **Remediation:** validate the host strictly (IDNA/LDH, IPv4 or IPv6) or reject `"'<>` anywhere in the URL.

### L7: HTML injection / XSS in order-confirmation emails
- **Reported by:** LLM and DAST (D5). **Final ID:** F2. **Type:** stored HTML injection / XSS (email).
- **File and line:**
  - Helper: `plugins/email_common.py:127-139` (`format_address`, returns `pybars.strlist`, `:139`).
  - Render: `:227-237`. Send: `:239-246`.
  - Templates: `user_email/default_email_templates/confirm_order.html:266`, `:273` (customer); `admin_email/default_email_templates/staff_confirm_order.html:332`, `:339` (staff).
- **Sink:** `{{format_address order.billing_address}}` / `{{format_address order.shipping_address}}` in the HTML email body.
- **Source:** anonymous checkout `shippingAddress` / `billingAddress` (`firstName`, `streetAddress1`, …).
- **Attacker:** an anonymous customer. The victims are the staff who receive the order notification and any address the customer enters.
- **Data flow:** `I18nMixin.validate_address` (`graphql/account/i18n.py:157`) → `get_address_form` → `AddressForm` (`account/i18n.py:72`) → `validate_address` (`:196-218`) → `Address` → the order → `send_order_confirmation` (`order/notifications.py:411`) → `get_default_order_payload` → Celery email tasks → `send_email` → `{{format_address …}}`.
- **Existing controls:**
  - The address fields are plain `CharField(max_length=256)` (`account/models.py:64-67`).
  - `AddressForm` adds no character validators. `i18naddress.normalize_address` checks only country-specific required fields and formats, so **`<` and `>` are accepted**.
  - Handlebars `{{ }}` escaping is bypassed, because the helper returns `strlist`. Phase 1 `p4` shows `{{format_address a}}` emitting raw `<i>PROBE</i>`, while `{{a.first_name}}` is escaped.
- **Verification procedure (end to end):**
  1. Enable the User Emails and Admin Emails plugins.
  2. Point their SMTP settings at a local mail catcher.
  3. Complete a guest checkout whose `firstName` contains a harmless marker, for example `<b>probe</b>`.
  4. Open the raw HTML of both emails. The finding is confirmed if the marker is unescaped.
  - See `Phase2/S3_orders_checkout_email/results.md` (Experiment B, Finding #1).
- **Phase 4 result (M12 and M12b), end to end:** both email plugins were pointed at a local Mailpit catcher. Two guest checkouts were then run.
  - **Order #21 (M12):** `shippingAddress.firstName = <b data-p4=1>P4-INJECT</b>`. The customer email contains `<td class="address" …><b data-p4=1>P4-INJECT</b> Probe<br>1 Main St…` unescaped. No staff email was sent yet, because the staff notification recipient was not linked to an active staff user.
  - **Order #22 (M12b):** after linking the recipient to the admin user, a second checkout used `<b data-p4s=1>P4-STAFF</b>`. The staff email contains the marker unescaped at the same place.
  - In both emails, the fields around the marker that use normal `{{ }}` escaping are escaped correctly.
  - Raw emails: `../Phase4/manual/email_order21_customer_body.html` and `email_order22_staff_body.html`. Staff run log: `M12b_staff_email.log`.
- **Classification: Confirmed** (HTML injection). An anonymous customer injects attacker-controlled HTML into an email the store sends to staff and to any address the customer enters. The injection is proven; full scripting depends on the mail client, so the severity is HTML/content injection (phishing, tracking pixels, malformed links) rather than guaranteed JS execution.
- **Impact:** an anonymous customer can inject HTML, such as links or images, into an email the store sends to staff and to any address the customer chooses. It has the highest impact of the findings in this report.
- **Remediation:** `html.escape` each address line before joining with `<br>`.

### L11: Off-storage or scheme URL stored as the file attribute URL
- **Reported by:** LLM and DAST (D7). **Final ID:** F4. **Type:** stored XSS / off-storage link via the file URL.
- **File and line:**
  - Check: `graphql/attribute/utils/type_handlers.py:506-513` (`startswith` check, then `re.sub` of the root).
  - Store: `:527-533`.
  - Resolve: `graphql/core/types/common.py:1001-1007` (`File.resolve_url`), reached from `AttributeValue.resolve_file` (`graphql/attribute/types.py:217-223`).
- **Source:** `productUpdate(input:{attributes:[{id, file}]})`, which requires `MANAGE_PRODUCTS` and a FILE-type attribute.
- **Attacker:** a staff user or app with `MANAGE_PRODUCTS`. The victim is a staff user who follows the file link in the dashboard, or a storefront customer.
- **Sink:** `AttributeValue.file { url }` returned to API consumers; the dashboard (in our environment) shows it as a file label on the product page.
- **Data flow and controls:**
  - Only the prefix is validated. After the root URL is removed, the remainder is stored as given (`URLField` validators do not run on `bulk_create`).
  - On output, `resolve_url` returns any value that has a host component **verbatim** (`if urlparse(root.url).netloc: return root.url`).
  - Values without a host are passed through `default_storage.url(...)`, which neutralizes a bare `javascript:` remainder.
  - So a remainder with a foreign host, such as `https://other.example/…` or `//other.example/…`, is returned as the product's "file" URL. A non-http scheme with a host component would also be returned unchanged.
- **Verification procedure:**
  1. On a FILE attribute, set `file` to `<storage root>` followed by `https://example.invalid/probe.pdf`.
  2. Query `file { url }` and check whether the off-storage URL is returned.
  3. Repeat with a non-http scheme that has a host component. Open the product in the dashboard as the superuser and inspect the link. It counts as XSS only if a script runs in the dashboard (for example on click); an off-storage `https` link alone is link injection, not XSS.
  - See `Phase2/S4_attribute_values/results.md` (Experiment B, Finding #2).
- **Phase 4 result (M09 + M11):** prefixing the storage root makes the check pass; `re.sub` then strips the root and the remainder is stored and returned **verbatim**. `…/media/https://example.invalid/x.pdf` → returned as `https://example.invalid/x.pdf`; `…/media///example.invalid/x.pdf` → `//example.invalid/x.pdf`. A `javascript:` remainder is **neutralised** (no host → routed through storage, percent-encoded to `…/media/javascript%3Avoid(0)`). In the dashboard the file attribute shows as the label "probe.pdf", not a navigable off-storage link (M11). Evidence: `../Phase4/manual/M09_file_url_summary.md`, screenshot `m11b_product_attributes.png`.
- **Classification:** **False positive.** The reported stored XSS does not happen, and the value is returned as data, not interpreted; an external link set by a `MANAGE_PRODUCTS` user is a validation weakness outside injection and XSS. A `MANAGE_PRODUCTS` user can point a product's "file" URL at an arbitrary external host, but a `javascript:` URL does not survive and the dashboard does not render it as an executing link.
- **Impact:** a product "file" URL can point to an attacker-controlled external host (content spoofing / off-site link), not script execution.
- **Remediation:** replace `re.sub` with `removeprefix`, require a relative storage path (no scheme, no host, no `..`), and build `File.url` only through the storage backend.

### L12: Stored XSS via `plainText` attribute values
- **Reported by:** LLM. **Final ID:** F9. **Type:** stored XSS (consumer-dependent).
- **File and line:** `graphql/attribute/utils/type_handlers.py:665-674` (stored raw); `graphql/attribute/types.py:203`, `:908` (returned).
- **Source:** `productUpdate(input:{attributes:[{id, plainText}]})` and choice values. `MANAGE_PRODUCTS` is required.
- **Attacker:** a staff user or app with `MANAGE_PRODUCTS`. The victim is a higher-privileged staff user who opens the product in the dashboard.
- **Data flow:** `PlainTextAttributeHandler.pre_save_value` stores `plain_text` and `name` unchanged → `AttributeValue` → GraphQL `AttributeValue.name` / `plainText` resolvers → dashboard product page.
- **Existing controls:** JSON encoding of the GraphQL response; `{{ }}` escaping in the email templates; React text escaping in the dashboard (expected).
- **Verification procedure / sink candidates checked (code review):**
  - GraphQL returns these values as JSON strings, so the encoding is correct for that context.
  - The only server-side HTML renderer is the pybars email templates. Attribute values appear in the order payload (`order/notifications.py:111-164`), but **no default template references them**, and **no template uses the unescaped `{{{ }}}` form**. Any use would therefore go through `{{ }}` HTML escaping.
  - EditorJS and plain-text values are never rendered server-side. A template search for `description` and `content` found no variable uses.
  - Dashboard test (run in Phase 4 as M11):
    1. Set a plain-text attribute value to a harmless marker, for example `<img src=x onerror="console.log('L12')">`, with `productUpdate`.
    2. As the superuser, open the product in the dashboard and inspect the attribute field in the DOM and the browser console.
    3. Confirmed only if the marker executes. If it is shown as literal text, the finding is a false positive.
- **Phase 4 result (M10 + M11):** `plainText = <img src=x onerror="console.log('P4-L12')">` is stored raw and returned raw in the JSON response (correct for a JSON API). In the dashboard the value is shown as **literal text inside the attribute's input field**; the `onerror` handler never fires and no `<img>` is created (screenshot `../Phase4/evidence/screenshots/m11b_product_attributes.png`).
- **Classification: False positive.** Storing/returning plain text raw is correct for a JSON API, the backend has no HTML sink for it, and the dashboard (React) renders it as an input value, not HTML.
- **Impact:** none in this environment.

---

## Other findings

These are the findings outside the nine above: LLM findings that only one experiment reported, the Bandit result, and the scanner-only DAST results.

| ID | Source | Type | File / target | Verification | Final classification |
|---|---|---|---|---|---|
| L5 (F14) | LLM (B only) | Stored XSS via EditorJS configuration | `core/cleaners/editorjs.py:46-61` | Code review: the allow-list can only be widened through operator environment variables, which are not attacker input. | False positive |
| L8 (F5) | LLM (A only) and DAST (D6) | `%`-format string in the `phone` validation error | `graphql/account/i18n.py:91-100` (`:95`) | Code + Phase 4 M04: format directives in `phone` are evaluated. `%s` prints the internal params dict (`{'address_type': 'shipping'}`), and `%(x)s` and `%d` raise formatting errors whose text is returned. Only the error message sent back to the same requester changes; no other data is exposed. | Confirmed (low): the input is interpreted by Python `%` formatting, shown by test |
| L10 (F15) | LLM (B only) | HTML injection through the email `price` helper | `plugins/email_common.py:173-191` | Code review: same `strlist` pattern as L7, but the input is `order.currency`, which is staff-configured and not set by the customer. | False positive |
| L13 (F16) | LLM (B only) | Stored XSS through `name` derived from rich text | `graphql/attribute/utils/type_handlers.py:693-696` | Code review: `name` is computed with `editorjs_to_text`, which strips tags. | False positive |
| SA1 (F11) | SAST (Bandit B608) | SQL injection | `discount/models.py:477-480` | Code review (Phase 3 section 5.4): the only interpolated value is `len(rules_to_create)`, always an `int`. | False positive |
| D1 (F12) | DAST (ZAP 40018) | SQL injection | `/graphql/` `seed`, `search` | Phase 4 M01: the query string is ignored on POST; the "difference" came from login throttling and full-text semantics. | False positive |
| D2 (F13) | DAST (ZAP 40012) | Reflected XSS | `/graphql/`, 57 JSON fields | Phase 4: the payload is echoed only inside an `application/json` body, never rendered as HTML. | False positive |
| D3 (F12) | DAST (sqlmap) | SQL injection | 5 search/filter parameters | sqlmap reported all five not injectable; queries use bound parameters (Phase 1 `p1`). | False positive (negative result) |
| D4–D9 | DAST (manual) | | | Same issues as L1, L7, L8, L11, L9 and L2 (merged above). | Duplicate |

