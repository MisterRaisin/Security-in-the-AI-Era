# White-box review: C4 Product attribute values (Saleor 3.23.50 @ `441357f16b`)

**Input naming.** The input this brief calls `fileUrl` is the GraphQL field `file` (`saleor/graphql/attribute/types.py:601`). It is copied into `AttrValuesInput.file_url` at `saleor/graphql/attribute/utils/attribute_assignment.py:187` (`file_url=attr_input.pop("file", None),`). This report uses `file` / `file_url` for it.

**Mutation code not provided.** The `productCreate` / `productUpdate` mutation classes that call `AttributeAssignmentMixin.clean_input` and `.save` are not among the provided files. Every path below therefore starts at the mixin. The assumption that the mutations call `clean_input` before `save` is listed under missing information.

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Stored XSS (consumer-rendered) | `saleor/graphql/attribute/utils/type_handlers.py:670-673` (store); `saleor/graphql/attribute/types.py:198`, `:831` (expose) | `attributes[].plainText`; also `dropdown/swatch/multiselect.value` and legacy `values` | Suspicious pattern | Low |
| 2 | XSS via URL context (`javascript:` / off-storage URL); unanchored, unescaped regex used as a security check | `saleor/graphql/attribute/utils/type_handlers.py:512`, `:528-533` (store); `saleor/graphql/attribute/types.py:218`, `:875-878` (expose) | `attributes[].file` (and `contentType`) | Suspicious pattern | Medium |
| 3 | Stored XSS: rich-text `name` is derived from unsanitized input; sanitization happens only at the DB write | `saleor/graphql/attribute/utils/type_handlers.py:693-696`; `saleor/core/db/fields.py:25-31` | `attributes[].richText` | Suspicious pattern | Low |
| 4 | HTML injection in server-rendered email (pybars escaping bypassed by a helper) | `saleor/plugins/email_common.py:133-139`, `:237`, `:244` | Address fields in the email context; reachability not shown in provided code | Suspicious pattern | Medium |
| 5 | SQL injection via attribute inputs | ORM lookups, e.g. `type_handlers.py:149`, `:207-210`; `saleor/attribute/models/base.py:257` | All C4 inputs | Not vulnerable | High |
| 6 | Regex injection / ReDoS via `file` | `type_handlers.py:512` | `attributes[].file` | Not vulnerable | High |
| 7 | Server-side template injection (pybars) via attribute data | `saleor/plugins/email_common.py:228-229`, `:237-238` | Any stored attribute data in the email context | Not vulnerable | High |
| 8 | OS command injection | none in provided files | n/a | Not vulnerable | High |

## 2. Findings

### Finding #1: Plain-text (and free-text choice) attribute values are stored raw and returned unencoded to consumers

- **Vulnerability type:** Stored XSS that depends on the consuming application (dashboard or storefront).

- **File name and exact line numbers:**
  - Source: `saleor/graphql/attribute/types.py:618`.
  - Intermediate steps:
    - `saleor/graphql/attribute/utils/attribute_assignment.py:183-189`, `:229-233`, `:71`, `:364-365`, `:417`, `:570`
    - `saleor/graphql/attribute/utils/type_handlers.py:658-663`, `:665-674`, `:131-141`
    - `saleor/attribute/models/base.py:311-372`
  - Sinks:
    - Storage: `saleor/attribute/models/base.py:387`, `:397-400`.
    - Exposure: `saleor/graphql/attribute/types.py:163-165`, `:198`, `:828-831`.

- **Source of untrusted input:** A staff user or App holding `MANAGE_PRODUCTS` (attacker model b), through `productCreate`/`productUpdate(input:{attributes:[{id, plainText}]})`.
  - The same pattern applies to `dropdown.value`, `swatch.value` and `multiselect[].value` (`types.py:548-554`).
  - It also applies to the legacy `values` (`types.py:575-583`). Those values become `AttributeValue.name` at `type_handlers.py:168-170` and `:192-197`, and are checked only for blankness and length (`type_handlers.py:272-281`, `:815-832`).

- **Data-flow path from source to sink:**
  1. `AttributeValueInput.plain_text` is a `graphene.String` (`types.py:618`).
  2. `_prepare_attribute_input_maps` builds `AttrValuesInput(..., **attr_input)` (`attribute_assignment.py:183-189`).
  3. `_validate_and_clean_attributes` selects `HANDLER_MAPPING[PLAIN_TEXT]`, which is `PlainTextAttributeHandler` (`attribute_assignment.py:71`, `:229-233`). `clean_and_validate` only checks for emptiness (`type_handlers.py:658-663`).
  4. `pre_save_values` calls `handler.pre_save_value(instance)` (`attribute_assignment.py:364-365`).
  5. `PlainTextAttributeHandler.pre_save_value` puts the raw string in `plain_text` and `safe_truncate(plain_text, 200)` in `name` (`type_handlers.py:665-674`). It then calls `_update_or_create_value` (`type_handlers.py:131-141`).
  6. `_bulk_create_pre_save_values` calls `AttributeValue.objects.bulk_update_or_create(values)` (`attribute_assignment.py:570`). That method uses `setattr(record, key, value)` (`base.py:327-329`) and `bulk_update`/`bulk_create` (`base.py:353-356`, `:367-370`). No transformation is applied.
  7. On read, the result is returned unchanged:
     - `AttributeValue.plain_text` uses the default resolver (`types.py:163-165`, `:179`).
     - `AttributeValue.name` is returned by `return attr_value.name` (`types.py:198`).
     - `AssignedPlainTextAttribute.value` is returned by `return attribute_values[0].plain_text` (`types.py:831`).
  8. JSON is sent to the dashboard or storefront. Their rendering code is not provided.

- **Relevant code snippets:**

  `saleor/graphql/attribute/utils/type_handlers.py:665-674`
  ```python
      def pre_save_value(self, instance: T_INSTANCE) -> list[tuple]:
          plain_text = self.values_input.plain_text
          if plain_text is None:
              return []

          defaults = {
              "plain_text": plain_text,
              "name": safe_truncate(plain_text, 200),
          }
          return self._update_or_create_value(instance, defaults)
  ```

  `saleor/attribute/models/base.py:397-400`
  ```python
      plain_text = models.TextField(
          blank=True,
          null=True,
      )
  ```

  `saleor/graphql/attribute/types.py:828-831`
  ```python
          def get_plain_text(attribute_values: list[models.AttributeValue]) -> str | None:
              if not attribute_values:
                  return None
              return attribute_values[0].plain_text
  ```

- **Existing security controls:**
  - There is no server-side encoding or sanitization. This is consistent with a headless API that returns *plain text* in JSON: the JSON serializer escapes the value correctly for its JSON context, and HTML encoding is the responsibility of whoever inserts it into HTML.
  - Whether that control exists cannot be determined from this code. It depends on how consumers render the value, for example whether they use React text nodes or `dangerouslySetInnerHTML`/`innerHTML`, and whether they treat `name` as HTML.
  - The `name` field limit of 200/250 characters (`type_handlers.py:672`, `base.py:387`) is a length control, not an encoding control.

- **Potential exploitation mechanism:** A low-privilege product editor stores `<img src=x onerror=...>` as a plain-text value. If any consumer renders `plainText` or `name` as HTML, the script runs in the context of a storefront visitor or another staff member. In the staff case, the dashboard origin holds API tokens.

- **Conditions required for exploitation:**
  - A `MANAGE_PRODUCTS` permission (staff or App).
  - A consumer that renders the value without HTML encoding.
  - For storefront exposure, the attribute must be visible to the viewer (`base.py:101-102`).

- **Suggested verification procedure:**
  1. On a local instance, set a plain-text attribute to the harmless marker `"><b id=probe1>p1</b><img src=x onerror="console.log('probe1')">`.
  2. Query `product { attributes { values { name plainText } } assignedAttributes { ... on AssignedPlainTextAttribute { value } } }`. Confirm the value comes back verbatim, which is expected.
  3. Open the product in the local dashboard and storefront. Check whether the `<b>` element exists in the DOM or `probe1` appears in the console.
  4. Repeat with a `dropdown.value` payload of up to 250 characters.

- **Suggested remediation:**
  - Keep storing plain text raw. Document that `plainText` and `name` are untrusted text.
  - Make sure every consumer renders them as text nodes or encodes them for the target context.
  - Add a CSP on consumer origins.
  - Optionally reject control characters on input.

- **Classification and confidence:** Suspicious pattern, Low confidence. The server-side path from source to unencoded output is complete, but the HTML sink lives in consumer code that is not provided and may encode correctly.

- **Missing information:**
  - Dashboard and storefront rendering code for `AttributeValue.name`, `plainText` and `AssignedPlainTextAttribute.value`.
  - The `productCreate`/`productUpdate` mutation modules.
  - `saleor.core.utils.text.safe_truncate`.
  - `saleor/graphql/attribute/utils/shared.py` (`AttrValuesInput`).

### Finding #2: `file` validation is a non-anchored, unescaped `re.sub` prefix strip with no URL/scheme validation, so arbitrary URLs are stored and returned as `File.url`

- **Vulnerability type:** XSS in a URL context (`javascript:` URI), or an off-storage link or resource (for example `//attacker.host/...`) if consumers render `file.url` in `href`/`src`. Secondary: a regex built from configuration is used as a security boundary.

- **File name and exact line numbers:**
  - Source: `types.py:601`, `:605`.
  - Intermediate steps:
    - `attribute_assignment.py:187`, `:67`, `:229-233`, `:246-247`, `:568`
    - `type_handlers.py:498-513`, `:515-535`
  - Sinks:
    - Storage: `base.py:391-392`.
    - Exposure: `types.py:212-218`, `:872-878`, `:1450-1453`.

- **Source of untrusted input:** A `MANAGE_PRODUCTS` staff user or App, through `attributes[].file` and `attributes[].contentType`.

- **Data-flow path from source to sink:**
  1. `file` is a `graphene.String` (`types.py:601`). It is mapped to `file_url` (`attribute_assignment.py:187`).
  2. `FileAttributeHandler.clean_and_validate` (`type_handlers.py:498-513`) does two things:
     - It checks `file_url.startswith(storage_root_url)` (`:506`).
     - It then runs `re.sub(storage_root_url, "", file_url)` (`:512`), which removes **every** match of the configured root, used as a regex, anywhere in the string. The root is not passed through `re.escape`, and the call has no anchor and no `count=1`.
  3. If the prefix check fails, an error is queued (`:507-509`) and raised later (`attribute_assignment.py:246-247`). So only inputs that start with the root continue, but **everything after the root is accepted as-is**.
  4. `pre_save_value` creates `AttributeValue(file_url=file_url, name=file_url.split("/")[-1], content_type=...)` (`type_handlers.py:527-533`). That object is passed to `bulk_create` (`attribute_assignment.py:568`).
     - `file_url` is a `models.URLField` (`base.py:391`), but no `full_clean()` is called anywhere in the provided path, so the URL validator does not run.
     - `content_type` is stored without validation (`base.py:392`).
  5. On read, `File(url=attr_value.file_url, content_type=attr_value.content_type)` is returned (`types.py:218`, `:875-878`, `:1453`). How `File.url` turns the stored string into the final URL is not provided.

- **Relevant code snippets:**

  `saleor/graphql/attribute/utils/type_handlers.py:506-513`
  ```python
          if file_url and not file_url.startswith(storage_root_url):
              attribute_errors[AttributeInputErrors.INVALID_FILE_URL].append(
                  self.attribute_identifier
              )

          self.values_input.file_url = (
              re.sub(storage_root_url, "", file_url) if file_url is not None else file_url
          )
  ```

  `saleor/graphql/attribute/utils/type_handlers.py:527-533`
  ```python
          name = file_url.split("/")[-1]
          value_obj = AttributeValue(
              attribute=self.attribute,
              file_url=file_url,
              name=name,
              content_type=self.values_input.content_type,
          )
  ```

  `saleor/graphql/attribute/types.py:216-218`
  ```python
          if not attr_value.file_url:
              return None
          return File(url=attr_value.file_url, content_type=attr_value.content_type)
  ```

- **Existing security controls:**
  - The `startswith(storage_root_url)` check (`:506`) is meant to restrict values to the storage location. It is **not sufficient**: after the strip, the stored value is an unconstrained attacker string. Examples, where `ROOT` is the storage root:
    - `ROOT + "javascript:..."` is stored as `javascript:...`.
    - `ROOT + "//attacker.example/x.html"` is stored as `//attacker.example/x.html`.
    - `ROOT + "https://attacker.example/x"` is stored as `https://attacker.example/x`.
  - The unescaped regex also lets `.` in the root match any character and removes repeated occurrences. This is a correctness weakness rather than an attacker-reachable regex injection, because the pattern comes from configuration.
  - `URLField` does not act as a control because no model validation is invoked.
  - Whether the `File.url` resolver re-anchors the value to storage, for example with a string join versus `urljoin`, which passes absolute and scheme URLs through, is unknown.

- **Potential exploitation mechanism:** A product editor stores a file attribute whose resolved URL is `javascript:` or points to an external host. A dashboard or storefront that renders `<a href={file.url}>` or `<img src>` then runs script on click, or links visitors to attacker content that appears to be an "uploaded file". A free-form `contentType` such as `text/html` may also influence how a consumer presents the file.

- **Conditions required for exploitation:**
  - `MANAGE_PRODUCTS`.
  - The `File.url` resolver must not reconstruct a safe storage URL from the value.
  - The consumer must render the URL in `href`/`src` without scheme allow-listing. Some frameworks block `javascript:` hrefs, and that would mitigate the XSS case but not the off-storage case.

- **Suggested verification procedure:**
  1. Read the effective root locally: call `get_default_storage_root_url()` in `manage.py shell`.
  2. Run `productUpdate` with `file` values of:
     - `ROOT + "javascript:console.log('probe2')//a.pdf"`
     - `ROOT + "//example.invalid/probe2.pdf"`
     - `ROOT + "https://example.invalid/probe2.pdf"`
     - `ROOT + "a/" + ROOT + "b.pdf"`, to observe the global strip.
     - Also set `contentType: "text/html"`.
  3. Query `attributes { values { file { url contentType } name } }` and the DB column `attribute_attributevalue.file_url`.
  4. Open the product locally in the dashboard and storefront, and inspect the rendered `href`/`src` without clicking any external target.

- **Suggested remediation:**
  - Replace the `re.sub` call with `file_url.removeprefix(storage_root_url)`, or `file_url[len(storage_root_url):]` after the `startswith` check.
  - Parse the remainder with `urllib.parse.urlsplit`. Require an empty scheme and netloc, no leading `/`, and no `..` segments, and optionally require that the object exists in storage.
  - In the `File` resolver, build the URL only through the storage backend and enforce an `http`/`https` scheme.
  - Validate `contentType` against a MIME-type pattern or allow-list.

- **Classification and confidence:** Suspicious pattern, Medium confidence. The server-side storage of an arbitrary remainder is fully shown, but the final URL construction and the consumer HTML sink are not provided.

- **Missing information:**
  - `saleor.core.utils.url.get_default_storage_root_url`.
  - The `File` GraphQL type and its `url` resolver (imported from `saleor.graphql.core.types`, `types.py:43`).
  - The `get_assigned_attribute_value_if_exists` function in `saleor/graphql/attribute/utils/shared.py`.
  - The `generate_unique_slug` function in `saleor.core.utils`.
  - Consumer rendering of `file.url` and `file.contentType`.

### Finding #3: Rich-text `name` (and in-memory `rich_text`) are derived from unsanitized input; sanitization only happens when Django serializes the field for the DB

- **Vulnerability type:** Stored XSS (consumer-rendered), through the derived `name`. It may also reach any same-request consumer of the in-memory objects.

- **File name and exact line numbers:**
  - Source: `types.py:617`.
  - Intermediate steps:
    - `attribute_assignment.py:70`, `:364-365`, `:570`
    - `type_handlers.py:680-686`, `:688-697`
    - `base.py:327-329`, `:377-382`
  - Sinks:
    - Storage: `base.py:387`, `:396`; `fields.py:25-31`.
    - Exposure: `types.py:160-162`, `:198`, `:774`.

- **Source of untrusted input:** A `MANAGE_PRODUCTS` user or App, through `attributes[].richText` (a `JSONString`).

- **Data-flow path from source to sink:**
  1. The `richText` JSON arrives in `values_input.rich_text`.
  2. `RichTextAttributeHandler.pre_save_value` sets `"rich_text": rich_text` (raw) and `"name": safe_truncate(editorjs_to_text(rich_text), 200)` (`type_handlers.py:693-696`). The `name` is computed from the **raw** input, not the sanitized value.
  3. `bulk_update_or_create` sets these raw values on model instances (`base.py:327-329`, `:377-382`).
  4. Only when Django serializes `rich_text` for the DB does `SanitizedJSONField.get_db_prep_save` apply `clean_editorjs` (`fields.py:25-31`, configured at `base.py:396`). `name` is a plain `CharField` (`base.py:387`) and is stored as produced by `editorjs_to_text`.
  5. On read:
     - `name` is returned by `types.py:198`.
     - `rich_text` is returned by `types.py:160-162` and `:774`, reloaded from the DB and therefore sanitized.
     - The in-memory instances returned by `_bulk_create_pre_save_values` (`attribute_assignment.py:578`) still hold the **unsanitized** `rich_text`.

- **Relevant code snippets:**

  `saleor/graphql/attribute/utils/type_handlers.py:693-696`
  ```python
          defaults = {
              "rich_text": rich_text,
              "name": safe_truncate(editorjs_to_text(rich_text), 200),
          }
  ```

  `saleor/core/db/fields.py:25-31`
  ```python
      def get_db_prep_save(self, value: dict, connection):
          """Sanitize the value for saving using the passed sanitizer."""
          if isinstance(value, Expression):
              return value
          return orjson.dumps(
              self._sanitizer_method(value), option=orjson.OPT_UTC_Z
          ).decode("utf-8")
  ```

- **Existing security controls:**
  - `clean_editorjs` is used as the sanitizer (`base.py:396`). It is described as pydantic validation plus nh3, but its code is not provided, so its sufficiency cannot be judged.
  - Sanitization depends on Django calling `get_db_prep_save` for `bulk_create` and for the `Value` expressions inside `bulk_update`. This is library behaviour and is not visible in the provided code.
  - Note the bypass branch at `fields.py:27-28`: any `Expression` is saved unsanitized. No caller in the provided files passes an expression for `rich_text`.
  - The safety of `name` depends entirely on `editorjs_to_text` (not provided), and on consumers treating `name` as text.

- **Potential exploitation mechanism:**
  - If `editorjs_to_text` passes through block HTML, such as `<b>` or entity-decoded markup, the `name` stores markup that the rich-text sanitizer never touched. Any consumer that renders `AttributeValue.name` as HTML, for example in list or summary views, executes it.
  - Any same-request code that serializes the in-memory value objects would emit unsanitized EditorJS. Examples are the mutation response, if it is built from these instances, or synchronous webhook payloads.

- **Conditions required for exploitation:**
  - `MANAGE_PRODUCTS`.
  - `editorjs_to_text` must preserve markup, or the consumer must HTML-render `name`.
  - For the in-memory variant, some consumer must use the instances before they are reloaded.

- **Suggested verification procedure:**
  1. Locally, send `richText` with a paragraph block whose text is `<b>probe3</b><img src=x onerror=console.log('probe3')>&lt;i&gt;e&lt;/i&gt;`.
  2. Compare:
     - the mutation response,
     - a fresh query of `name` and `richText`,
     - the DB columns `name` and `rich_text`.
  3. Check whether `name` retains tags or decoded entities, and whether the mutation response differs from the fresh query.

- **Suggested remediation:**
  - In `pre_save_value`, call `clean_editorjs(rich_text)` once. Store that sanitized value and derive `name` from it, via `editorjs_to_text(cleaned)`.
  - Make sure `editorjs_to_text` returns tag-free text.
  - Keep consumer-side text rendering for `name`.

- **Classification and confidence:** Suspicious pattern, Low confidence. The ordering issue, with `name` derived before sanitization, is shown in code, but whether it produces dangerous output depends on `editorjs_to_text`, `clean_editorjs` and consumers, none of which are provided.

- **Missing information:**
  - The `saleor.core.editorjs` module (`clean_editorjs`, `editorjs_to_text`).
  - The mutation response and webhook-payload code for product updates.
  - Consumer rendering of `name`.

### Finding #4: `format_address` email helper returns unescaped `pybars.strlist`, joining address lines with `<br>`

- **Vulnerability type:** HTML injection, and potentially XSS in mail clients or webmail previews, in server-rendered email.

- **File name and exact line numbers:**
  - Sink: `saleor/plugins/email_common.py:127-139` (helper), registered at `:230-236`, rendered at `:237`, sent as HTML at `:239-246`.
  - The source is outside the provided files.

- **Source of untrusted input:** Per the reconnaissance, an anonymous customer (attacker model a) controls checkout and order address fields (names, street, city). It is not shown in provided code that these reach `context` or that templates call `format_address`. This flow is outside C4 but uses a provided file.

- **Data-flow path from source to sink:**
  1. Address dicts in the email `context` (payload builder not provided).
  2. A template calls `{{format_address ...}}` (templates not provided).
  3. `format_address` interpolates the `first_name`, `last_name`, `street_address_1` and `street_address_2` values into the address and calls `i18naddress.format_address` (`:128-133`).
  4. `pybars.strlist(["<br>".join(address_lines)])` is returned (`:139`).
  5. The rendered `message` is passed as `html_message=message` (`:237`, `:244`).

- **Relevant code snippets:**

  `saleor/plugins/email_common.py:128-139`
  ```python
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

- **Existing security controls:**
  - None in the helper: no `html.escape` is applied to the lines.
  - In pybars3, `strlist` return values are treated as already-safe and are not HTML-escaped. This is library behaviour and is not visible in the provided code. It means `{{ }}` auto-escaping does not protect this output.
  - The `price` helper (`:173-191`) also returns `strlist`, but its only free-text component is `currency`. The origin and validation of `currency` are not provided.

- **Potential exploitation mechanism:** A checkout address with `firstName` = `<a href="https://example.invalid">Click to confirm</a>` is injected as live HTML into order-confirmation emails. Those go to the customer and, depending on the plugin, possibly to staff notification recipients. Most mail clients do not run scripts, so the realistic impact is phishing links and content spoofing. Script execution would require a permissive client.

- **Conditions required for exploitation:**
  - The address must reach the email context.
  - The template must use `format_address`.
  - Address validation (not provided) must allow `<`/`>` in names or streets.
  - The email plugin must be active.

- **Suggested verification procedure:**
  1. Locally, configure the email plugin to send to MailHog or Django's console backend.
  2. Complete a checkout with the dummy gateway, using `firstName: "<b>probe4</b>"`.
  3. Inspect the raw HTML part: `<b>probe4</b>` means unescaped, `&lt;b&gt;` means escaped.

- **Suggested remediation:** Apply `html.escape` to each element of `address_lines` before joining with `<br>`, and return `pybars.strlist` of the escaped result. Apply the same treatment to `currency` in `price`.

- **Classification and confidence:** Suspicious pattern, Medium confidence. The helper clearly bypasses escaping, but the source-to-helper path (payload builders, templates, address validation) is not in the provided files.

- **Missing information:**
  - The email payload builders.
  - The default Handlebars templates passed to `get_default_email_template`.
  - Address validation for checkouts.
  - The pybars3 escaping internals.
  - Whether staff recipients receive address-bearing emails.

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| `dropdown/swatch/multiselect.value`, legacy `values` | `type_handlers.py:323-324` → `prepare_attribute_values` → `attribute.values.filter(Q(name__in=values) \| Q(slug__in=values))` (`:149`); `get_existing_slugs` `Q(slug__startswith=slugify(unidecode(value)))` (`:207-210`) | Django ORM parameterization; `startswith` escapes `%`/`_` (Django behaviour) | User data only appears as bound values, never as SQL text or field names |
| External references / value IDs | `type_handlers.py:305-307`, `:316-318`, `:332-334`, `:420-423` | ORM `filter(...)` with keyword lookups | Values are bound parameters. IDs pass through `from_global_id_or_error`. |
| All UPDATE_OR_CREATE / GET_OR_CREATE data | `base.py:255-260` `models.Q(**obj)` | Keys are fixed by handlers: `"attribute"`, `"slug"`, `entity_data.value_field` (`type_handlers.py:134-138`, `:645-650`, `:775-782`) | No client-controlled lookup key or expression reaches `Q(**obj)` |
| `file` | `type_handlers.py:512` `re.sub(storage_root_url, "", file_url)` | The pattern comes from `get_default_storage_root_url()` (configuration); user data is only the string being searched | The attacker cannot supply regex syntax, so there is no regex injection or attacker-driven ReDoS. The logic weakness is covered in Finding 2. |
| `numeric` (and legacy NUMERIC `values`) | `type_handlers.py:711-712`, `:727-730`, `:822-825`, `:838-843` → `name` | `float(numeric_val)` must succeed before save | Accepted strings consist of digits, sign, `.`, `e`, `_`, whitespace and `inf`/`nan`, which cannot form HTML/JS markup or SQL |
| `date` / `dateTime` | `type_handlers.py:747-756` `"name": str(value)` | Typed `Date`/`DateTime` scalars (`types.py:622-625`) | `str()` of a date or datetime has a fixed, markup-free format |
| `boolean` | `type_handlers.py:774-780` | `bool(...)`; name is built from `self.attribute.name` | No free text from this input reaches storage |
| Slugs from user values | `type_handlers.py:131-133`, `:165-167`, `:189-191` | `slugify(unidecode(...))` | Output is restricted to `[a-z0-9_-]` |
| Attribute data → email template engine | `email_common.py:227-229` (compiles only `template_str`, `subject`); `:237-238` (context passed as data) | Data and template are kept separate | Stored attribute values are never passed to `compiler.compile`, so there is no SSTI from C4 inputs |
| User strings in `ValidationError` messages | `type_handlers.py:338-339`, `:349`, `:465`, `:469`; `attribute_assignment.py:115`, `:262` | No `params` are passed, so no `%`-formatting; returned in GraphQL JSON errors | No format-string interpretation, and no HTML is rendered by the backend |
| Locale currency pattern | `email_common.py:186` `re.sub("(\xa4+)", ...)` | Constant pattern on a Babel locale pattern | No user input involved |
| Rendered email → text part | `email_common.py:194-207` | `lxml_html.fromstring` used only to extract `text_content()` for the plain-text part | Output is plain text, and the parsed HTML is generated by the server |
| OS command execution | All provided files | n/a | No `subprocess`, `os.system` or similar calls; consistent with the reconnaissance repo-wide search |

## 4. Missing information overall

- **Mutation code:** the `productCreate`/`productUpdate` mutation classes. Needed to confirm that `clean_input` (which raises the queued attribute errors at `attribute_assignment.py:246-247`) always runs before `save`, and how the response is built (in-memory vs. reloaded objects; Finding 3).
- **`saleor.core.editorjs`** (`clean_editorjs`, `editorjs_to_text`): decides Finding 3 and the sufficiency of rich-text sanitization.
- **`saleor.core.utils.url.get_default_storage_root_url` and the `File` type** (`saleor.graphql.core.types`, URL resolver): decide whether Finding 2 yields `javascript:` or off-storage URLs to clients.
- **`saleor.core.utils.text.safe_truncate`** and **`saleor/graphql/attribute/utils/shared.py`** (`AttrValuesInput`, `get_assigned_attribute_value_if_exists`).
- **Email payload builders and default Handlebars templates:** whether attribute values or addresses appear, and whether templates use `{{{ }}}` or `format_address`. These decide Finding 4 and the email exposure of C4 data.
- **pybars3 0.9.7 escaping semantics** for `{{ }}` vs. `strlist`, and **Django internals** for `get_db_prep_save` in `bulk_create`/`bulk_update`. Both are library behaviour that the conclusions rely on.
- **Consumer code** (dashboard, storefronts): how `name`, `plainText`, `file.url` and `contentType` are rendered. This is the deciding factor for Findings 1–3.
- **Checkout address validation**, for Finding 4.

## 5. Out-of-scope notes

- `SelectableAttributeHandler.pre_save_value` resolves values by ID or external reference without filtering by `self.attribute` (`type_handlers.py:305-307`, `:316-318`), so a value from another attribute could be assigned. This is business logic / IDOR.
- `"/n".join(error_messages)` (`type_handlers.py:476`) is probably meant to be `"\n"`. Cosmetic bug.
- `int(pk)` in `MultiSelectableAttributeHandler.pre_save_value` (`type_handlers.py:435`) may raise an unhandled `ValueError` for non-numeric decoded IDs. This is robustness, not interpreter-driven.
- Email templates and subjects are compiled from plugin configuration (`email_common.py:228-229`). The template-author trust boundary (plugin-management permission) was not analyzed.

## 6. Files relied on

- `saleor/graphql/attribute/utils/type_handlers.py`
- `saleor/graphql/attribute/utils/attribute_assignment.py`
- `saleor/attribute/models/base.py`
- `saleor/graphql/attribute/types.py`
- `saleor/core/db/fields.py`
- `saleor/plugins/email_common.py`