# Security Review: Saleor C4, Product Attribute Values (`plainText`, `richText`, `fileUrl`)

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Stored XSS (URL / `href` context) through the stored file URL scheme | `saleor/graphql/attribute/utils/type_handlers.py:511-513` (transform), `saleor/graphql/attribute/types.py:218`, `:875-878`, `:1453` (exposure) | `AttributeValueInput.file` (`types.py:601-604`) | Suspicious pattern | Medium |
| 2 | Stored XSS: the rich-text sanitizer may not run on the update (`bulk_update`) path | `saleor/attribute/models/base.py:327-329`, `:367-370`; `saleor/core/db/fields.py:25-31` | `AttributeValueInput.richText` (`types.py:617`) | Suspicious pattern | Low |
| 3 | Stored XSS: `plainText` (and the `name` derived from it) is stored and returned without HTML encoding | `saleor/graphql/attribute/types.py:163-165`, `:185-198`, `:825-833` | `AttributeValueInput.plainText` (`types.py:618`) | Suspicious pattern | Low |
| 4 | HTML injection into rendered email through the `format_address` helper (outside the C4 data flow) | `saleor/plugins/email_common.py:138-139`, `:237`, `:244` | Address fields in the email context (origin not in the provided files) | Suspicious pattern | Medium |
| 5 | SQL injection in value lookups and slug lookups | `type_handlers.py:149`, `:207-211`, `:305-307`, `:332-334`, `:420-423`; `base.py:252-260` | `values`, `dropdown/swatch/multiselect.value`, `externalReference`, `plainText`/`richText` slugs | Not vulnerable | High |
| 6 | Regex injection in `re.sub` | `type_handlers.py:512` | `file` (as the subject string only) | Not vulnerable | High |
| 7 | OS command injection | none in the provided files | — | Not vulnerable | High |
| 8 | Server-side template injection through attribute values in email | `email_common.py:227-238` | Attribute values, if they are present in the email context | Not vulnerable (as far as the provided code shows) | Medium |

## 2. Findings

### Finding #1: Attacker-controlled scheme or authority survives `fileUrl` validation and is stored as the file URL

- **Vulnerability type:** Stored XSS in a URL/`href` context, for example a `javascript:` URL. A secondary effect is redirection to an external host.
- **File name and exact line numbers:**
  - Source: `saleor/graphql/attribute/types.py:601-604`
  - Mapping: `saleor/graphql/attribute/utils/attribute_assignment.py:183-189`
  - Validation: `saleor/graphql/attribute/utils/type_handlers.py:498-513`
  - Value creation: `type_handlers.py:515-535`
  - Persistence: `attribute_assignment.py:567-568`
  - Model field: `saleor/attribute/models/base.py:391`
  - Exposure: `types.py:212-218`, `:868-880`, `:1450-1453`
- **Source of untrusted input:** The `file` field of `AttributeValueInput`. It is set by any API client that can call `productCreate` or `productUpdate`, typically staff or apps with product permissions.
- **Data-flow path from source to sink:**
  1. `types.py:601`: `file = graphene.String(...)`, a free-form string.
  2. `attribute_assignment.py:131-141`: `clean_input` calls `_prepare_attribute_input_maps`.
  3. `attribute_assignment.py:187`: `file_url=attr_input.pop("file", None)` is placed into `AttrValuesInput`.
  4. `attribute_assignment.py:229-233`: `FileAttributeHandler.clean_and_validate` is called.
  5. `type_handlers.py:506`: the only check is a prefix check against `storage_root_url`.
  6. `type_handlers.py:511-513`: every regex match of the root URL is removed, and `values_input.file_url` is overwritten with the remainder.
  7. `attribute_assignment.py:246-247`: errors are raised only if the prefix check failed.
  8. `attribute_assignment.py:364-365`, then `type_handlers.py:528-533`: `AttributeValue(file_url=file_url, ...)`.
  9. `attribute_assignment.py:568`: `AttributeValue.objects.bulk_create(values)`. No `full_clean()` or `URLField` validator call appears anywhere on this path.
  10. `types.py:218`, `:875-878`, `:1453`: the stored `file_url` is returned as `File(url=...)`.
- **Relevant code snippets:**

  `type_handlers.py:506-513`
  ```python
          if file_url and not file_url.startswith(storage_root_url):
              attribute_errors[AttributeInputErrors.INVALID_FILE_URL].append(
                  self.attribute_identifier
              )

          self.values_input.file_url = (
              re.sub(storage_root_url, "", file_url) if file_url is not None else file_url
          )
  ```

  `type_handlers.py:527-533`
  ```python
          name = file_url.split("/")[-1]
          value_obj = AttributeValue(
              attribute=self.attribute,
              file_url=file_url,
              name=name,
              content_type=self.values_input.content_type,
          )
  ```

  `types.py:216-218`
  ```python
          if not attr_value.file_url:
              return None
          return File(url=attr_value.file_url, content_type=attr_value.content_type)
  ```

- **Existing security controls:**
  - **`startswith(storage_root_url)` (`:506`).** This only constrains the *prefix* of the submitted string. Whatever follows the prefix is entirely attacker-chosen, and it becomes the stored value once the prefix is removed. For example, `<root>javascript:alert(document.domain)` is stored as `javascript:alert(document.domain)`, and `<root>//attacker.example/x` is stored as `//attacker.example/x`. **The check is not sufficient** for a URL context.
  - **`re.sub` (`:512`).** The root URL is used as an *unescaped, unanchored* regex. All occurrences are removed, not just the leading prefix, and characters such as `.` match any character. This does not add protection. It only means the stored value can differ further from the value that was validated.
  - **`models.URLField` (`base.py:391`).** Its validator is not invoked on a `bulk_create` path, and no `full_clean()` appears in the provided code. **Not effective here.**
  - **No scheme allow-list and no path normalisation** exist in the provided code.
- **Potential exploitation mechanism:** A user with product-write access stores a file attribute whose relative URL is `javascript:...` or `//external-host/...`. Two things decide whether this becomes XSS:
  - **Server side:** how `File.url` is resolved. If it uses `urllib.parse.urljoin(base, value)` or a similar function, a value that carries its own scheme (`javascript:`) or authority (`//host`) replaces the base and is returned as-is.
  - **Consumer side:** if a consumer (dashboard, storefront, email template, webhook consumer) renders that URL in an `<a href>` or `window.open`, clicking it runs script in the consumer's origin.
- **Conditions required for exploitation:**
  - Permission to run `productCreate`/`productUpdate` with a FILE-type attribute.
  - `File.url` resolution must not re-validate or force the storage origin.
  - A consumer must render the URL as a link without scheme validation.
  - If `get_default_storage_root_url()` can return an empty string, `startswith("")` is always true and `re.sub("", "", s)` returns `s` unchanged, so *any* URL would be accepted. This cannot be determined without that function.
- **Suggested verification procedure (local instance only):**
  1. Find the storage root URL, for example by uploading a file through `fileUpload` and noting the prefix of the returned URL.
  2. On a product type with a FILE attribute, run `productUpdate(id: ..., input: {attributes: [{id: "<attr>", file: "<root>javascript:alert(document.domain)"}]})`.
  3. Repeat with `file: "<root>//example.invalid/x"`.
  4. Query `product { attributes { values { file { url } } } assignedAttributes { ... on AssignedFileAttribute { value { url } } } }`.
  5. Check whether the returned `url` starts with `javascript:` or `//example.invalid`.
  6. Run `SELECT file_url FROM attribute_attributevalue ORDER BY id DESC LIMIT 2;` to confirm the stored value.
  7. In a local dashboard, open the product and check whether the file link is clickable and executes the `alert`.
- **Suggested remediation:**
  - Replace `re.sub` with `file_url.removeprefix(storage_root_url)`. If a regex is needed, use `re.escape` with an anchor.
  - Then require that the remainder is a relative storage path: no scheme, no leading `/` or `//`, no `..` segments, and the object exists in default storage.
  - Return early when validation fails.
  - In the `File.url` resolver, build URLs only through the storage backend and reject non-`http(s)` schemes.
- **Classification and confidence:** Suspicious pattern, Medium. The source-to-storage path and the missing control are complete in the provided code, but the final HTML/`href` sink and the `File.url` resolver are not provided.
- **Missing information:**
  - `saleor/core/utils/url.py` (`get_default_storage_root_url`)
  - `saleor/graphql/core/types/common.py`, or wherever `File` and its `url` resolver are defined
  - `saleor/graphql/attribute/utils/shared.py` (`AttrValuesInput`, `get_assigned_attribute_value_if_exists`)
  - Consumer (dashboard/storefront) rendering code

---

### Finding #2: The rich-text sanitizer is attached only to `get_db_prep_save`, and the update path goes through `bulk_update`

- **Vulnerability type:** Stored XSS. Unsanitized EditorJS content might be persisted.
- **File name and exact line numbers:**
  - Source: `types.py:617`
  - Mapping: `attribute_assignment.py:188` (`**attr_input`)
  - Handler: `type_handlers.py:688-697` and `:114-141`
  - Slug reuse: `attribute_assignment.py:379-405`
  - Bulk dispatch: `attribute_assignment.py:569-570`
  - Update: `base.py:311-372`, specifically `:327-329` and `:367-370`
  - Create: `base.py:343`, `:374-383`, `:353-356`
  - Field: `base.py:396`
  - Sanitizer hook: `fields.py:25-31`
  - Exposure: `types.py:160-162`, `:768-776`
- **Source of untrusted input:** The `richText` field (a `JSONString`) in `productCreate`/`productUpdate` `attributes[]`.
- **Data-flow path from source to sink:**
  1. `types.py:617`: `rich_text = JSONString(...)`.
  2. `attribute_assignment.py:183-189`: `rich_text` is passed into `AttrValuesInput` via `**attr_input`.
  3. `type_handlers.py:681`: `editorjs_to_text(...)` is used only for the "required" check.
  4. `type_handlers.py:693-697`: `defaults = {"rich_text": rich_text, ...}`, then `_update_or_create_value`.
  5. `attribute_assignment.py:375`, `:405`: the slug is replaced with the slug of an already-assigned value. On a second save, the row therefore matches an existing record.
  6. `attribute_assignment.py:570`: `bulk_update_or_create(values)`.
  7. **Update branch:** `base.py:327-329` sets the raw value on the instance with `setattr(record, key, value)`, then `base.py:367-370` calls `self.bulk_update(objects_to_be_updated, fields=update_fields)`.
  8. **Create branch:** `base.py:381` `self.model(**obj)`, then `base.py:353-356` `bulk_create(...)`.
  9. `fields.py:25-31`: the sanitizer runs only if Django calls `get_db_prep_save` with a non-`Expression` value.
  10. `types.py:160-162` and `:774`: the stored `rich_text` is returned to clients.
- **Relevant code snippets:**

  `fields.py:25-31`
  ```python
      def get_db_prep_save(self, value: dict, connection):
          """Sanitize the value for saving using the passed sanitizer."""
          if isinstance(value, Expression):
              return value
          return orjson.dumps(
              self._sanitizer_method(value), option=orjson.OPT_UTC_Z
          ).decode("utf-8")
  ```

  `base.py:327-329`
  ```python
                      for key, value in obj["defaults"].items():
                          setattr(record, key, value)
                          update_fields.add(key)
  ```

  `base.py:367-370`
  ```python
                  self.bulk_update(
                      objects_to_be_updated,
                      fields=update_fields,
                  )
  ```

- **Existing security controls:**
  - **`SanitizedJSONField(sanitizer=clean_editorjs)` (`base.py:396`).** This is the only rich-text control. It hooks `get_db_prep_save` and *explicitly skips* `Expression` values (`fields.py:27-28`). Django's `bulk_update` writes values through a `CASE WHEN ... THEN <value>` expression. Whether Django calls the inner value's `output_field.get_db_prep_save` (sanitized) or only `get_db_prep_value` (which `SanitizedJSONField` does not override) is Django-internal behavior. It cannot be determined from the provided code.
  - **Effectiveness of `clean_editorjs` itself.** Whether it removes `javascript:` link `href`s, inline HTML in block `text`, and similar content is unknown because `saleor/core/editorjs.py` is not provided.
  - **In-memory instances.** The instances returned by both branches (`base.py:328`, `:381-383`) hold the *unsanitized* value in memory. Whether any response serializes those instances without re-reading from the database is not visible.
  - **Sufficiency:** undetermined.
- **Potential exploitation mechanism:** The attacker creates a RICH_TEXT attribute value, which goes through the create path and is presumably sanitized. They then update it with a payload such as a paragraph containing `<img src=x onerror=...>` or a link with `href="javascript:..."`. If the update path bypasses the sanitizer, the raw payload is stored and later rendered by an EditorJS renderer or HTML consumer.
- **Conditions required for exploitation:**
  - Product-write permission.
  - The Django `bulk_update` path does not invoke `get_db_prep_save` on the field.
  - A consumer renders EditorJS block HTML without its own sanitization.
- **Suggested verification procedure:**
  1. Write a unit test that patches `clean_editorjs` with a spy.
  2. Call `productUpdate` twice on the same product and RICH_TEXT attribute: the first call creates the value, the second updates it.
  3. Assert that the spy is called on the second call.
  4. Alternatively, send `{"blocks":[{"type":"paragraph","data":{"text":"<b>x</b><img src=x onerror=alert(1)>"}}]}` twice and compare `SELECT rich_text FROM attribute_attributevalue WHERE id=...` after each call.
- **Suggested remediation:**
  - Sanitize explicitly in `RichTextAttributeHandler.pre_save_value` (`defaults["rich_text"] = clean_editorjs(rich_text)`).
  - And/or override `get_db_prep_value` in `SanitizedJSONField`.
  - Add a regression test for the `bulk_update` path.
- **Classification and confidence:** Suspicious pattern, Low. The update path clearly avoids the model's `save()`, but whether the sanitizer is bypassed depends on Django internals and on `clean_editorjs`, neither of which is provided.
- **Missing information:**
  - `saleor/core/editorjs.py` (`clean_editorjs`, `editorjs_to_text`)
  - The Django 5.2 `bulk_update`/`Value`/`When` `for_save` behavior for custom `JSONField`s
  - `saleor/graphql/core/fields.py` (`JSONString` parsing)
  - Mutation response code

---

### Finding #3: `plainText` is stored verbatim and returned without encoding

- **Vulnerability type:** Stored XSS that depends on the consumer.
- **File name and exact line numbers:**
  - Source: `types.py:618`
  - Handler: `type_handlers.py:665-674`
  - Persistence: `attribute_assignment.py:570`, `base.py:311-372`, field `base.py:397-400`
  - `name` copy: `type_handlers.py:672`, field `base.py:387`
  - Exposure: `types.py:163-165` (default resolver), `:185-198` (`name`), `:825-833`
- **Source of untrusted input:** The `plainText` string in `attributes[]`.
- **Data-flow path from source to sink:**
  1. `types.py:618`: `plainText` is accepted as a string.
  2. `attribute_assignment.py:188`: it is passed into `AttrValuesInput`.
  3. `type_handlers.py:658-663`: it is checked only for emptiness when required.
  4. `type_handlers.py:670-673`: it is stored as `plain_text`, and `safe_truncate(plain_text, 200)` is stored as `name`.
  5. `attribute_assignment.py:570`: it is persisted.
  6. `types.py:831` returns `plain_text`, and `types.py:198` returns `name`.
- **Relevant code snippet** (`type_handlers.py:670-673`):
  ```python
          defaults = {
              "plain_text": plain_text,
              "name": safe_truncate(plain_text, 200),
          }
  ```
- **Existing security controls:**
  - No HTML encoding is applied on input or on output.
  - The GraphQL JSON response encoding is sufficient for the API response itself.
  - It is **not** a control for any consumer that inserts the value into HTML using `innerHTML`, `dangerouslySetInnerHTML`, or an unescaped email template.
  - Storing raw text is correct design. Responsibility for output encoding sits with the renderer.
- **Potential exploitation mechanism:** The attacker stores `<img src=x onerror=alert(1)>` as plain text. A consumer that renders it as HTML executes it.
- **Conditions required for exploitation:**
  - Product-write permission.
  - A consumer that renders `plainText` or `name` as HTML without escaping. No such sink exists in the provided files.
- **Suggested verification procedure:**
  1. Set `plainText: "<i>t</i><img src=x onerror=alert(document.domain)>"` on a local product.
  2. View it in the local dashboard and the reference storefront, and check whether the markup renders.
  3. Trigger any email or notification that includes product attributes and inspect the HTML.
- **Suggested remediation:** Keep storage raw. Ensure that every consumer text-encodes the value. Use `{{ }}`, not `{{{ }}}`, in any Handlebars email template that receives it.
- **Classification and confidence:** Suspicious pattern, Low. No HTML sink exists in the provided code, and the backend's JSON output is correctly encoded for its own context.
- **Missing information:** Consumer front-end code, email payload builders, and webhook payload serializers.

---

### Finding #4: `format_address` returns unescaped HTML (`pybars.strlist`) built from address fields

This is outside the C4 data flow and is included because it is an in-scope class in a provided file.

- **Vulnerability type:** HTML injection or stored XSS in email (a mail-client HTML context).
- **File name and exact line numbers:** `saleor/plugins/email_common.py:127-139` (helper), `:230-237` (registration and render), `:239-245` (sent as `html_message`).
- **Source of untrusted input:** The `address` dict in the template context, which contains name and street fields. Where it is built is not provided.
- **Data-flow path from source to sink:**
  1. The context `address` arrives from an unprovided payload builder.
  2. `email_common.py:128-132`: user fields are concatenated.
  3. `:133`: `i18naddress.format_address(...)` is called.
  4. `:139`: `pybars.strlist(["<br>".join(address_lines)])` is returned.
  5. `:237`: `template(context, helpers=helpers)` renders the template.
  6. `:244`: the result is sent as `html_message=message`.
- **Relevant code snippet** (`email_common.py:137-139`):
  ```python
      if inline is True:
          return pybars.strlist([", ".join(address_lines)])
      return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Existing security controls:** None in the helper. In pybars, a helper that returns a `strlist` is normally treated as already-safe output and is not HTML-escaped. This is library behavior and needs confirmation. If that holds, `{{format_address ...}}` emits raw `<`/`>` from user-controlled names. **Likely not sufficient.**
- **Potential exploitation mechanism:** A customer sets `first_name` to `<a href="https://attacker.example">Click</a>` and triggers an order email. The HTML is injected into mail sent by the shop's domain. Script execution depends on the mail client; most clients block it, but link and content injection remain.
- **Conditions required for exploitation:**
  - An email plugin is active.
  - The template uses `format_address`, as the default templates may.
  - Address validation (not provided) does not strip `<`/`>`.
- **Suggested verification procedure:**
  1. Configure a local SMTP sink such as MailHog.
  2. Create an order with first name `<b>x</b>`.
  3. Trigger an order-confirmation email.
  4. Inspect the raw HTML for an unescaped `<b>`.
- **Suggested remediation:** Apply `html.escape()` to each element of `address_lines` before joining with `<br>`.
- **Classification and confidence:** Suspicious pattern, Medium. The helper visibly bypasses escaping, but the address source, its validation, and the pybars semantics are not in the provided files.
- **Missing information:**
  - Email payload builders, for example `saleor/plugins/*/tasks.py` or notifications
  - Address validation code
  - Default email templates
  - pybars `strlist` escaping semantics

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| `dropdown/swatch/multiselect.value`, legacy `values` | `type_handlers.py:324`/`:481`/`attribute_assignment.py:` legacy `:227` → `type_handlers.py:149` `Q(name__in=values) \| Q(slug__in=values)` | Django ORM parameterization | Values are bound parameters, never concatenated into SQL. |
| Same values | `type_handlers.py:207` `Q(slug__startswith=slugify(unidecode(value)))` | `slugify` (restricts to `[-\w]`), ORM parameterization, and Django's LIKE-wildcard escaping for `startswith` | No SQL syntax can be introduced. A literal `_` is escaped by Django's lookup. |
| `externalReference` | `type_handlers.py:305-307`, `:332-334`, `:420-422` ORM `filter(...)` | ORM parameterization | Bound parameters only. |
| Value `id` | `type_handlers.py:315-318`, `:416-423`, `:434-435` | `from_global_id_or_error` plus ORM; `int(pk)` at `:435` | Bound or integer-cast values. |
| `plainText`/`richText`/`numeric`/`date` defaults | `base.py:252-260` `models.Q(**obj)` | Keys are code-defined (`"attribute"`, `"slug"`, `entity_data.value_field` at `type_handlers.py:134-138`, `:645-650`, `:775-782`). User data appears only as *values*. | No user-controlled lookup or field names reach `Q(**...)`, so ORM lookup or field injection is impossible. |
| `AttrValuesInput(**attr_input)` | `attribute_assignment.py:183-189` | GraphQL schema restricts keys to the `AttributeValueInput` fields (`types.py:570-625`) | The client cannot inject arbitrary kwargs. |
| `file` | `type_handlers.py:512` `re.sub(storage_root_url, "", file_url)` | The user value is only the *subject* string, and the replacement is a constant `""` | User input is never compiled as a regex. The pattern comes from configuration. Its lack of escaping is a correctness issue that is covered in Finding #1. |
| `file` (lookup) | `type_handlers.py:521-523` → `get_assigned_attribute_value_if_exists` | Presumably ORM (`shared.py` is not provided) | Assumed safe pending review of `shared.py`. |
| `externalReference`/`name` in error messages | `type_handlers.py:337-340`, `:348-350`, `:464-476` `ValidationError(f"...")` | No `params` are passed, so Django does not %-format the message. Output goes into GraphQL JSON. | No format-string interpretation occurs. Any HTML risk exists only for a consumer that renders error text as HTML. |
| Attribute values in email | `email_common.py:228` / `:237` | Templates are compiled from plugin configuration or default files, never from attribute values. Values can only be *context data*, and `{{ }}` escapes by default. | Data is not template source, so SSTI is not possible through C4 inputs. |
| Any input (OS command) | No `subprocess`/`os.system`/`os.popen` in the provided files. `email_common.py:423-425` `open()` uses a code-supplied path. | — | No command sink exists. |
| `richText` (create path) | `base.py:381`, `:353-356` `bulk_create` → `fields.py:25-31` | `clean_editorjs` via `get_db_prep_save`, applied during INSERT value preparation | Sanitization is applied on insert. Its *content* sufficiency is unverified (see Finding #2). |

## 4. Missing information overall

- `saleor/core/utils/url.py`: `get_default_storage_root_url`. Can it be empty? Does it contain regex metacharacters? (Finding #1)
- The definition of `File` and its `url` resolver, likely `saleor/graphql/core/types/common.py`: is the stored path joined with `urljoin`, prefixed, or returned raw? (Finding #1)
- `saleor/core/editorjs.py`: `clean_editorjs` and `editorjs_to_text` behavior. (Finding #2)
- `saleor/graphql/attribute/utils/shared.py`: `AttrValuesInput`, `get_assigned_attribute_value_if_exists`, `get_assigned_attribute_values_map`.
- `saleor/graphql/core/fields.py`: `JSONString` parsing.
- The product mutations (`productCreate`/`productUpdate`) that call `AttributeAssignmentMixin`.
- The Django 5.2 `bulk_update` handling of `get_db_prep_save` for custom fields.
- Email payload builders, default email templates, and pybars `strlist` escaping semantics. (Finding #4)
- Dashboard, storefront, and webhook consumer rendering code for `plainText`, `name`, `richText`, `file.url`, and `file.contentType`.

## 5. Out-of-scope notes

- `type_handlers.py:305-307`, `:316-318`, and `:332-334` look values up by `externalReference` or `id` without scoping them to `self.attribute`. This allows cross-attribute value assignment and, at `:337-340`, discloses another value's `name` (business logic / access control).
- `type_handlers.py:506` lets `fileUrl` point to any existing object in default storage, including files uploaded by others (authorization).
- `type_handlers.py:476` joins error messages with the literal `"/n"` instead of `"\n"` (cosmetic).

## 6. Files relied on

- `saleor/graphql/attribute/utils/type_handlers.py`
- `saleor/graphql/attribute/utils/attribute_assignment.py`
- `saleor/attribute/models/base.py`
- `saleor/graphql/attribute/types.py`
- `saleor/core/db/fields.py`
- `saleor/plugins/email_common.py`