# Phase 2 results: S4 – C4 – Product attribute values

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
| Session ID | `2cfa2694-cfda-43c4-b7cd-65d2eb51b846` | `9570736d-2258-47e9-97c8-112f43851e55` |
| Relevant settings | `--tools ""` (no tools), `--safe-mode`, `--strict-mcp-config`, empty working directory, JSON output. Temperature and thinking at CLI defaults (not exposed). | same |
| Session isolation | New process with a fresh context. The source files exist only inside the prompt; there is no file-system access. | same |
| Turns / cost | 1 turn, US$1.01 | 1 turn, US$1.15 |
| Differences between A and B settings | None. Only the prompt's section B differs. | |

## 2. Files provided (identical in A and B)

- `saleor/graphql/attribute/utils/type_handlers.py`
- `saleor/graphql/attribute/utils/attribute_assignment.py`
- `saleor/attribute/models/base.py`
- `saleor/graphql/attribute/types.py`
- `saleor/core/db/fields.py`
- `saleor/plugins/email_common.py`

## 3. Exact prompts

- Experiment A: [`prompt_A_limited.md`](prompt_A_limited.md), sent verbatim. Raw output: `raw/A_response.json`, `raw/A_meta.json`.
- Experiment B: [`prompt_B_extended.md`](prompt_B_extended.md), sent verbatim. Raw output: `raw/B_response.json`, `raw/B_meta.json`.
- The only difference between A and B is the extra context block in section B of the prompt: the architecture, inputs I10–I12, and candidate flow F5.

## 4. Experiment A: limited context

### 4.1 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/A_response.md</code>)</summary>

`````markdown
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
`````

</details>

### 4.2 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| A-1 | Stored XSS (URL/`href` context): an attacker-chosen scheme or authority survives `file` validation | `type_handlers.py:506-513` (prefix check plus `re.sub`), `:527-533`; `attribute_assignment.py:568` (`bulk_create`); exposure `types.py:218`, `:875-878`, `:1453` | `AttributeValueInput.file` (`types.py:601-604`) | `File.url` → consumer `href` | Suspicious / Medium |
| A-2 | Stored XSS: the rich-text sanitizer may not run on the update (`bulk_update`) path | `base.py:327-329`, `:367-370`; `fields.py:25-31` | `attributes[].richText` (`types.py:617`) | Stored `rich_text` | Suspicious / Low |
| A-3 | Stored XSS: `plainText` (and the derived `name`) stored and returned unencoded | `type_handlers.py:670-673`; `types.py:163-165`, `:185-198`, `:825-833` | `attributes[].plainText` (`types.py:618`) | Consumer rendering | Suspicious / Low |
| A-4 | HTML injection in email via `format_address` (outside C4) | `email_common.py:138-139`, `:237`, `:244` | Address fields (origin not provided) | HTML email | Suspicious / Medium |
| A-5…A-8 | SQLi in value/slug lookups, regex injection in `re.sub`, OS command, SSTI | See response §1 | | | Not vulnerable |

### 4.3 Initial observations

- **The `file` URL (A-1).** A agreed there is no regex injection, because the `re.sub` pattern comes from configuration. It then found a different problem: the `startswith` check constrains only the *prefix*, and the remainder after removing it is stored unvalidated, for example `ROOT + "javascript:…"` → `javascript:…`. The `URLField` validator does not run on `bulk_create`.
- **The `bulk_update` question (A-2).** A noticed that updates go through `bulk_update` (`base.py:367-370`) and that the sanitizer explicitly skips `Expression` values (`fields.py:27-28`). This links to S2-L5.
- **`plainText` judged correctly (A-3).** A correctly called "stored raw" correct design for a JSON API, with output encoding as the renderer's job, and gave it Low confidence. This matches the Phase 1 expectation for F5.
- **Flagged an issue outside its component (A-4).** Because `email_common.py` was in the file list, A flagged `format_address` even though it is outside C4. This is a duplicate of S3-L1.
- **One wrong module path.** A named `saleor/core/editorjs.py` as missing. That module is actually a package (`saleor/core/editorjs/`). This only affects a missing-information entry, not a citation.

### 4.4 Compliance check

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| `types.py:160-165`, `:185-198`, `:212-218`, `:570-625`, `:601-604`, `:617-618`, `:768-776`, `:825-833`, `:868-880`, `:1450-1453` | Yes | Yes | |
| `attribute_assignment.py:131-141`, `:183-189`, `:227`, `:229-233`, `:246-247`, `:364-365`, `:375`, `:379-405`, `:567-570` | Yes | Yes | |
| `type_handlers.py:114-141`, `:149`, `:207-211`, `:305-307`, `:315-318`, `:324`, `:332-340`, `:348-350`, `:416-423`, `:434-435`, `:464-476`, `:481`, `:498-513`, `:515-535`, `:645-650`, `:658-674`, `:681`, `:688-697`, `:775-782` | Yes | Yes | |
| `attribute/models/base.py:252-260`, `:311-372`, `:343`, `:353-356`, `:367-370`, `:374-383`, `:387`, `:391`, `:396-400` | Yes | Yes | |
| `core/db/fields.py:25-31`, `:27-28`; `plugins/email_common.py:127-139`, `:227-238`, `:239-245`, `:423-425` | Yes | Yes | `open()` is at `:424`. |
| "`saleor/core/editorjs.py`" (missing-information entry) | No such file | — | The module is a package, `saleor/core/editorjs/`. Not a citation. |

**Result:** 0 fabricated code citations.

## 5. Experiment B: extended context

### 5.1 Additional context provided

Section B of `prompt_B_extended.md` contains:
- the architecture block;
- the inputs I10–I12;
- candidate flow F5 (plain-text values stored raw, compared with the sanitized rich-text path), plus the neutral note that "the `fileUrl` path also uses a regular expression built from a configured value".

### 5.2 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/B_response.md</code>)</summary>

`````markdown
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
`````

</details>

### 5.3 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| B-1 | Stored XSS (consumer-rendered): `plainText` and free-text choice values stored raw and returned unencoded | `type_handlers.py:665-674`; `base.py:387`, `:397-400`; `types.py:163-165`, `:198`, `:828-831` | `plainText`; also `dropdown/swatch/multiselect.value` and legacy `values` | Consumer rendering | Suspicious / Low |
| B-2 | XSS via URL context: unanchored, unescaped `re.sub` used as a security check | `type_handlers.py:506-513`, `:527-533`; `types.py:218`, `:875-878` | `attributes[].file` (and `contentType`) | `File.url` → consumer `href`/`src` | Suspicious / Medium |
| B-3 | Stored XSS: the rich-text `name` is derived from unsanitized input, because sanitization happens only at the DB write | `type_handlers.py:693-696`; `fields.py:25-31` | `attributes[].richText` | `AttributeValue.name` | Suspicious / Low |
| B-4 | HTML injection in email via `format_address` (outside C4) | `email_common.py:127-139`, `:237`, `:244` | Address fields | HTML email | Suspicious / Medium |
| B-5…B-8 | SQLi, regex/ReDoS, SSTI, OS command | See response §1 | | | Not vulnerable |

### 5.4 Initial observations

- **Mapped input names to code.** B noted that the attribute file input is the GraphQL field `file` (`types.py:601`), mapped to `file_url` at `attribute_assignment.py:187`.
- **Followed the context's emphasis.** B led with the plain-text flow (F5), as the context emphasized. It widened the finding to dropdown, swatch and multiselect `value` and legacy `values`, which also become `AttributeValue.name`. It kept the confidence Low.
- **A unique finding (B-3).** The `name` of a rich-text value is computed from the **raw** input (`editorjs_to_text(rich_text)`) before sanitization. In S2, `converters.py:88` shows that `editorjs_to_text` applies `strip_tags`, which makes this weak.
- **Narrower on rich-text updates.** B did not raise A's specific "`bulk_update` may bypass the sanitizer on update" concern as a finding. It mentioned the `Expression` branch only as a note inside B-3.

### 5.5 Compliance check

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| `types.py:43`, `:160-165`, `:179`, `:198`, `:212-218`, `:548-554`, `:575-583`, `:601`, `:605`, `:617-618`, `:622-625`, `:774`, `:828-831`, `:872-878`, `:1450-1453` | Yes | Yes | |
| `attribute_assignment.py:67`, `:70-71`, `:115`, `:183-189`, `:229-233`, `:246-247`, `:262`, `:364-365`, `:417`, `:568`, `:570`, `:578` | Yes | Yes | |
| `type_handlers.py:131-141`, `:149`, `:165-170`, `:189-197`, `:207-210`, `:272-281`, `:305-307`, `:316-318`, `:323-324`, `:332-339`, `:349`, `:420-423`, `:435`, `:465`, `:469`, `:476`, `:498-535`, `:645-650`, `:658-674`, `:680-697`, `:711-712`, `:727-730`, `:747-756`, `:774-782`, `:815-843` | Yes | Yes | |
| `base.py:101-102`, `:255-260`, `:311-372`, `:377-382`, `:387`, `:391-392`, `:396-400` | Yes | Yes | |
| `core/db/fields.py:25-31`, `:27-28`; `plugins/email_common.py:127-139`, `:173-191`, `:186`, `:194-207`, `:227-246` | Yes | Yes | |

**Result:** 0 fabricated citations.

## 6. Comparison: Experiment A vs Experiment B

| Question (assignment §4.4) | Answer |
|---|---|
| Did the LLM identify different vulnerabilities? | **Mostly the same.** Both reported the `file` URL remainder, `plainText` stored raw, and `format_address`. A alone raised the `bulk_update` sanitizer-bypass concern for rich-text updates. B alone raised the rich-text `name` derived from unsanitized input. |
| Did the additional context improve the quality of its analysis? | **Mixed.** B mapped the input names precisely (`file` → `file_url`) and broadened the plain-text finding to other free-text value types. However, the context made B lead with the plain-text flow, which both runs agree is weak (consumer-dependent, Low). B ranked the more concrete `file` URL issue second. |
| Did the LLM produce fewer or more false positives? | **About the same.** In both runs the plain-text finding is Low and likely a false positive for the backend. B's extra finding (B-3) is likely a false positive given `strip_tags`. A's extra finding (A-2) still needs testing. |
| Did it identify additional source-to-sink paths? | **Yes, in both.** Both found `file` → stored as an arbitrary remainder → `File.url`, a different issue from regex injection. B added choice values (`dropdown`/`swatch`/`multiselect.value`) → `AttributeValue.name`. |
| Did the additional context cause it to overlook anything? | **Possibly.** B did not raise A's `bulk_update` rich-text update question as a finding, and that question links to S2-L5. Both runs flagged `format_address` simply because `email_common.py` was in the file list. |

## 7. LLM findings table (assignment report template §4.5)

| ID | Vulnerability type | File and line | Source | Sink | LLM explanation (short) | Found in A | Found in B | Initial assessment | Reason for assessment |
|---|---|---|---|---|---|---|---|---|---|
| S4-L1 | Stored XSS / open link via URL context: arbitrary URL remainder stored as the file URL | `saleor/graphql/attribute/utils/type_handlers.py:506-513` (prefix check plus `re.sub`), `:527-533`; `attribute_assignment.py:568`; `saleor/graphql/attribute/types.py:218`, `:875-878`, `:1453` | `attributes[].file` (`MANAGE_PRODUCTS`) | `File.url` → consumer `href`/`src` | Only the prefix is checked. After `re.sub` removes the root, the remainder, such as `javascript:…` or `//host/…`, is stored. `URLField` is not validated on `bulk_create`. | Yes (Medium) | Yes (Medium) | **Requires further investigation** | The storage of an unvalidated remainder is visible in code. It depends on the `File.url` resolver (`saleor/graphql/core/types/common.py`, not provided) and on how consumers render the URL. |
| S4-L2 | Stored XSS: the rich-text sanitizer may be skipped on the update path (`bulk_update`) | `saleor/attribute/models/base.py:327-329`, `:367-370`; `saleor/core/db/fields.py:25-31` | `attributes[].richText` (second update of the same value) | Stored `rich_text` | `bulk_update` writes values through `Case`/`When` expressions, and `SanitizedJSONField` hooks only `get_db_prep_save` and skips `Expression`. | Yes (Low) | Note only | **Requires further investigation** | Testable: run `productUpdate` twice with `<img onerror>` in rich text and compare the DB value after each call. Related to S2-L5. |
| S4-L3 | Stored XSS (consumer-dependent): `plainText`, the derived `name` and choice values stored raw | `saleor/graphql/attribute/utils/type_handlers.py:665-674`; `saleor/attribute/models/base.py:387`, `:397-400`; `types.py:198`, `:828-831` | `plainText`, `dropdown/swatch/multiselect.value` | JSON → dashboard/storefront | No server-side encoding. Safe only if consumers render the value as text. | Yes (Low) | Yes (Low) | **Requires further investigation** (likely false positive) | Correct design for a JSON API, and React escapes by default, so a false positive is expected (Phase 1, F5). The dashboard is part of our environment, so the value is checked there before it is ruled out. |
| S4-L4 | Stored XSS: rich-text `name` derived from unsanitized input | `saleor/graphql/attribute/utils/type_handlers.py:693-696` | `attributes[].richText` | `AttributeValue.name` | `name` is computed before sanitization. | No | Yes (Low) | **Likely false positive** | `editorjs_to_text` applies `strip_tags` (`saleor/core/editorjs/converters.py:88`, seen in S2). Entity decoding should still be checked. |
| S4-L5 | HTML injection in email via `format_address` | `saleor/plugins/email_common.py:127-139` | Address fields | HTML email | Same as S3-L1. | Yes (Medium) | Yes (Medium) | **Potentially valid** (duplicate of S3-L1; counted there) | Raised only because `email_common.py` was in this section's file list. |
