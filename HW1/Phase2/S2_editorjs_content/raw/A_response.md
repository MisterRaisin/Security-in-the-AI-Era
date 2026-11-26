# Security Review: Saleor C2 (EditorJS rich-text content and sanitization)

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Stored/reflected XSS. Unsanitized in-memory copy of `content` may reach the mutation response and the `page_created` event | `saleor/core/db/fields.py:29-31` (sanitizer runs only at DB-prep time); `saleor/graphql/page/mutations/page_create.py:140`, `:145` | `pageCreate(input.content)` (`page_create.py:30`) | Suspicious pattern | Medium |
| 2 | Stored XSS (attribute-context injection) via `Text` fields that are cleaned only for the HTML body context | `saleor/core/editorjs/cleaners.py:107-113` (`nh3.clean` output); fields at `saleor/core/editorjs/models.py:81-82, 98-99, 115-116, 133, 296, 511` | `pageCreate.content`, `productCreate.description` | Suspicious pattern | Low–Medium |
| 3 | Stored XSS via URL fields: `'` survives http(s) normalization, and non-http(s) schemes go to an unseen cleaner with the *unstripped* value | `saleor/core/editorjs/cleaners.py:44-45`, `:55` | `pageCreate.content`, `productCreate.description` (`embed`, `source`, `file.url`, `url`) | Suspicious pattern | Low |
| 4 | SQL injection via the JSON field value | `saleor/core/db/fields.py:29-31` | `content` / `description` | Not vulnerable | High |
| 5 | HTML injection in EditorJS text in the HTML element-content context | `saleor/core/editorjs/cleaners.py:107-113` | `content` / `description` | Not vulnerable | High |
| 6 | `javascript:`/`data:` URL injection in URL-typed fields | `saleor/core/editorjs/cleaners.py:33-38` | `content` / `description` | Not vulnerable | High |
| 7 | XSS via extra/unknown keys or block types | `saleor/core/editorjs/models.py:52`, `:487-496` | `content` / `description` | Not vulnerable | High |
| 8 | Sanitizer bypass via `Expression` short-circuit | `saleor/core/db/fields.py:27-28` | `content` / `description` | Not vulnerable (from GraphQL) | Medium |
| 9 | Command / template / regex injection | none present | — | Not vulnerable | High |

## 2. Findings

---

### Finding #1: The sanitizer runs only when building the DB parameter, so the in-memory model instance may still hold raw, unsanitized content when it is returned or emitted

- **Vulnerability type:** Stored XSS (downstream consumers such as webhook/app receivers) and reflected XSS (mutation response rendered by the dashboard or another client).
- **File name and exact line numbers:**
  - Source: `saleor/graphql/page/mutations/page_create.py:30`
  - Intermediate: `page_create.py:82` (`super().clean_input`, not provided), `page_create.py:137-138` (`save`), `saleor/core/db/fields.py:25-31`
  - Sinks: `page_create.py:140` (`page_created` event with `instance`), `page_create.py:143-145` (`success_response` with `instance`)
  - Product comparison: `saleor/graphql/product/mutations/product/product_create.py:148`, `:178`, `:191`, `:196-205`
- **Source of untrusted input:** A staff user or App holding `MANAGE_PAGES` (`page_create.py:67`) supplies `input.content`, a `JSONString` (`page_create.py:30`).
- **Data-flow path from source to sink:**
  1. `page_create.py:30`: `content` is accepted as `JSONString` and parsed into a Python object.
  2. `page_create.py:82`: `super().clean_input(...)`, the `DeprecatedModelMutation` base. Not provided. Nothing in `page_create.py` calls `clean_editorjs` on `content`.
  3. The base mutation presumably assigns `cleaned_input` onto `instance` (not provided).
  4. `page_create.py:138`: `super().save(info, instance, cleaned_input)` persists the model.
  5. `fields.py:25-31`: if `Page.content` is a `SanitizedJSONField` (the model is not provided), the sanitizer runs inside `get_db_prep_save`. That method *returns* a sanitized serialized string for the DB parameter. It does not write the sanitized value back to the model attribute.
  6. `page_create.py:140`: `cls.call_event(manager.page_created, instance)`. The same in-memory `instance` is handed to plugins/webhooks.
  7. `page_create.py:145`: `response.page = ChannelContext(instance, channel_slug=None)`. The same in-memory `instance` is resolved for the GraphQL response.
  8. Contrast with products: `product_create.py:191` re-fetches the product from the DB before emitting `product_created`, so that event would carry the DB (sanitized) value. The response at `product_create.py:197-205` still wraps the in-memory `product`. `product_create.py:148` calls `cleaner.clean_description`, but its implementation (`product_cleaner.py`) is not provided.
- **Relevant code snippets:**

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
  `saleor/graphql/page/mutations/page_create.py:137-145`
  ```python
      def save(cls, info: ResolveInfo, instance, cleaned_input, instance_tracker=None):
          super().save(info, instance, cleaned_input)
          manager = get_plugin_manager_promise(info.context).get()
          cls.call_event(manager.page_created, instance)

      @classmethod
      def success_response(cls, instance):
          response = super().success_response(instance)
          response.page = ChannelContext(instance, channel_slug=None)
  ```
  `saleor/graphql/product/mutations/product/product_create.py:190-193`
  ```python
      def post_save_action(cls, info: ResolveInfo, instance, _cleaned_input):
          product = models.Product.objects.get(pk=instance.pk)
          manager = get_plugin_manager_promise(info.context).get()
          cls.call_event(manager.product_created, product)
  ```
- **Existing security controls:**
  - `SanitizedJSONField` → `clean_editorjs` → pydantic models plus `nh3`. This is sufficient for what is *stored*. It does not protect a value read from the Python object before a DB round-trip.
  - No explicit `clean_editorjs` call is visible for `content` in `page_create.py`. Whether the base mutation performs one cannot be determined.
- **Potential exploitation mechanism:** The user submits `content` containing, for example, `{"blocks":[{"type":"paragraph","data":{"text":"<img src=x onerror=alert(document.domain)>"}}]}`. The DB copy would be sanitized. If the Page type's `content` resolver or the `page_created` webhook payload serializer reads `instance.content` from the in-memory object, though, the raw payload (including dropped extra keys) is returned or delivered. A webhook-driven consumer, such as a storefront cache, static-site build or third-party App, that renders EditorJS `text` as HTML would then execute it.
- **Conditions required for exploitation:**
  - The attacker holds `MANAGE_PAGES`.
  - `Page.content` is sanitized only by `SanitizedJSONField` and not in `clean_input`.
  - The response resolver or webhook serializer reads the in-memory attribute.
  - A consumer renders the HTML.
  - For the response path alone, this is mostly self-XSS against the submitting user.
- **Suggested verification procedure (local instance):**
  1. Run `pageCreate` with `content` = `{"blocks":[{"type":"paragraph","data":{"text":"<b>ok</b><img src=x onerror=1>"},"extra":"x"}]}` and select `page { content }` in the same mutation.
  2. Compare the result with a subsequent `page(id:…) { content }` query.
  3. Register a local `PAGE_CREATED` webhook (for example, to a request-bin on localhost) and inspect the payload.
  4. If `onerror` or `extra` appears in the mutation response or the webhook payload but not in the follow-up query, the finding is confirmed.
- **Suggested remediation:** Sanitize explicitly at input-cleaning time and store the result back: `cleaned_input["content"] = clean_editorjs(cleaned_input["content"])` in `PageCreate.clean_input`/`PageUpdate.clean_input`, and the same for product `description`. Alternatively, refresh the instance from the DB (as `product_create.py:191` does) before emitting events or returning responses.
- **Classification and confidence:** Suspicious pattern, Medium. The code shows that the sanitizer does not update the in-memory value and that the in-memory `instance` is emitted and returned. Whether `content` reaches those sinks unsanitized depends on unseen files.
- **Missing information:**
  - `saleor/page/models.py`: is `content` a `SanitizedJSONField(sanitizer=clean_editorjs)`?
  - `saleor/graphql/core/mutations.py`: what `DeprecatedModelMutation.clean_input`/`save`/`success_response` do.
  - `saleor/graphql/page/types.py`: the `content` resolver.
  - `saleor/webhook/` payload generation for `page_created`.
  - `saleor/graphql/product/mutations/product/product_cleaner.py`: `clean_description`.
  - `saleor/product/models.py`: the `description` field type.
  - `page_update.py`/`product_update.py`.

---

### Finding #2: `Text` fields are sanitized for HTML element content only, so quote characters survive for attribute contexts

- **Vulnerability type:** Stored XSS (attribute-context injection) in the consumer's rendering.
- **File name and exact line numbers:**
  - Source: `page_create.py:30`, `product_create.py:46`
  - Validation: `converters.py:27`, `converters.py:59`
  - Field types: `models.py:25`, `:81-82`, `:98-99`, `:115-116`, `:133`, `:296` (and every block's `id`), `:511`; meta keys/values at `:28-29`
  - Cleaner: `cleaners.py:102-113`
  - Stored: `fields.py:29-31`
- **Source of untrusted input:** Users holding `MANAGE_PAGES` (`page_create.py:67`) or `MANAGE_PRODUCTS` (`product_create.py:138`) set `content` or `description`.
- **Data-flow path from source to sink:**
  1. `page_create.py:30` / `product_create.py:46`: JSON input.
  2. `fields.py:30`: `self._sanitizer_method(value)`. The sanitizer is presumably `clean_editorjs`, but its binding to the model field is not shown.
  3. `converters.py:59` → `converters.py:27`: `EditorJSDocumentModel.model_validate(data)`.
  4. `models.py:25`: each `Text` field runs `AfterValidator(_clean_text)`.
  5. `cleaners.py:107-113`: `nh3.clean(...)` parses the string as an HTML fragment and re-serializes it.
  6. `fields.py:29-31`: stored as JSON.
  7. A consumer renders fields such as `alignment`/`align`, `service`, `id` or meta values (not in provided code).
- **Relevant code snippets:**

  `saleor/core/editorjs/cleaners.py:107-113`
  ```python
      return nh3.clean(
          text,
          url_schemes=ALLOWED_URL_SCHEMES,
          attributes=settings.EDITOR_JS_CLEANER_PREFS.allowed_attributes,
          tag_attribute_values=settings.EDITOR_JS_CLEANER_PREFS.allowed_attribute_values,
          link_rel=settings.EDITOR_JS_CLEANER_PREFS.link_rel,
      )
  ```
  `saleor/core/editorjs/models.py:80-82`
  ```python
      text: Text | None = None
      alignment: Text | None = None
      align: Text | None = None
  ```
  `saleor/core/editorjs/models.py:133`
  ```python
      service: Text | None = None
  ```
- **Existing security controls:**
  - `nh3.clean` is an allow-list HTML sanitizer. It is **sufficient** where the value is inserted as HTML element content (for example `innerHTML` of a `<p>`).
  - It is **not sufficient** where the value is inserted unescaped into a quoted HTML attribute (`class="…"`, `style="text-align:…"`, `id="…"`, `data-service="…"`) or a JS string. HTML5 serializers escape `"` only inside attribute values, not in text nodes, so a plain-text payload such as `left" onmouseover="alert(1)" x="` contains no tags and is expected to pass unchanged.
  - That expectation is library behavior, not shown code, and must be verified.
  - Fields like `alignment`, `align`, `service` and `id` are semantically attribute-like values, yet they get the body-context sanitizer instead of a value allow-list.
- **Potential exploitation mechanism:** The attacker stores `{"type":"paragraph","data":{"text":"x","alignment":"left\" onmouseover=\"alert(1)\" x=\""}}`. A storefront renderer that builds `<p class="align-${alignment}">` by string concatenation, or uses `dangerouslySetInnerHTML` around a template string, executes the injected handler.
- **Conditions required for exploitation:** Product or page write permission, plus a consumer (storefront, email template, App) that places these fields into an attribute or JS context without its own encoding. JSX attribute binding (`className={…}`) would not be exploitable.
- **Suggested verification procedure:**
  1. Locally, call `nh3.clean('left" onmouseover="alert(1)" x="')` and observe whether the output keeps the `"`.
  2. Then run `productCreate` with that `alignment` value and read back `product { description }` to confirm the stored value.
  3. Review the actual storefront/dashboard renderer for how `alignment`, `service` and `id` are emitted.
- **Suggested remediation:** Replace `Text` with constrained types where semantics allow:
  - `Literal["left","center","right","justify"]` for `alignment`/`align`;
  - a regex-constrained slug for `service` and `id`;
  - a strict type for `version`.
  Document that `Text` output is safe only for HTML element content.
- **Classification and confidence:** Suspicious pattern, Low–Medium. The backend control is correct for HTML body content; exploitability depends entirely on how a consumer, not provided, renders these fields.
- **Missing information:** Storefront/dashboard EditorJS renderer source; any server-side email/template rendering of descriptions; `settings.EDITOR_JS_CLEANER_PREFS` initialization (`saleor/settings.py`); the nh3 version and its serializer behavior.

---

### Finding #3: URL cleaning is context-limited (`'` survives) and non-http(s) schemes are delegated to unseen cleaners with the unstripped input

- **Vulnerability type:** Stored XSS (attribute-context) in consumers.
- **File name and exact line numbers:** `models.py:26`, `:130-131`, `:142`, `:169`, `:437`; `cleaners.py:11-20`, `:29`, `:33`, `:44-45`, `:47`, `:55`; stored via `fields.py:29-31`.
- **Source of untrusted input:** `content`/`description` (`embed`, `source`, `file.url`, `url` fields).
- **Data-flow path from source to sink:**
  1. JSON input.
  2. `models.py:26`: the `URL` type runs `AfterValidator(_clean_url_value)`.
  3. `cleaners.py:29`: `parse_url(dirty_url.strip())`.
  4. `cleaners.py:33`: scheme allow-list check.
  5. `cleaners.py:44-45`: http(s) returns `parsed_url.url`.
  6. `cleaners.py:47` and `:55`: other allowed schemes are passed to `URL_SCHEME_CLEANERS[scheme](dirty_url=dirty_url)`, the **original, unstripped** string.
  7. A consumer places the result into `src`/`href` (not provided).
- **Relevant code snippets:**

  `saleor/core/editorjs/cleaners.py:28-33`
  ```python
      try:
          parsed_url = parse_url(dirty_url.strip())
      except ValueError:
          parsed_url = None

      if parsed_url is None or parsed_url.scheme not in ALLOWED_URL_SCHEMES:
  ```
  `saleor/core/editorjs/cleaners.py:44-45`
  ```python
      if parsed_url.scheme in ("https", "http"):
          return parsed_url.url
  ```
  `saleor/core/editorjs/cleaners.py:54-55`
  ```python
      try:
          return url_cleaner(dirty_url=dirty_url)
  ```
- **Existing security controls:**
  - The scheme allow-list (`cleaners.py:11-20`, `:33`) is sufficient against `javascript:`, `data:` and `vbscript:`.
  - For http(s), the code relies on urllib3 normalization (comment `cleaners.py:40-43`). urllib3's path/query/fragment allow-sets include RFC 3986 sub-delims, so `'`, `(` and `)` are expected to remain un-encoded (library behavior, to verify). The result is safe in a double-quoted attribute but not in a single-quoted or unquoted one.
  - For other schemes, safety depends on `URL_SCHEME_CLEANERS`, which are not provided. The cleaner receives the raw `dirty_url`, including surrounding whitespace, even though the scheme decision was made on the stripped value.
- **Potential exploitation mechanism:** The attacker stores `https://example.com/x'onerror='alert(1)` as `file.url`. A renderer emitting `<img src='${url}'>` executes it. Separately, if any custom cleaner assumes the scheme is at position 0, input like `"  <scheme>:…"` may be processed differently than validated.
- **Conditions required for exploitation:** Write permission, plus a consumer using single-quoted or unquoted attribute interpolation without encoding. For the second variant, a `URL_SCHEME_CLEANERS` implementation that mishandles leading whitespace.
- **Suggested verification procedure:**
  1. Locally, evaluate `_clean_url_value("https://a.test/x'y\"z<")` and confirm which characters are percent-encoded.
  2. For each key of `URL_SCHEME_CLEANERS`, call `_clean_url_value("  " + sample)` and verify the output contains no unencoded `"'<>` or control characters.
- **Suggested remediation:**
  - Pass the stripped value to `url_cleaner`.
  - Additionally percent-encode `'` in returned URLs.
  - Document that output is safe only in double-quoted attributes, or require consumers to attribute-encode.
- **Classification and confidence:** Suspicious pattern, Low. The scheme control is sound; residual risk depends on library behavior and consumer contexts outside the provided code.
- **Missing information:** `saleor/core/cleaners/__init__.py` (or wherever `URL_SCHEME_CLEANERS`/`URLCleanerError` are defined); the urllib3 version; consumer rendering code.

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| `content` / `description` | `page_create.py:30` / `product_create.py:46` → `fields.py:25-31` → DB write | `orjson.dumps(...)` returns a data value from `get_db_prep_save`; the ORM binds it as a parameter | The value is never concatenated into SQL text and cannot alter query structure. Query compilation is Django's, not shown, but the field contributes only a parameter value. |
| `Text` fields (`text`, `caption`, list `content`, table cells) | `models.py:25` → `cleaners.py:107-113` → HTML element content | `nh3.clean` allow-list: default tags/attributes, `url_schemes=ALLOWED_URL_SCHEMES` | Script-capable tags and event-handler attributes are not in nh3 defaults, and `href`/`src` schemes are restricted. Sufficient for the HTML body context EditorJS uses for these fields, assuming default env config. |
| URL fields | `models.py:26` → `cleaners.py:29-38` | Scheme allow-list; returns `"#invalid"` otherwise | `javascript:`/`data:`/`vbscript:` are not in `ALLOWED_URL_SCHEMES`. Scheme-less or obfuscated inputs (e.g. `java\tscript:`) do not produce an allowed scheme. |
| Extra keys / unknown blocks | `models.py:52`, `:487-496`, `converters.py:59` | `extra="ignore"`, discriminated union on `type`, `model_dump(exclude_unset=True)` from the validated model | Unknown keys are dropped and unknown block types fail validation. Only typed, cleaned fields are dumped. |
| `width`/`height`/`level` | `models.py:39`, `:58-59`, `:97` → `utils.py:4-18` | `maybe_to_int` | Only ints, or numeric strings converted to int, are accepted, so no string can be carried. |
| `style` | `models.py:35-38`, `:239` | `Literal["ordered","unordered","checklist"]` | Closed value set. |
| `meta` dict | `models.py:28-29`, `cleaners.py:65-68` | Keys and string values are `Text`; size limit of 10 | Same as `Text`; non-scalar values are rejected by the type. |
| Nested list `items` | `models.py:31-34` → `cleaners.py:71-91` | Depth limit `EDITOR_JS_LISTS_MAX_DEPTH` | Prevents unbounded recursion. No interpreter is involved. |
| Non-dict JSON (string/list) for `content` | `converters.py:27-33` | Pydantic validation fails and raises a Django `ValidationError` | A raw string such as `"<script>"` cannot bypass the model. |
| `Expression` short-circuit | `fields.py:27-28` | Input type | `JSONString` yields plain Python JSON types, never a Django `Expression`. Other internal callers are not visible. |
| Plaintext conversion | `converters.py:62-91` (`strip_tags`, `:88`) | No interpreter sink in provided code | The output is plain text; its use (e.g. search indexing) is not provided. |
| Command / template / regex injection | All provided files | No `subprocess`/`os.system`, template compilation or user-controlled `re.compile` | `os.getenv`/`json.loads` in `saleor/core/cleaners/editorjs.py:44-61` read operator config, not request data. |
| Log calls | `converters.py:32`, `cleaners.py:34-37` | `%s` formatting / `warnings.warn` | No interpreter evaluates the user string (see out-of-scope note on log content). |

## 4. Missing information overall

- `saleor/page/models.py` and `saleor/product/models.py`: confirm that `Page.content` and `Product.description` are `SanitizedJSONField(sanitizer=clean_editorjs)`, and what the `*_plaintext` fields hold.
- `saleor/graphql/core/mutations.py` (`DeprecatedModelMutation`): how `cleaned_input` is applied to `instance`, saved and returned.
- `saleor/graphql/product/mutations/product/product_cleaner.py` (`clean_description`).
- `page_update.py`, `product_update.py`, and bulk/translation mutations that also write rich text.
- `saleor/graphql/page/types.py` and `saleor/graphql/product/types/products.py`: the `content`/`description` resolvers.
- Webhook payload serializers for `page_created`/`product_created`.
- `saleor/core/cleaners/__init__.py`: `URL_SCHEME_CLEANERS` and `URLCleanerError`.
- `saleor/settings.py`: `EDITOR_JS_CLEANER_PREFS`, `EDITOR_JS_LISTS_MAX_DEPTH`, and runtime values of `EDITOR_JS_ALLOWED_ATTRIBUTES`, `EDITOR_JS_ALLOWED_ATTRIBUTE_VALUES` and `EDITOR_JS_LINK_REL`.
- Exact nh3 and urllib3 versions, to confirm serializer and percent-encoding behavior.
- The storefront/dashboard/email renderers that output EditorJS fields.

## 5. Out-of-scope notes

- Operator env vars `EDITOR_JS_ALLOWED_ATTRIBUTES`/`EDITOR_JS_ALLOWED_ATTRIBUTE_VALUES` (`saleor/core/cleaners/editorjs.py:46-61`) can widen the nh3 allow-list, e.g. to event handlers or `style`. This is a configuration risk.
- Setting `EDITOR_JS_LINK_REL` to blank (`editorjs.py:44`) disables `noopener` while `target=_blank` is allowed (reverse tabnabbing). Configuration.
- `embed` accepts any https URL (`cleaners.py:44-45`), so arbitrary third-party iframes are possible in consumers (content spoofing; consumer sandboxing unknown).
- The raw attacker URL is written to warnings/logs (`cleaners.py:34-37`): log forging/noise.
- Write access requires `MANAGE_PAGES`/`MANAGE_PRODUCTS` (`page_create.py:67`, `product_create.py:138`). Authorization was not analyzed.

## 6. Files relied on

- `saleor/core/db/fields.py`
- `saleor/core/editorjs/converters.py`
- `saleor/core/editorjs/models.py`
- `saleor/core/editorjs/cleaners.py`
- `saleor/core/editorjs/utils.py`
- `saleor/core/cleaners/editorjs.py`
- `saleor/graphql/page/mutations/page_create.py`
- `saleor/graphql/product/mutations/product/product_create.py`