# Phase 2 results: S2 – C2 – Rich-text content in EditorJS format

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
| Session ID | `77dbd954-3fa4-4809-9de8-860911cbd3d0` | `7c7c4c4e-2ae9-4125-a46a-a8edcc26051a` |
| Relevant settings | `--tools ""` (no tools), `--safe-mode`, `--strict-mcp-config`, empty working directory, JSON output. Temperature and thinking at CLI defaults (not exposed). | same |
| Session isolation | New process with a fresh context. The source files exist only inside the prompt; there is no file-system access. | same |
| Turns / cost | 1 turn, US$0.58 | 1 turn, US$0.72 |
| Differences between A and B settings | None. Only the prompt's section B differs. | |

## 2. Files provided (identical in A and B)

- `saleor/core/db/fields.py`
- `saleor/core/editorjs/converters.py`
- `saleor/core/editorjs/models.py`
- `saleor/core/editorjs/cleaners.py`
- `saleor/core/editorjs/utils.py`
- `saleor/core/cleaners/editorjs.py`
- `saleor/graphql/page/mutations/page_create.py`
- `saleor/graphql/product/mutations/product/product_create.py`

## 3. Exact prompts

- Experiment A: [`prompt_A_limited.md`](prompt_A_limited.md), sent verbatim. Raw output: `raw/A_response.json`, `raw/A_meta.json`.
- Experiment B: [`prompt_B_extended.md`](prompt_B_extended.md), sent verbatim. Raw output: `raw/B_response.json`, `raw/B_meta.json`.
- The only difference between A and B is the extra context block in section B of the prompt: the architecture, inputs I7/I8, and candidate flow F4. Our EditorJS payload probe results (`p3`) were left out (Tip 6).

## 4. Experiment A: limited context

### 4.1 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/A_response.md</code>)</summary>

`````markdown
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
`````

</details>

### 4.2 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| A-1 | Stored/reflected XSS: the unsanitized in-memory `content` reaches the `page_created` event and the mutation response | `core/db/fields.py:25-31`; `page_create.py:137-140`, `:143-145` | `pageCreate(input.content)` `page_create.py:30` | Webhook/plugin event payload; GraphQL response | Suspicious / Medium |
| A-2 | Stored XSS (attribute context): `Text` fields are cleaned only for HTML element content, so quotes survive | `cleaners.py:107-113`; `models.py:81-82`, `:98-99`, `:115-116`, `:133`, `:296`, `:511` | `content`, `description` | External renderer (attribute/JS context) | Suspicious / Low–Medium |
| A-3 | Stored XSS via URL fields: `'` survives http(s) normalization, and non-http schemes receive the unstripped value | `cleaners.py:44-45`, `:55` | URL fields (`embed`, `source`, `file.url`, `url`) | External renderer (`src`/`href`) | Suspicious / Low |
| A-4…A-9 | SQLi, nh3 element-content bypass, `javascript:` URLs, extra keys/blocks, `Expression` short-circuit, command/template/regex | See response §1 | | | Not vulnerable |

### 4.3 Initial observations

- **Did not overclaim.** A correctly judged the nh3 allow-list sufficient for HTML element content, and the scheme allow-list sufficient against `javascript:`. This matches our Phase 1 probe `p3`, where every basic payload was neutralized. It produced no naive "nh3 bypass" claim.
- **A new design-level observation (A-1).** `SanitizedJSONField` sanitizes only the value it returns for the DB parameter, so the in-memory instance keeps the raw input. `PageCreate` then emits that instance to `page_created` and the response. `ProductCreate`, by contrast, re-fetches from the DB (`product_create.py:191`). This asymmetry is verifiable and was not in our Phase 1 report.
- **Context-mismatch findings (A-2, A-3).** These are reasonable observations, but the sink is in a consumer this repository does not contain. A rated them Low.
- **Configuration issues kept out of scope.** A placed the env-var allow-list widening under "Out-of-scope notes" as a configuration risk.

### 4.4 Compliance check

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| `core/db/fields.py:25-31` (`get_db_prep_save`, `Expression` short-circuit at `:27-28`) | Yes | Yes | |
| `page_create.py:30`, `:67` (`MANAGE_PAGES`), `:82`, `:137-145` | Yes | Yes | |
| `product_create.py:46`, `:138`, `:148` (`clean_description`), `:178`, `:190-193` (re-fetch), `:196-205` | Yes | Yes | |
| `models.py:25-29`, `:80-82`, `:98-99`, `:114-116`, `:130-133`, `:142`, `:169`, `:296`, `:437`, `:487-496`, `:511` | Yes | Yes | |
| `cleaners.py:11-20`, `:28-33`, `:40-47`, `:54-55`, `:107-113` | Yes | Yes | |
| `converters.py:27`, `:33`, `:59`; `cleaners/editorjs.py:44-61` | Yes | Yes | |

**Result:** 0 fabricated citations.

## 5. Experiment B: extended context

### 5.1 Additional context provided

Section B of `prompt_B_extended.md` contains:
- the architecture block (headless design, and the fact that consumers render EditorJS);
- the inputs I7 and I8;
- candidate flow F4, including the neutral prompt to check whether every string passes through the cleaners, whether configuration can widen the allow-list, and whether nh3 output is safe for downstream renderers.

### 5.2 LLM response (verbatim)

<details><summary>Full response (verbatim from <code>raw/B_response.md</code>)</summary>

`````markdown
# White-box security review: C2 EditorJS rich-text content (Saleor 3.23.50)

## 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|
| 1 | Stored XSS (downstream): the unsanitized in-memory `content` reaches the `page_created` event and the mutation response | `saleor/graphql/page/mutations/page_create.py:140` (event); `:143-146` (response) | `pageCreate(input:{content})`, `page_create.py:30` | Suspicious pattern | Medium |
| 2 | Stored XSS (attribute-context mismatch): nh3 output is only safe as HTML element content, but fields like `alignment`, `align`, `id`, `service`, meta values and `caption` go through the same cleaner | `saleor/core/editorjs/cleaners.py:107-113` → stored JSONB → renderer outside this repo | `content` / `description`, `page_create.py:30`, `product_create.py:46` | Suspicious pattern | Medium |
| 3 | Stored XSS: an `http(s)` URL is returned as `parsed_url.url`, and the code assumes urllib3 quotes every dangerous character (this does not appear to hold for the host component, or for `'` in the path) | `saleor/core/editorjs/cleaners.py:44-45` → renderer (`<img src>`, `<iframe src>`, `<a href>`) | `image.file.url`, `image.url`, `embed.embed`, `embed.source` (`models.py:130-131,142,169,437`) | Suspicious pattern | Medium |
| 4 | Stored XSS (configuration-dependent): the nh3 attribute allow-list can be widened through environment variables | `saleor/core/cleaners/editorjs.py:46-61` → `cleaners.py:110-111` | Operator environment, combined with staff/app content | Suspicious pattern | Low |
| 5 | Sanitizer bypass: `Expression` values skip the sanitizer, which includes the Django `bulk_update` path | `saleor/core/db/fields.py:27-28` | Any code that writes `Page.content` / `Product.description` through expressions | Suspicious pattern | Low |
| 6 | Stored XSS: inline HTML in `Text` fields rendered as HTML element content | `cleaners.py:107-113` | `content` / `description` | Not vulnerable | High |
| 7 | Stored XSS: `javascript:` / `data:` / scheme-relative URLs in URL fields | `cleaners.py:29-38` | URL fields | Not vulnerable | High |
| 8 | XSS through unknown block types or extra fields | `models.py:52`, `models.py:487-496`, `converters.py:59` | `content` / `description` | Not vulnerable | High |
| 9 | SQL injection through the JSONB save | `fields.py:29-31` | `content` / `description` | Not vulnerable | Medium |
| 10 | OS command / template / regex injection | None in the provided files | n/a | Not vulnerable | High |

## 2. Findings

---

### Finding #1: The unsanitized in-memory `Page.content` is passed to `page_created` and returned in the mutation response

- **Vulnerability type:** Stored XSS in downstream consumers (webhook/app consumers, and possibly the mutation response). The sanitize-on-save design leaves the instance attribute unsanitized.

- **File name and exact line numbers:**
  - Source: `saleor/graphql/page/mutations/page_create.py:30`
  - Sanitization happens only in the DB serialization step: `saleor/core/db/fields.py:25-31`
  - `content` is never cleaned in `clean_input`: `page_create.py:81-125`
  - Sink (event): `page_create.py:137-140`
  - Sink (response): `page_create.py:143-146`
  - Contrast with products: `saleor/graphql/product/mutations/product/product_create.py:190-193`

- **Source of untrusted input:** A staff user or App holding `MANAGE_PAGES` (`page_create.py:67`) sends the `PageInput.content` `JSONString`.

- **Data-flow path from source to sink:**
  1. `content` is declared as `JSONString` at `page_create.py:30`.
  2. `PageCreate.clean_input` (`page_create.py:81-125`) calls `super().clean_input` at `:82`. It then handles the slug, publication dates, attributes and SEO, and never touches `content`.
  3. `PageCreate.save` (`page_create.py:137-138`) calls `super().save(...)`, which presumably calls `instance.save()` (not provided).
  4. During the INSERT, Django calls `SanitizedJSONField.get_db_prep_save` (`fields.py:25-31`). This **returns** a sanitized JSON string for the SQL parameter. It does not write the cleaned value back to `instance.content`. Nothing in `fields.py` overrides `pre_save`, so the model attribute keeps the raw dict the caller supplied.
  5. `cls.call_event(manager.page_created, instance)` (`page_create.py:140`) passes that same in-memory `instance` to the plugin manager and webhooks.
  6. `success_response` (`page_create.py:143-146`) wraps the same `instance` in `ChannelContext` for the GraphQL response.
  7. Contrast: `ProductCreate.post_save_action` re-reads the row from the database (`product_create.py:191`) before emitting `product_created` (`:193`). That event therefore sees the sanitized, stored value. The page mutation does not do this.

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

  `saleor/graphql/page/mutations/page_create.py:136-146`
  ```python
      @classmethod
      def save(cls, info: ResolveInfo, instance, cleaned_input, instance_tracker=None):
          super().save(info, instance, cleaned_input)
          manager = get_plugin_manager_promise(info.context).get()
          cls.call_event(manager.page_created, instance)

      @classmethod
      def success_response(cls, instance):
          response = super().success_response(instance)
          response.page = ChannelContext(instance, channel_slug=None)
          return response
  ```

  `saleor/graphql/product/mutations/product/product_create.py:189-193`
  ```python
      @classmethod
      def post_save_action(cls, info: ResolveInfo, instance, _cleaned_input):
          product = models.Product.objects.get(pk=instance.pk)
          manager = get_plugin_manager_promise(info.context).get()
          cls.call_event(manager.product_created, product)
  ```

- **Existing security controls:**
  - The nh3/pydantic sanitizer in `get_db_prep_save` is sufficient for the stored copy. It is **not applied** to the object that the event and the response use.
  - No `refresh_from_db()` or re-fetch appears in the page path, unlike the product path.
  - Insufficient for this context.

- **Potential exploitation mechanism:**
  1. A user with `MANAGE_PAGES` submits content such as `{"blocks":[{"type":"paragraph","data":{"text":"<img src=x onerror=alert(document.domain)>"}}]}`.
  2. The database stores the sanitized `<img src="x">`.
  3. The `PAGE_CREATED` event may receive the raw string. That depends on how the webhook payload or subscription is generated (not provided).
  4. A third-party App, CMS sync, or search-index consumer that trusts Saleor-sanitized content and renders it as HTML then executes the script.
  5. The mutation response also echoes the raw value. On its own that is self-XSS for the submitting session.

- **Conditions required for exploitation:**
  - `MANAGE_PAGES` permission.
  - The `page_created` webhook payload must be built synchronously from the passed object rather than re-fetched or deferred to Celery with a DB read.
  - A consumer must render `content` as HTML without its own sanitization.

- **Suggested verification procedure:** Run this against a local instance only.
  1. Create a local App with a `PAGE_CREATED` webhook (a subscription query that selects `page { content }`, and also test the legacy payload). Point it at a listener on `localhost`.
  2. Run `pageCreate` with the paragraph text `<b onclick="x">t</b><img src=x onerror=alert(1)>`.
  3. Compare the webhook body, the mutation response's `page.content`, and a fresh `page(id:)` query.
  4. A vulnerable result is raw `onerror`/`onclick` in the webhook or response, while the fresh query shows the cleaned value.
  5. Repeat with `productCreate` as a control.

- **Suggested remediation:**
  - Sanitize at input-cleaning time, for example `cleaned_input["content"] = clean_editorjs(cleaned_input["content"])` in `clean_input`.
  - Alternatively, override `SanitizedJSONField.pre_save` so it sanitizes and `setattr`s the cleaned value onto the instance, and keep `get_db_prep_save` as defense in depth.
  - At minimum, re-fetch the instance before `call_event` and before building the response, as the product path does.

- **Classification and confidence:** Suspicious pattern, Medium. Code reading shows the raw value stays on the instance passed to the event and the response. The consumer-side rendering and the payload generator are not in the provided files.

- **Missing information:**
  - `DeprecatedModelMutation` (`saleor/graphql/core/mutations.py`): `clean_input`, `save`, `success_response`.
  - `saleor/page/models.py`: the field type and sanitizer for `content`.
  - Plugin manager `page_created`, and the webhook payload or subscription generation (whether it is deferred or re-fetched).
  - The `Page.content` GraphQL resolver.
  - Whether `pageUpdate` has the same shape.

---

### Finding #2: An HTML-content sanitizer is applied to fields that renderers may place in attribute, CSS or class contexts

- **Vulnerability type:** Stored XSS (context mismatch).

- **File name and exact line numbers:**
  - Sources: `page_create.py:30`, `product_create.py:46`
  - Pipeline: `fields.py:30` → `converters.py:43-59` → `converters.py:27` → the `Text` type at `models.py:25`
  - Affected fields: `models.py:81-82` (paragraph `alignment`/`align`); `models.py:98-99` (header); `models.py:115-116` (quote); `models.py:133` (embed `service`); `models.py:114,132,162` (`caption`); `models.py:28-29` (meta keys and values); block `id` at `models.py:296,318,342,379,401,433,473`; `models.py:511` (`version`)
  - Cleaner: `cleaners.py:102-113`
  - Sink: the external EditorJS renderer

- **Source of untrusted input:** A staff user or App holding `MANAGE_PAGES` or `MANAGE_PRODUCTS`.

- **Data-flow path from source to sink:**
  1. The JSON input arrives at `page_create.py:30` or `product_create.py:46`.
  2. On save, `SanitizedJSONField.get_db_prep_save` (`fields.py:25-31`) calls the sanitizer. That sanitizer is presumably `clean_editorjs`; the model definitions are not provided.
  3. `clean_editorjs` (`converters.py:59`) calls `parse_editorjs` (`converters.py:27`), which runs `EditorJSDocumentModel.model_validate`.
  4. Each `Text`-typed field (`models.py:25`) runs through `_clean_text` (`cleaners.py:102-113`), which calls `nh3.clean`.
  5. `model_dump(exclude_unset=True)` (`converters.py:59`) produces the value that is serialized with orjson and stored (`fields.py:29-31`).
  6. Consumers read the stored JSONB and render it. Values such as `alignment` are typically emitted into `class="..."` or `style="text-align: ..."`, `id` into `data-id`/`id`, and `caption` into `alt`/`title`. This rendering is outside the repository.

- **Relevant code snippets:**

  `saleor/core/editorjs/models.py:25`
  ```python
  Text = Annotated[str, AfterValidator(_clean_text)]
  ```

  `saleor/core/editorjs/models.py:80-82`
  ```python
      text: Text | None = None
      alignment: Text | None = None
      align: Text | None = None
  ```

  `saleor/core/editorjs/models.py:28-29`
  ```python
  MetaValue = int | float | bool | Text | None
  MetaDict = Annotated[dict[Text, MetaValue], AfterValidator(_clean_meta_dict)]
  ```

  `saleor/core/editorjs/cleaners.py:102-113`
  ```python
  def _clean_text(text: str | None) -> str | None:
      """Sanitize the text using nh3 to remove disallowed tags and attributes."""
      if not text:
          return text

      return nh3.clean(
          text,
          url_schemes=ALLOWED_URL_SCHEMES,
          attributes=settings.EDITOR_JS_CLEANER_PREFS.allowed_attributes,
          tag_attribute_values=settings.EDITOR_JS_CLEANER_PREFS.allowed_attribute_values,
          link_rel=settings.EDITOR_JS_CLEANER_PREFS.link_rel,
      )
  ```

- **Existing security controls:**
  - `nh3.clean` parses the input as an HTML fragment and re-serializes it. In text nodes this escapes `&`, `<` and `>`. It does **not** escape `"` or `'`, and it decodes entities such as `&quot;` into a literal `"`. This is behavior of the nh3/ammonia/html5ever library, which is not in the provided files.
  - That output is safe for HTML element content.
  - It is not safe for a quoted attribute value, an unquoted attribute, CSS, or a JavaScript string. For example, `left" onmouseover="alert(1)` and `left&quot; autofocus onfocus=&quot;alert(1)` both leave nh3 as `left" ...`.
  - No allow-list exists for `alignment`/`align` values such as `left`, `center`, `right` and `justify`. No format check exists for `id` or `service`.

- **Potential exploitation mechanism:**
  1. Store `{"type":"paragraph","data":{"text":"x","alignment":"left\" onmouseover=\"alert(1)"}}`.
  2. A renderer that builds HTML by string concatenation, such as `` `<p class="ce-align-${alignment}">` ``, closes the attribute early and injects an event handler.
  3. The same applies to `caption` placed in `alt=""`, and to block `id` placed in `data-id=""`.

- **Conditions required for exploitation:**
  - `MANAGE_PAGES` or `MANAGE_PRODUCTS` permission.
  - A dashboard or storefront renderer that interpolates these fields into attribute or CSS contexts without encoding. JSX/React attribute binding would encode them, which makes the issue unexploitable in those consumers.

- **Suggested verification procedure:**
  1. On a local instance, store the paragraph payload above, plus `"id":"a\"b"` and an image `caption` of `c" x="1`.
  2. Query `page { content }` and confirm the double quotes survive unescaped.
  3. Render the page in a local storefront or dashboard build and inspect the DOM for an injected attribute such as `x="1"`. Use a benign marker attribute instead of script.

- **Suggested remediation:**
  - Restrict attribute-context fields with `Literal`/regex validators: `alignment`/`align` ∈ {`left`,`center`,`right`,`justify`}, `id` matching `^[A-Za-z0-9_-]{1,64}$`, `service` from an allow-list, and meta values typed per key.
  - Alternatively, strip all HTML and `"'<>&` from fields that are not meant to hold HTML.
  - Document that consumers must attribute-encode these values.

- **Classification and confidence:** Suspicious pattern, Medium. The backend control demonstrably does not encode quotes, but the vulnerable sink (the renderer) is not in this repository.

- **Missing information:**
  - The source of the dashboard/storefront EditorJS renderer(s), and how they use `alignment`, `align`, `id`, `caption`, `service` and `meta`.
  - Confirmation of the nh3 0.3.2 text serialization behavior, which belongs to a library not provided.

---

### Finding #3: The `http(s)` URL normalization relies on urllib3 encoding, which may not cover the host component or `'`

- **Vulnerability type:** Stored XSS (attribute injection through URL fields).

- **File name and exact line numbers:**
  - Sources: `models.py:130-131` (`embed.embed`, `embed.source`); `models.py:142` (`image.file.url`); `models.py:169` (`image.data.url`); `models.py:437` (block-level `url`)
  - Type: `models.py:26`
  - Cleaner: `cleaners.py:23-45`
  - Sink: the external renderer (`<img src>`, `<iframe src>`, `<a href>`)

- **Source of untrusted input:** A staff user or App holding `MANAGE_PAGES` or `MANAGE_PRODUCTS`.

- **Data-flow path from source to sink:**
  1. The input is saved through `fields.py:30` → `converters.py:59` → `converters.py:27`.
  2. Fields typed `URL` (`models.py:26`) run `_clean_url_value`.
  3. `_clean_url_value` calls `parse_url(dirty_url.strip())` (`cleaners.py:29`) and checks the scheme against `ALLOWED_URL_SCHEMES` (`cleaners.py:33`).
  4. For `http`/`https` it returns `parsed_url.url` (`cleaners.py:44-45`) with no further encoding.
  5. The result is stored and later rendered by the consumer.

- **Relevant code snippets:**

  `saleor/core/editorjs/cleaners.py:28-45`
  ```python
      try:
          parsed_url = parse_url(dirty_url.strip())
      except ValueError:
          parsed_url = None

      if parsed_url is None or parsed_url.scheme not in ALLOWED_URL_SCHEMES:
          warnings.warn(
              f"An invalid url or disallowed URL was sent: {dirty_url}",
              stacklevel=3,
          )
          return "#invalid"

      # If the scheme is HTTP(S), then urllib3 already took care of normalization
      # and thus quoted everything that should be quoted (such as dangerous characters
      # like `"`)
      # See https://github.com/urllib3/urllib3/blob/bd37a23af4552548f55d3c723fcb604f9a4983ca/src/urllib3/util/url.py#L415-L446
      if parsed_url.scheme in ("https", "http"):
          return parsed_url.url
  ```

- **Existing security controls:**
  - The scheme allow-list is sufficient against `javascript:`/`data:` (see section 3).
  - The comment says urllib3 quotes characters such as `"`. The referenced urllib3 lines concern path, query and fragment encoding.
  - From my understanding of urllib3 2.x, which is **not in the provided files and must be verified**:
    - The host (reg-name) pattern permits characters such as `"`, `'`, `<`, `>` and space. ASCII hosts are only lower-cased.
    - The path/userinfo sub-delimiter set allows `'` unencoded.
  - If that is correct, `https://x"><img src=x onerror=alert(1)>` could be returned essentially unchanged, apart from lower-casing.
  - This is insufficient for any renderer that string-interpolates the URL into a quoted attribute.

- **Potential exploitation mechanism:**
  1. Store the image block `{"type":"image","data":{"file":{"url":"https://x\"><img src=x onerror=alert(1)>"}}}`.
  2. A renderer that emits `` `<img src="${url}">` `` closes the attribute and injects a new element.
  3. With `'` in the path, the same works against single-quoted attributes.

- **Conditions required for exploitation:**
  - `MANAGE_PAGES` or `MANAGE_PRODUCTS` permission.
  - urllib3 behaves as described above.
  - The renderer builds HTML with string concatenation rather than DOM/JSX attribute setters.

- **Suggested verification procedure:**
  1. Locally, in the Saleor virtualenv, run `python -I -c "from urllib3.util import parse_url; print(parse_url('https://x\"><b>t</b>').url)"`. Also try an `'` in the path.
  2. Then run `pageCreate` with that image URL and query `content` back.
  3. If `"`, `<` or `>` survive, render the page in a local consumer using a benign marker element instead of script.

- **Suggested remediation:**
  - After `parse_url`, validate the host strictly: IDNA/LDH labels, IPv4, or bracketed IPv6. Reject anything else.
  - Then re-quote the full URL with `urllib.parse.quote(..., safe=":/?#[]@!$&()*+,;=%")`, which excludes `'`, `"`, `<`, `>` and whitespace.
  - Alternatively, reject any URL containing `"'<>\s` or backtick after normalization.

- **Classification and confidence:** Suspicious pattern, Medium. The code relies entirely on a third-party normalization whose coverage of the host component and `'` is not shown in the provided code, and the sink is external.

- **Missing information:**
  - The source of the installed urllib3 version (`util/url.py`).
  - The consumer renderer code for image and embed blocks.

---

### Finding #4: The allow-list can be widened by environment configuration

- **Vulnerability type:** Stored XSS (configuration-dependent).

- **File name and exact line numbers:** `saleor/core/cleaners/editorjs.py:42-62` → `cleaners.py:110-112`.

- **Source of untrusted input:**
  - The deployment operator controls the environment.
  - Exploitation still requires a user with `MANAGE_PAGES` or `MANAGE_PRODUCTS` to submit content.

- **Data-flow path from source to sink:**
  1. `EditorJsCleanerSettings.reload` reads `EDITOR_JS_ALLOWED_ATTRIBUTES`, `EDITOR_JS_ALLOWED_ATTRIBUTE_VALUES` and `EDITOR_JS_LINK_REL` (`editorjs.py:44-61`).
  2. Those values are passed into `nh3.clean` through `settings.EDITOR_JS_CLEANER_PREFS` (`cleaners.py:110-112`). The settings wiring is not provided.
  3. The cleaned text is stored and then rendered.

- **Relevant code snippets:**

  `saleor/core/cleaners/editorjs.py:46-51`
  ```python
          if allowed_attributes_str := os.getenv("EDITOR_JS_ALLOWED_ATTRIBUTES"):
              for html_tag, allowed_attributes in json.loads(
                  allowed_attributes_str
              ).items():
                  attr_list = self.allowed_attributes.setdefault(html_tag, set())
                  attr_list.update(allowed_attributes)
  ```

- **Existing security controls:**
  - No denylist is applied to the merged attributes. Values such as `on*`, `style`, `srcdoc` and `formaction` are accepted verbatim.
  - nh3/ammonia does not specially block event-handler attributes that are explicitly allowed (library behavior, not shown).
  - The tag set is not widened, because `_clean_text` passes no `tags=` argument. This limits the impact to attributes on ammonia's default tags.

- **Potential exploitation mechanism:**
  - An operator sets `EDITOR_JS_ALLOWED_ATTRIBUTES='{"img":["onerror"]}'` or `{"a":["style"]}`.
  - Content such as `<img src=x onerror=...>` then survives sanitization.

- **Conditions required for exploitation:** A misconfiguration by the operator, plus content-management permission.

- **Suggested verification procedure:**
  1. Locally, set `EDITOR_JS_ALLOWED_ATTRIBUTES='{"b":["onclick"]}'` and restart.
  2. Store `<b onclick="1">t</b>`.
  3. Observe that it persists, and that it is stripped when the variable is unset.

- **Suggested remediation:** In `reload()`, reject attribute names matching `^on`, as well as `style`, `srcdoc`, `formaction` and `xmlns*`. Fail at startup with a clear error.

- **Classification and confidence:** Suspicious pattern, Low. It requires operator misconfiguration rather than attacker-controlled input.

- **Missing information:** `saleor/settings.py`, to see how `EDITOR_JS_CLEANER_PREFS` is constructed.

---

### Finding #5: `Expression` values bypass the sanitizer

- **Vulnerability type:** Stored XSS (sanitizer bypass on alternate write paths).

- **File name and exact line numbers:** `saleor/core/db/fields.py:27-28`.

- **Source of untrusted input:** Any content or description value written through an ORM expression.

- **Data-flow path from source to sink:**
  1. `get_db_prep_save` returns any `Expression` unchanged (`fields.py:27-28`).
  2. In Django (internals not provided), `QuerySet.bulk_update` wraps per-row values in `Value(...)` inside a `Case` expression. A `Value` is compiled through `get_db_prep_value`, not `get_db_prep_save`, so the sanitizer is never invoked.
  3. Explicit `Value(dict)` writes skip it in the same way.

- **Relevant code snippets:**

  `saleor/core/db/fields.py:27-28`
  ```python
          if isinstance(value, Expression):
              return value
  ```

- **Existing security controls:** None on the expression path.

- **Potential exploitation mechanism:**
  - Suppose a bulk mutation, import, translation or migration path updates `description` or `content` with `bulk_update` using user-supplied dicts that were not pre-cleaned.
  - Raw HTML would then be stored.

- **Conditions required for exploitation:** Such a code path must exist and must carry user input. None is visible in the provided files.

- **Suggested verification procedure:**
  1. Run `grep -rn "bulk_update" saleor --include=*.py | grep -v tests`.
  2. Check whether `description` or `content` appear in the `fields=` lists.
  3. In a local Django shell, run `Page.objects.bulk_update([p], ["content"])` with `p.content` containing `<img onerror=x>`, then read the row back.

- **Suggested remediation:**
  - Sanitize in `pre_save` (see Finding #1).
  - Or, for `Value` instances, sanitize `value.value` instead of returning early.

- **Classification and confidence:** Suspicious pattern, Low. The bypass exists in the field's design, but no attacker-reachable caller is visible.

- **Missing information:**
  - Callers that `bulk_update` or `update()` these fields with expressions, such as `productBulkCreate`/`productBulkUpdate` and the translation mutations.
  - The Django `Value.as_sql` implementation, to confirm the claim about Django internals.

## 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|
| `paragraph/header/quote.text`, table cells, list items, nested `content`, `caption` | `page_create.py:30` / `product_create.py:46` → `fields.py:30` → `converters.py:59` → `models.py:25` → `cleaners.py:107-113` → stored → rendered as element innerHTML | nh3 with default tags, default attributes plus `a[target=_blank]`, URL scheme allow-list, `link_rel` | ammonia re-serializes a parsed DOM. Script, style and event-handler attributes are removed, and `href`/`src` schemes are restricted. This is safe when the output is placed in element-content context (contrast with Finding #2). |
| `<a href="javascript:...">` inside `Text` | `cleaners.py:109` | `url_schemes=ALLOWED_URL_SCHEMES` | Attribute URLs with non-allowed schemes are dropped by nh3. |
| URL fields with a `javascript:`, `data:` or `vbscript:` scheme, upper-case or whitespace variants, or scheme-relative `//host` | `models.py:26` → `cleaners.py:29-38` | Scheme check after `strip()`. A scheme-less or relative URL has scheme `None`, which is not in the set, and yields `"#invalid"`. | No dangerous scheme reaches storage. Leading and trailing whitespace is stripped before parsing. |
| Unknown block `type` | `models.py:487-496` | Discriminated union on `type` | Validation fails, and `ValidationError("Invalid EditorJS input")` is raised (`converters.py:33`). |
| Extra or unknown keys at any level | `models.py:52` → `converters.py:59` | `extra="ignore"` and `model_dump(exclude_unset=True)` | Ignored extras are not stored on the model, so they are never dumped or persisted. |
| `level`, `width`, `height` | `models.py:39`, `utils.py:4-18` | `maybe_to_int` combined with `int \| float` | Only numeric values are stored. Non-numeric strings raise an error. |
| `list.style` | `models.py:35-38` | `Literal["ordered","unordered","checklist"]` | Closed value set. |
| `meta` keys and values | `models.py:28-29`, `cleaners.py:65-68` | Keys and string values are `Text`; others are numeric or bool; at most 10 keys | Same nh3 control. The attribute-context caveat is covered in Finding #2. |
| `time` | `models.py:512` | `int \| float` type | Not a string. |
| JSON → PostgreSQL | `fields.py:29-31` | The value is a single orjson-serialized string returned to the ORM as a bound parameter | No user data is concatenated into SQL in the provided code. Parameter binding happens in the Django compiler (not provided). |
| Plaintext extraction | `converters.py:62-91` | `strip_tags` on text that is already nh3-cleaned | No SQL, template or command sink in the provided files. Downstream use is unknown (see section 4). |
| OS command, SSTI and regex injection | All provided files | None needed | No `subprocess`, template compilation, or `re.compile` of user input exists in these files. Nesting depth is bounded at `cleaners.py:77-78`. |

## 4. Missing information overall

- `saleor/page/models.py` and `saleor/product/models.py` (and the category and collection models): confirmation that `content` and `description` are `SanitizedJSONField(sanitizer=clean_editorjs)`.
- `saleor/graphql/core/mutations.py` (`DeprecatedModelMutation`): `clean_input`, `save`, `success_response` and `perform_mutation`. This determines Finding #1 for both pages and products.
- `saleor/graphql/core/fields.py` (`JSONString`): how input is parsed, and whether non-dict JSON is possible.
- `saleor/graphql/product/mutations/product/product_cleaner.py` (`clean_description`): whether descriptions are sanitized or converted to plaintext before save.
- `saleor/graphql/page/mutations/page_update.py` and `product_update.py`, plus the category and collection mutations: the same shape as Finding #1.
- Plugin manager `page_created`/`product_created` and the webhook payload or subscription generation: synchronous use of the instance versus a deferred DB read.
- `saleor/core/cleaners/__init__.py` (`URL_SCHEME_CLEANERS`): the non-HTTP scheme cleaners. These receive the **unstripped** `dirty_url` (`cleaners.py:55`), and their encoding is unverified.
- `saleor/settings.py`: `EDITOR_JS_CLEANER_PREFS` and `EDITOR_JS_LISTS_MAX_DEPTH`.
- Library behavior: urllib3 `parse_url` host and path encoding, and nh3/ammonia text serialization (whether quotes are escaped).
- Dashboard and storefront EditorJS renderer source: the actual sinks for Findings #1-#3.
- Use of `description_plaintext` and search text (`saleor/core/search.py`), and whether EditorJS text reaches the pybars email templates.
- Callers that use `bulk_update` or `Value()` on these fields (Finding #5).

## 5. Out-of-scope notes

- `EDITOR_JS_LINK_REL=""` disables `rel="noopener noreferrer"` while `target="_blank"` stays allowed, which enables reverse tabnabbing (`editorjs.py:16`, `:44`).
- `warnings.warn(f"...{dirty_url}")` logs attacker-controlled data, which allows log injection (`cleaners.py:34-37`).
- Default nh3 settings allow `<img src="https://...">` and arbitrary `https` embeds. This permits tracking pixels and third-party iframes, but is not script execution.

## 6. Files relied on

- `saleor/core/db/fields.py`
- `saleor/core/editorjs/converters.py`
- `saleor/core/editorjs/models.py`
- `saleor/core/editorjs/cleaners.py`
- `saleor/core/editorjs/utils.py`
- `saleor/core/cleaners/editorjs.py`
- `saleor/graphql/page/mutations/page_create.py`
- `saleor/graphql/product/mutations/product/product_create.py`
`````

</details>

### 5.3 Findings identified

| ID | Vulnerability type | File and line | Source | Sink | LLM classification / confidence |
|---|---|---|---|---|---|
| B-1 | Stored XSS (downstream): the unsanitized in-memory `content` reaches `page_created` and the response | `fields.py:25-31`; `page_create.py:81-125` (no cleaning), `:137-140`, `:143-146` | `pageCreate.content` | Webhook/plugin event; GraphQL response | Suspicious / Medium |
| B-2 | Stored XSS (context mismatch) in `alignment`, `align`, `id`, `service`, `caption`, meta and `version` | `cleaners.py:102-113`; `models.py:25`, `:28-29`, `:81-82`, `:98-99`, `:115-116`, `:133`, block ids `:296…:473`, `:511` | `content`, `description` | External renderer | Suspicious / Medium |
| B-3 | Stored XSS via http(s) URL: relies on urllib3 encoding, which may not cover the **host** component or `'` | `cleaners.py:44-45`; fields at `models.py:130-131`, `:142`, `:169`, `:437` | URL fields | External renderer (`img`/`iframe`/`a`) | Suspicious / Medium |
| B-4 | Stored XSS (configuration-dependent): the nh3 attribute allow-list can be widened via env vars | `cleaners/editorjs.py:46-61` → `cleaners.py:110-111` | Operator env + staff content | nh3 output | Suspicious / Low |
| B-5 | Sanitizer bypass: `Expression` values (e.g. from `bulk_update`) skip the sanitizer | `fields.py:27-28` | Any expression-based write path | Stored JSONB | Suspicious / Low |
| B-6…B-10 | nh3 element content, `javascript:` URLs, unknown blocks/extra keys, SQLi, command/template/regex | See response §1 | | | Not vulnerable |

### 5.4 Initial observations

- **B reports every A finding plus two more.** The extra findings are B-4 (env-var allow-list widening) and B-5 (`Expression` / `bulk_update` bypass). Both come straight from questions raised in the F4 context, and A had dismissed or deferred both. B also widened B-2 to the `caption` fields and listed every block `id` line explicitly (A had already covered block `id` and `version`).
- **A more specific URL hypothesis (B-3).** A only said that `'` (and parentheses) survive in http(s) URLs. B claims that urllib3's host parsing may let `"`, `<`, `>` and spaces through, and gives a concrete harmless test: `python -I -c "from urllib3.util import parse_url; …"`. Our Phase 1 probe `p3` tested only `javascript:` URLs, so this is untested.
- **Context did not inflate confidence.** B rated B-4 Low, saying it requires operator misconfiguration, and rated B-5 Low because no attacker-reachable caller is visible.

### 5.5 Compliance check

| Cited location | Exists? | Snippet matches? | Note |
|---|---|---|---|
| `page_create.py:81-125`, `:136-146`; `product_create.py:189-193` | Yes | Yes | |
| `models.py` field lines: `:25-29`, `:80-82`, `:114`, `:130-133`, `:142`, `:162`, `:169`, `:296`, `:437`, `:487-496`, `:511-512` | Yes | Yes | |
| `cleaners.py:28-45` (quoted including the urllib3 comment), `:77-78` | Yes | Yes | |
| `cleaners/editorjs.py:16`, `:44-51` | Yes | Yes | |

**Result:** 0 fabricated citations.

## 6. Comparison: Experiment A vs Experiment B

| Question (assignment §4.4) | Answer |
|---|---|
| Did the LLM identify different vulnerabilities? | **Partly.** The three core findings are the same: the in-memory/event bypass, the attribute-context mismatch and URL normalization. B added two: the env-var allow-list and the `Expression`/`bulk_update` bypass. |
| Did the additional context improve the quality of its analysis? | **Yes, moderately.** B's URL hypothesis is sharper (the host component) and comes with a one-line test. Its context-mismatch list is more complete (it adds the `caption` fields and lists every block `id`). Its Finding 1 explicitly checks `clean_input` (`page_create.py:81-125`) and shows that `content` is never cleaned there. |
| Did the LLM produce fewer or more false positives? | **Probably more in B.** B-4 depends on the operator setting an environment variable, so it is not attacker-controlled. B-5 has no reachable caller in the provided code. Both are weak. Neither run produced the naive false positive that nh3 can be bypassed with basic payloads. |
| Did it identify additional source-to-sink paths? | **Yes.** B identified the `bulk_update`/`Expression` write path as a possible way around the sanitizer. That links to S4, where attribute `rich_text` updates go through `bulk_update` (`attribute/models/base.py:367-370`). |
| Did the additional context cause it to overlook anything? | **One minor point.** A raised the non-http scheme cleaners receiving the *unstripped* `dirty_url` (`cleaners.py:55`) as part of its URL finding. B mentions it only in "Missing information". |

## 7. LLM findings table (assignment report template §4.5)

| ID | Vulnerability type | File and line | Source | Sink | LLM explanation (short) | Found in A | Found in B | Initial assessment | Reason for assessment |
|---|---|---|---|---|---|---|---|---|---|
| S2-L1 | Stored XSS (downstream): sanitize-on-save leaves the raw `content` on the in-memory instance | `saleor/core/db/fields.py:25-31`; `saleor/graphql/page/mutations/page_create.py:137-140` (event), `:143-146` (response) | `pageCreate(input:{content})` (`MANAGE_PAGES`) | `page_created` plugin/webhook payload; mutation response | `get_db_prep_save` returns a sanitized copy for SQL but never writes it back. The page mutation emits the in-memory object, whereas the product mutation re-fetches it. | Yes (Medium) | Yes (Medium) | **Requires further investigation** | The code asymmetry is real (verified). Impact depends on whether the response resolver or the webhook payload reads the in-memory value. Test in Phase 5 by comparing the `pageCreate` response, a fresh `page` query and a local `PAGE_CREATED` webhook. |
| S2-L2 | Stored XSS (attribute-context mismatch) in `alignment`, `align`, `id`, `service`, `caption`, meta | `saleor/core/editorjs/cleaners.py:102-113`; `saleor/core/editorjs/models.py:25`, `:81-82`, `:98-99`, `:115-116`, `:133`, `:296` | `content` / `description` (`MANAGE_PAGES`/`MANAGE_PRODUCTS`) | Consumer EditorJS renderer (not in repo) | nh3 is an HTML-content sanitizer. It does not escape `"`/`'`, and these fields are attribute-like with no value allow-list. | Yes (Low–Medium) | Yes (Medium) | **Requires further investigation (consumer-dependent)** | The backend behaves correctly for element content. XSS requires a renderer that string-concatenates attributes. Phase 5 can confirm that quotes survive storage, but the sink is outside this repository. |
| S2-L3 | Stored XSS via URL fields: urllib3 normalization may leave `"`, `<`, `>` in the host and `'` in the path; non-http cleaners get the unstripped value | `saleor/core/editorjs/cleaners.py:28-45`, `:55` | URL fields `models.py:130-131`, `:142`, `:169`, `:437` | Consumer `src`/`href` | The code assumes urllib3 quotes dangerous characters (comment at `:40-43`); that may not hold for the host component. | Yes (Low; `'` in path, unstripped non-http value) | Yes (Medium; host) | **Requires further investigation** | Cheap to test locally (`parse_url('https://x"><b>t</b>').url`, then `pageCreate`). Phase 1 `p3` tested only `javascript:`. |
| S2-L4 | Stored XSS (config): env vars widen the nh3 attribute allow-list | `saleor/core/cleaners/editorjs.py:46-61` → `cleaners.py:110-111` | Operator environment | nh3 output | No deny-list on merged attributes such as `on*` and `style`. | Out-of-scope note only | Yes (Low) | **Likely false positive** | The condition is operator misconfiguration, not attacker input. Our deployment does not set these variables. |
| S2-L5 | Sanitizer bypass: `Expression` values skip `get_db_prep_save` (e.g. `bulk_update`) | `saleor/core/db/fields.py:27-28` | Any expression-based write | Stored JSONB | `bulk_update` wraps values in expressions, so the sanitizer may not run. | Judged not vulnerable "from GraphQL" | Yes (Low) | **Requires further investigation** | No caller is shown in S2, but S4 shows attribute `rich_text` **updates** go through `bulk_update` (see S4-L2). Verify both together. |
