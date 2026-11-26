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