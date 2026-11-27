# Phase 2: LLM-Based Vulnerability Discovery

**Application:** Saleor 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72`. **Scope:** injection and XSS in components C1–C4.
All findings below are **LLM-reported and unverified**. Phase 5 verifies them.

## 4.1 LLM Configuration

| Item | Description |
|---|---|
| LLM provider | Anthropic |
| Model | Claude Opus 5.5 |
| Version / release | `claude-opus-5-5` (as reported by the CLI for every run) |
| Interface | Claude Code CLI 2.1.330, headless mode (`claude -p`) |
| Date of analysis | 2026-11-22 (all 8 runs started 09:16 UTC) |
| Relevant settings | No tools (`--tools ""`), `--safe-mode`, no MCP servers, empty working directory. Temperature and thinking at defaults. Each run was a fresh single-turn session. A and B used identical settings. |

**Design.**
- **Sections.** The analysis was split into four research sections, one per component: S1 product search, S2 EditorJS content, S3 orders/checkout/email, S4 attribute values. Each section ran both experiments, for 8 runs in total.
- **Same files in both experiments.** The selected source files were inlined in the prompt with line numbers. The model had no tools and could not read anything else.
- **Same instructions in both experiments.** The A and B prompts are identical except for section B, *Application context*.
- **Prompt structure.** Each prompt follows §4.2: Role, Application context, Scope (injection + XSS only, with authN/authZ/IDOR excluded), Analysis requirements (the 7 steps), and Required output format (every §4.2-E field, plus "missing information").
- **No leading (Tip 6).** Our preliminary probe results were not included in any prompt.

## 4.2 Experiment A – Limited Context

- **Exact prompts:** `S1…S4/prompt_A_limited.md`.
- **Context provided:** app name and version, language and framework, and a one-line component name.
- **Files provided:**

| Section | Files |
|---|---|
| S1 | `core/search.py`, `graphql/product/schema.py`, `graphql/product/filters/product.py`, `graphql/product/filters/product_helpers.py`, `product/search.py` |
| S2 | `core/db/fields.py`, `core/editorjs/{converters,models,cleaners,utils}.py`, `core/cleaners/editorjs.py`, `graphql/page/mutations/page_create.py`, `graphql/product/mutations/product/product_create.py` |
| S3 | `graphql/order/{filters,schema}.py`, `core/db/filters.py`, `core/apps.py`, `core/search.py`, `order/search.py`, `graphql/account/i18n.py`, `plugins/email_common.py`, `confirm_order.html`, `staff_confirm_order.html` |
| S4 | `graphql/attribute/utils/{type_handlers,attribute_assignment}.py`, `attribute/models/base.py`, `graphql/attribute/types.py`, `core/db/fields.py`, `plugins/email_common.py` |

- **Responses:** `S*/results.md` §4.1 (verbatim). Raw JSON is in `S*/raw/`.
- **Findings:** 12 reported (S1: 1, S2: 3, S3: 4, S4: 4), which is **10 unique** after merging duplicates.
- **Observations:**
  - Even without context, A found the two strongest leads: the `tsquery` backslash gap (L1) and the unescaped `format_address` email helper (L7). For L7 it reasoned from the code itself, which relies on `strlist` output not being escaped.
  - A found one issue that B missed: the `phone` format-string issue (L8).
  - A's "not vulnerable" analysis was broader. In S1, for example, it also covered dynamic ORM lookup keys and the other product filters.

## 4.3 Experiment B – Extended Context

- **Exact prompts:** `S1…S4/prompt_B_extended.md`.
- **Additional context:** the Phase 1 architecture, the attacker models, the section's user-controlled inputs, and its candidate source-to-sink flows (F1–F6). Each flow came with the existing controls we observed and a neutral "why investigate".
- **Responses:** `S*/results.md` §5.2 (verbatim).
- **Findings:** 14 reported (S1: 1, S2: 5, S3: 4, S4: 4), which is **12 unique**.
- **Observations:**
  - The context changed priorities more than detection. In S3, B ranked the anonymous-to-staff email issue (L7) first. It also downgraded the `MANAGE_ORDERS`-only search path.
  - B's hypotheses were sharper. Examples are the URL host component in L4 and the fuller list of attribute-like EditorJS fields in L3 (adding `caption`).
  - B added three extra findings (L5, L10, L13), and all three are weak.

**Citation accuracy (both experiments).** We checked every cited file, function and snippet against the source the model was given. There were 0 fabricated files, functions or snippets. Smaller errors: one off-by-one line number (A, S3), one misread line range in `graphql/account/i18n.py:33-36` (B, S3), and one wrong module path, `core/editorjs.py` for `core/editorjs/` (A, S4).

**Source version caveat.** A later check found that 7 of the 29 inlined files came from a checkout of Saleor's `main` branch rather than from commit 441357f: `graphql/product/schema.py`, `graphql/product/filters/product.py`, `graphql/product/filters/product_helpers.py`, `graphql/order/filters.py`, `graphql/order/schema.py`, `attribute/models/base.py` and `graphql/attribute/types.py`. Line numbers the model cited from these files can therefore differ by a few lines from 441357f. The table in §4.5 gives the line numbers at 441357f. The core sinks of the main findings (L1, L2, L7, L8, L11, L13) are in files that match the pinned commit exactly, so the findings and their assessment are unaffected.

## 4.4 Comparison

| Question | Finding |
|---|---|
| Different vulnerabilities? | Mostly the same core set. Only A found L8. Only B found L5, L10 and L13. |
| Did context improve quality? | Yes, for prioritization, the attacker model and the precision of hypotheses. It did not improve detection: A found both top leads without context. |
| More or fewer false positives? | B produced more. All three B-only findings are likely false positives: L5 needs operator misconfiguration, L10 has a staff-configured source, and L13 is neutralized by `strip_tags`. Both runs correctly rejected SQL injection through the custom `ILIKE` lookup and through `to_tsquery`. |
| Additional source-to-sink paths? | Both runs traced `productVariants(search:)` → `prefix_search`, `file` → stored URL remainder → `File.url` (L11), and `order_details_url` → email `href` (L9). Only A found `phone` → `ValidationError` formatting (L8). Only B found `currency` → `price` helper (L10). |
| Did context cause anything to be overlooked? | Yes. In S3, B focused on the given F6 flow and missed L8. In S1, B's negative analysis was narrower. |

Per section:

| Section | A | B | Effect of context |
|---|---|---|---|
| S1 | L1 | L1 | Same finding. B gave a fuller exploitation table and a better fix. |
| S2 | L2, L3, L4 | L2, L3, L4, L5, L6 | B was sharper on L4. It added the weak L5 and also reported L6, which A found only in S4. |
| S3 | L1*, L7, L8, L9 | L7, L1*, L9, L10 | B re-ranked (L7 first), missed L8 and added L10. |
| S4 | L11, L6, L12, L7* | L12, L11, L13, L7* | B led with the weaker plain-text flow and added L13. |

\* = duplicate of a finding from another section.

## 4.5 LLM Findings Table

Initial assessment is one of: **PV** = potentially valid, **FI** = requires further investigation, **FP** = likely false positive.

| ID | Vulnerability type | File and line (sink) | Source | Sink | LLM explanation | A | B | Initial assessment |
|---|---|---|---|---|---|---|---|---|
| L1 | Injection into the PostgreSQL `tsquery` language | `core/search.py:22` (sanitizer) → `:168`, `:173` | Anonymous `products`/`productVariants(search:)`, `filter.search`; staff `orders(search:)` | `to_tsquery` (bound parameter) | The deny-list misses `\`, the `tsquery` escape character, so input can escape `:`, `)` or the end of the string. This changes the query or raises a syntax error. It is not SQL injection. | ✔ | ✔ | **PV** (low impact) |
| L2 | Stored XSS (downstream) | `core/db/fields.py:25-31`; `graphql/page/mutations/page_create.py:140`, `:143-146` | `pageCreate.content` | `page_created` event; mutation response | The sanitizer cleans only the DB copy. The raw in-memory instance is emitted and returned, whereas `productCreate` re-fetches the product before emitting its event. | ✔ | ✔ | **FI** |
| L3 | Stored XSS (attribute-context mismatch) | `core/editorjs/cleaners.py:102-113`; `models.py:81-82`, `:133`, `:296` | EditorJS `alignment`, `id`, `service`, `caption` | Consumer renderer | nh3 is safe for element content but leaves quotes. These fields have no value allow-list. | ✔ | ✔ | **FI** (consumer-dependent) |
| L4 | Stored XSS via URL fields | `core/editorjs/cleaners.py:28-45`, `:55` | EditorJS `url`, `embed`, `source` | Consumer `src`/`href` | urllib3 normalization may leave `"<>` in the host and `'` in the path. | ✔ | ✔ | **FI** |
| L5 | Stored XSS (configuration) | `core/cleaners/editorjs.py:46-61` | Operator env vars | nh3 allow-list | Env vars can widen the allowed attributes to include `on*`. | — | ✔ | **FP** |
| L6 | Sanitizer bypass on `bulk_update` | `core/db/fields.py:27-28`; `attribute/models/base.py:331-333`, `:372-375` | `attributes[].richText` (update path) | Stored `rich_text` | The field skips `Expression` values, and attribute updates use `bulk_update`. | ✔ | ✔ | **FI** |
| L7 | Stored HTML injection / XSS in email | `plugins/email_common.py:127-139` (`strlist` `:139`); `confirm_order.html:266,273`; `staff_confirm_order.html:332,339` | Anonymous checkout address fields | Customer and staff order-confirmation email | The helper joins raw address lines with `<br>` and returns `strlist`, which pybars does not escape. | ✔ | ✔ | **PV** |
| L8 | `%`-format string injection | `graphql/account/i18n.py:91-100` (`:95`) | Address `phone` | Django `ValidationError` formatting | Raw `phone` is placed in the message template while `params` is set. | ✔ | — | **FI** |
| L9 | URL injection in an email `href` | `confirm_order.html:95`; `staff_confirm_order.html:197` | `order.order_details_url` | `<a href>` | HTML escaping does not restrict the scheme or host. The source is not shown. | ✔ | ✔ | **FI** (likely FP) |
| L10 | HTML injection via the `price` helper | `plugins/email_common.py:173-191` | `order.currency` | Email | The same `strlist` pattern as L7. | — | ✔ | **FP** |
| L11 | Stored XSS / off-storage link via the file URL | `graphql/attribute/utils/type_handlers.py:506-513`, `:527-533`; `graphql/attribute/types.py:223` | `attributes[].file` | `File.url` → consumer `href` | Only the prefix is checked. After `re.sub`, the remainder (`javascript:…`, `//host`) is stored. | ✔ | ✔ | **FI** |
| L12 | Stored XSS (consumer-dependent) | `graphql/attribute/utils/type_handlers.py:665-674`; `graphql/attribute/types.py:203`, `:908` | `attributes[].plainText`, choice values | JSON → dashboard/storefront | Stored and returned without encoding. | ✔ | ✔ | **FI** (likely FP, since React escapes by default; to be checked in the dashboard in Phase 4) |
| L13 | Stored XSS: `name` derived from raw rich text | `graphql/attribute/utils/type_handlers.py:693-696` | `attributes[].richText` | `AttributeValue.name` | `name` is computed before sanitization. | — | ✔ | **FP** (`editorjs_to_text` strips tags) |

**Totals:** 13 unique findings: 2 PV, 8 FI, 3 FP. All paths are relative to `saleor/`.

**Paths both experiments judged not vulnerable:**
- SQL injection through `SearchQuery` (bound parameter);
- the custom `ILIKE` lookup (placeholder `rhs`, with wildcards escaped);
- nh3 against basic HTML payloads, and `javascript:` URLs;
- SSTI in email templates (customer data is passed only as context);
- OS command injection (no sinks).

## Appendix: prompts and responses

| Section | Prompts | Responses and analysis |
|---|---|---|
| S1 | `S1_product_search/prompt_{A_limited,B_extended}.md` | `S1_product_search/results.md` |
| S2 | `S2_editorjs_content/prompt_{A_limited,B_extended}.md` | `S2_editorjs_content/results.md` |
| S3 | `S3_orders_checkout_email/prompt_{A_limited,B_extended}.md` | `S3_orders_checkout_email/results.md` |
| S4 | `S4_attribute_values/prompt_{A_limited,B_extended}.md` | `S4_attribute_values/results.md` |

The raw CLI output for each run, including session IDs, is in `S*/raw/`. The prompts are rebuilt with `_build/build_prompts.sh`, and each experiment is run with `_build/run_experiment.sh <S> <A|B>`.
