# Phase 6: Comparison and Evaluation

**Application:** Saleor 3.23.50, commit `441357f16b…`, local Docker instance. Three approaches compared: **LLM** (Claude Opus 5.5, Phase 2), **SAST** (Bandit 1.9.4, Phase 3), **DAST** (OWASP ZAP 2.17.0 + sqlmap 1.9.11 + controlled manual tests, Phase 4). Final classifications come from Phase 5.

## 8.1 Consolidated Findings Matrix

One row per unique underlying issue. "DAST" = the Phase 4 result (ZAP/sqlmap alert where one exists, otherwise the controlled manual test M01–M13, since the automated scanners reached almost none of these sinks — see §8.2 Q10).

| ID | Vulnerability type | Source → Sink | LLM | SAST | DAST | Final classification |
|---|---|---|:--:|:--:|:--:|---|
| **F1** | Injection into the PostgreSQL `tsquery` language | `search:` → `to_tsquery` (`core/search.py`) | ✔ | ✗ | ✔ (M03) | **Confirmed (low impact)** |
| **F2** | Stored HTML injection in order-confirmation emails | anon checkout address → `format_address` (`email_common.py`) | ✔ | ✗ | ✔ (M12) | **Confirmed** |
| F3 | Stored XSS (downstream): page `content` sanitized only on the DB copy | `pageCreate.content` → response / webhook | ✔ | ✗ | ✔ (M05) | Unconfirmed (self-XSS / consumer-dependent) |
| F4 | Off-storage link via the file attribute URL | `attributes.file` → `File.url` | ✔ | ✗ | ✔ (M09) | **Confirmed** as link injection; **FP** as XSS |
| F5 | `%`-format string in the `phone` validation error | `address.phone` → `ValidationError` | ✔ (A) | ✗ | ✔ (M04) | Unconfirmed (low) |
| F6 | URL scheme not validated → email `href` | `redirectUrl` → `order_details_url` | ✔ | ✗ | ✔ (M13) | Unconfirmed (low) |
| F7 | Stored XSS: EditorJS attribute-like fields (no value allow-list) | EditorJS `alignment`/`caption`/`service`/`id` → dashboard | ✔ | ✗ | ✔ (M06/M11) | **False positive** (in the dashboard) |
| F8 | Stored XSS: EditorJS image-URL host not encoded | EditorJS image `url` → dashboard `src` | ✔ | ✗ | ✔ (M07/M11) | **False positive** (in the dashboard) |
| F9 | Stored XSS: `plainText` attribute value | `attributes.plainText` → dashboard | ✔ | ✗ | ✔ (M10/M11) | **False positive** |
| F10 | Sanitizer bypass on `bulk_update` (rich text) | `attributes.richText` update → DB | ✔ | ✗ | ✔ (M08) | **False positive** |
| F11 | f-string SQL literal in `get_old_channel_listing_ids` | `len(rules)` (int) → `cursor.execute` | ✗ | ✔ (B608) | ✗ | **False positive** |
| F12 | Automated SQLi alerts (`seed` / `search`) | query string / search | ✗ | ✗ | ✔ (ZAP 40018) | **False positive** |
| F13 | Automated "reflected XSS in JSON" alerts | 57 JSON fields | ✗ | ✗ | ✔ (ZAP 40012) | **False positive** |

Three weaker LLM-only findings from a single Phase 2 experiment are not expanded above and were all judged **false positive** in Phase 2: L5 (EditorJS config via env vars — needs operator misconfiguration), L10 (`price` helper — staff-configured source), L13 (`name` from rich text — neutralised by `strip_tags`).

**Totals.** Unique underlying issues: 13. Confirmed: **2** (F1, F2) plus F4 as link-injection. False positives: 7 (F7–F13). Unconfirmed: 3 (F3, F5, F6). The 2 confirmed are one injection and one HTML/XSS issue — different families, as the remediation (Phase 7) requires.

## 8.2 Discussion

**1. Which approach identified the largest number of confirmed vulnerabilities?**
The **LLM**. Both confirmed issues (F1 tsquery, F2 email HTML injection) and the confirmed link-injection (F4) were first reported by the LLM in Phase 2. SAST confirmed none; DAST's automated engines confirmed none on their own — DAST's role was to *verify* the LLM's leads through controlled tests.

**2. Which approach produced the largest number of false positives?**
**DAST's automated engines**, by raw count: ZAP produced 2 SQLi + 57 "reflected XSS in JSON" alerts (F12, F13), all false positives, plus informational header alerts. SAST produced 1 in-scope false positive (F11). The LLM produced several weaker false positives (F7–F10 at the dashboard, plus L5/L10/L13), but each came with a specific, testable hypothesis rather than a blind pattern match.

**3. Which vulnerabilities were identified only by the LLM?**
All of F1–F10. None of these was reported by Bandit or raised as a true ZAP/sqlmap alert. In particular F2 (the highest-impact issue) and F1 (the one confirmed injection) are LLM-only.

**4. Which vulnerabilities were identified only by SAST?**
F11 (the `get_old_channel_listing_ids` f-string), because `discount/` was outside the Phase 2 file set. It is a false positive (the interpolated value is always an `int`).

**5. Which vulnerabilities were identified only by DAST?**
Only the false positives F12/F13 (ZAP's own alerts). DAST found no *true* issue that the LLM had not already reported; its unique contribution was evidence, not discovery.

**6. Which vulnerability categories were more difficult for the LLM to identify?**
None were missed within the selected components, but the LLM's weakest area was **judging the final sink it could not see**: it flagged F7–F9/F12-style stored-XSS candidates as "investigate" because it could not know how the React dashboard renders a value. It correctly refused to call them confirmed. It also could not, by code reading alone, decide whether a `tsquery` backslash raises an error (F1) — that needed execution. Pure server-side SQL injection was correctly judged *absent* by all three.

**7. Did providing additional architectural context improve LLM results?**
Partly (Phase 2 §4.4). Context improved **prioritisation** (Experiment B ranked the anonymous→staff email F2 first) and the **sharpness of hypotheses** (host-component detail in F8, fuller field list in F7), but **not raw detection**: Experiment A found both top leads (F1, F2) with no architecture at all, and B actually missed F5 (phone) by over-focusing on the given flows, and produced three extra weak false positives. Net: context helped the write-up and the attacker model more than the find rate.

**8. Did the LLM correctly identify source-to-sink data flows?**
Yes, with high fidelity. Phase 2 verified every cited file/line/snippet against the pinned commit: 0 fabricated items and one off-by-one line number. Phase 4 execution confirmed the traced flows were real — e.g. F2's `firstName → validate_address → Address → order → send_order_confirmation → format_address → strlist → email` played out exactly as traced, and F1's backslash reached `to_tsquery` and raised the predicted error.

**9. Did SAST identify suspicious code patterns that were not exploitable?**
Yes — F11 is precisely that: B608 matched an f-string that looks like SQL built by interpolation, but the interpolated value is `len(rules_to_create)`, always an integer. Bandit does no taint tracking, so it cannot tell a constant `int` from attacker input. Its 88 other results were all out of scope (hardcoded-"password" string constants, `assert`, `random`, MD5 cache keys).

**10. Did DAST fail to identify vulnerabilities because it did not reach the relevant functionality?**
Decisively yes, and this is the key lesson. On a single GraphQL endpoint an unguided ZAP scan generated 2,473 operations but only **187 reached a resolver** (Phase 4 §6.2): the rest failed GraphQL validation, channel requirements, object selectors or permissions first. `orders`, `pageCreate`, `checkoutComplete` were all generated and rejected before execution. Even the guided active scan, which did reach every Phase 1 input, found nothing true — the real confirmations (F1 error, F2 email) required **manual** tests that complete a checkout and read the email, or read the DB error. A scanner that never submits a checkout and visits the resulting email cannot find F2.

**11. What combination of approaches would you recommend for a real software development organization?**
A layered pipeline, LLM-first for discovery and DAST/manual for proof:
1. **SAST in CI** (Bandit/Semgrep) as a cheap regression gate for the dangerous-API patterns it *can* see — it will not find Saleor-style logic/encoding bugs, but it is near-free and catches the obvious.
2. **LLM-assisted source review** of the input-processing components, given architecture + source-to-sink context (Phase 2 B-style prompts). This was the only approach that surfaced the real issues here, with accurate code citations — but every output must be treated as a *hypothesis*.
3. **DAST + targeted manual verification** to confirm or refute each hypothesis against the running app: guided requests (not blind spidering) for a GraphQL/API app, plus checks of the true sink (DB row, raw email, browser DOM/console). This is what turned the LLM's leads into Confirmed/FP in Phase 5.
4. **Human adjudication** for the final classification and disclosure. No single tool was sufficient: SAST gave near-only negative evidence, DAST's automated rules were all false positives, and the LLM needed execution to settle its own "investigate" calls.
