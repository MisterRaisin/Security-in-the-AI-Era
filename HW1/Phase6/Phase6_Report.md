# Phase 6: Comparison and Evaluation

**Application:** Saleor 3.23.50, commit `441357f16b…`, local Docker instance. Three approaches compared: LLM (Claude Opus 5.5, Phase 2), SAST (Bandit 1.9.4, Phase 3), DAST (OWASP ZAP 2.17.0, sqlmap 1.9.11 and controlled manual tests, Phase 4). Final classifications come from the Phase 5 verification table.

## 8.1 Consolidated Findings Matrix

One row per unique underlying issue. In the LLM, SAST and DAST columns, ✔ means the approach reported the issue on its own and ✗ means it did not. In the DAST column, an entry such as "✗ · M03 confirmed" means that no scanner raised the issue, but a manual test (M-number, Phase 4) written to check the LLM's hypothesis confirmed or refuted it.

| ID | Vulnerability type | Source → Sink | LLM | SAST | DAST | Final classification |
|---|---|---|:--:|:--:|:--:|---|
| F1 | Injection into the PostgreSQL `tsquery` language | `search:` → `to_tsquery` (`core/search.py`) | ✔ | ✗ | ✗ · M03 confirmed | Confirmed (low impact) |
| F2 | Stored HTML injection in order-confirmation emails | anonymous checkout address → `format_address` (`email_common.py`) | ✔ | ✗ | ✗ · M12 confirmed | Confirmed |
| F3 | Stored XSS (downstream): page `content` sanitized only on the DB copy | `pageCreate.content` → response / webhook | ✔ | ✗ | ✗ · M05 partial | Unconfirmed (self-XSS / consumer-dependent) |
| F4 | Off-storage link via the file attribute URL | `attributes.file` → `File.url` | ✔ | ✗ | ✗ · M09 confirmed | Confirmed as link injection (low); FP as XSS |
| F5 | `%`-format string in the `phone` validation error | `address.phone` → `ValidationError` | ✔ (A only) | ✗ | ✗ · M04 partial | Unconfirmed (low) |
| F6 | URL scheme not validated → email `href` | `redirectUrl` → `order_details_url` | ✔ | ✗ | ✗ · M13 partial | Unconfirmed (low) |
| F7 | Stored XSS: EditorJS attribute-like fields (no value allow-list) | EditorJS `alignment`/`caption`/`service`/`id` → dashboard | ✔ | ✗ | ✗ · M06/M11 refuted | False positive (in the dashboard) |
| F8 | Stored XSS: EditorJS image-URL host not encoded | EditorJS image `url` → dashboard `src` | ✔ | ✗ | ✗ · M07/M11 refuted | False positive (in the dashboard) |
| F9 | Stored XSS: `plainText` attribute value | `attributes.plainText` → dashboard | ✔ | ✗ | ✗ · M10/M11 refuted | False positive |
| F10 | Sanitizer bypass on `bulk_update` (rich text) | `attributes.richText` update → DB | ✔ | ✗ | ✗ · M08 refuted | False positive |
| F11 | f-string SQL literal in `get_old_channel_listing_ids` | `len(rules)` (int) → `cursor.execute` | ✗ | ✔ (B608) | ✗ | False positive |
| F12 | Automated SQLi alerts (`seed` / `search`) | query string / search | ✗ | ✗ | ✔ (ZAP 40018) | False positive |
| F13 | Automated "reflected XSS in JSON" alerts | 57 JSON fields | ✗ | ✗ | ✔ (ZAP 40012) | False positive |
| F14 | Stored XSS through EditorJS configuration (L5) | operator env vars → nh3 allow-list | ✔ (B only) | ✗ | ✗ (not tested) | False positive (needs operator misconfiguration) |
| F15 | HTML injection through the email `price` helper (L10) | `order.currency` → email | ✔ (B only) | ✗ | ✗ (not tested) | False positive (the source is staff-configured) |
| F16 | Stored XSS through `name` derived from rich text (L13) | `attributes.richText` → `AttributeValue.name` | ✔ (B only) | ✗ | ✗ (not tested) | False positive (`editorjs_to_text` strips tags) |

**Totals.** 16 unique issues.
- Confirmed: 3. These are two vulnerabilities, F1 (injection) and F2 (HTML injection/XSS), from different families as Phase 7 requires, plus F4, a low-severity link injection.
- Unconfirmed: 3 (F3, F5, F6).
- False positive: 10 (F7–F16).

F14–F16 were settled by code review in Phase 5. No dynamic test was needed, because the code path that each one assumes is absent.

## 8.2 Discussion

**1. Which approach identified the largest number of confirmed vulnerabilities?**
The LLM. F1, F2 and the link injection F4 were all first reported in Phase 2. Bandit reported none of them, and neither did the ZAP and sqlmap scans. The manual DAST tests confirmed them, but those tests were written to check the LLM's hypotheses, so they did not discover anything new.

**2. Which approach produced the largest number of false positives?**
Automated DAST, by raw count: ZAP raised 2 SQLi and 57 "reflected XSS in JSON" alerts (F12, F13), all false positives. SAST produced one in-scope false positive (F11). The LLM produced seven (F7–F10, F14–F16). Each of these came with a specific hypothesis that could be tested in Phase 4 or settled by reading the code, which made them quick to rule out.

**3. Which vulnerabilities were identified only by the LLM?**
F1–F10 and F14–F16. This includes all three confirmed issues. F2, the issue with the highest impact, is reachable by an anonymous customer and was found only by the LLM.

**4. Which vulnerabilities were identified only by SAST?**
F11 (the `get_old_channel_listing_ids` f-string), because `discount/` was outside the Phase 2 file set. It is a false positive: the interpolated value is always an `int`.

**5. Which vulnerabilities were identified only by DAST?**
Only the false positives F12 and F13 (ZAP's own alerts). DAST found no true issue that the LLM had not already reported. What DAST added was proof: the error message for F1 and the captured emails for F2.

**6. Which vulnerability categories were more difficult for the LLM to identify?**
Within the selected components, we did not find a confirmed issue that the LLM missed. The hard part was not detection but judging the outcome:
- **Stored XSS.** The LLM had to judge where stored values end up. It could not see how the React dashboard renders a stored value, so it left F7–F9 at "investigate". Phase 4 showed all three are inert in the dashboard.
- **Database behaviour.** For F1, the LLM could not tell from the source alone whether PostgreSQL would raise an error on a trailing backslash. That needed execution.
- **SQL injection.** All three approaches correctly judged classic SQL injection to be absent.

**7. Did providing additional architectural context improve LLM results?**
Partly (Phase 2 §4.4).
- **What improved:** context improved prioritisation (Experiment B ranked the anonymous-to-staff email issue F2 first) and made the hypotheses more precise (the host detail in F8, the fuller field list in F7).
- **What did not:** it did not improve detection. Experiment A found both main leads (F1, F2) without any architecture. B missed F5 (phone) by focusing on the flows it was given, and added the three weak false positives F14–F16.

**8. Did the LLM correctly identify source-to-sink data flows?**
Mostly yes.
- **Citations:** none of the cited files, functions or snippets were fabricated. However, 7 of the 29 source files given to the model came from a newer `main` checkout instead of 441357f, so some line numbers in those files are a few lines off against the pinned commit (Phase 2 §4.3).
- **Flows:** Phase 4 confirmed that the traced flows exist. F2's path `firstName → validate_address → Address → order → send_order_confirmation → format_address → strlist → email` behaved as traced, and F1's backslash reached `to_tsquery` and raised the predicted error.

**9. Did SAST identify suspicious code patterns that were not exploitable?**
Yes, F11. B608 matched an f-string that looks like SQL built by interpolation, but the interpolated value is `len(rules_to_create)`, which is always an integer. Bandit does no taint tracking, so it cannot tell a constant `int` from attacker input. Its 95 other results were out of scope: string constants containing "password" or "token", `assert`, `random`, MD5 cache keys and one `try/except/continue`.

**10. Did DAST fail to identify vulnerabilities because it did not reach the relevant functionality?**
Yes.
- **Unguided scan:** on a single GraphQL endpoint, the unguided ZAP scan generated 2,473 operations, but only 187 reached a resolver (Phase 4 §6.2). The rest failed GraphQL validation, channel requirements, object selectors or permission checks first. `orders`, `pageCreate` and `checkoutComplete` were all generated and rejected before any Saleor code ran.
- **Guided scan:** the guided active scan did reach every Phase 1 input, but still found nothing true.
- **Manual tests:** the real confirmations needed manual tests that complete a checkout and read the resulting email (F2), or read the database error (F1). A scanner that never completes a checkout and never opens the resulting email cannot find F2.

**11. What combination of approaches would you recommend for a real software development organization?**
A layered process: use the LLM for discovery, and use DAST and manual testing for proof.
1. **SAST in CI** (Bandit or Semgrep), as a cheap regression gate for the dangerous-API patterns it can see. It will not find logic or output-encoding bugs like the ones in Saleor, but it costs almost nothing.
2. **LLM-assisted source review** of the components that process input, given the architecture and the source-to-sink flows (the Phase 2 B-style prompts). Here it was the only approach that found the real issues. Its output still has to be treated as a list of hypotheses.
3. **DAST and targeted manual verification** of each hypothesis against the running application. For a GraphQL API, that means guided requests rather than blind spidering, and checking the real sink: the database row, the raw email, the browser DOM and console.
4. **Human review** of the final classification and of disclosure. No single tool was enough on its own:
   - SAST provided almost nothing but negative evidence.
   - Every automated DAST alert was a false positive.
   - The LLM needed execution to resolve its own "investigate" findings.
