# Phase 6: Comparison and Evaluation

**Application:** Saleor 3.23.50, commit `441357f16b…`, local Docker instance. Three approaches are compared: LLM (Claude Opus 5.5, Phase 2), SAST (Bandit 1.9.4, Phase 3) and DAST (OWASP ZAP 2.17.0, sqlmap 1.9.11 and manual testing, Phase 4). Manual tests count as DAST. Final classifications come from the Phase 5 verification.

Merging the LLM, SAST and DAST findings gives 16 unique issues, numbered F1-F16:

| ID | Short name | Merged from |
|---|---|---|
| F1 | `tsquery` injection in search | L1, D4 |
| F2 | HTML injection in order emails | L7, D5 |
| F3 | Unsanitized page content in the response | L2, D9 |
| F4 | External link through the file attribute | L11, D7 |
| F5 | Format string in the phone error | L8, D6 |
| F6 | Unchecked URL scheme in the email link | L9, D8 |
| F7 | EditorJS fields without a value allow-list | L3 |
| F8 | EditorJS URL host not encoded | L4 |
| F9 | Raw plain-text attribute | L12 |
| F10 | Sanitizer bypass on update | L6 |
| F11 | f-string SQL in discounts | SA1 |
| F12 | ZAP SQL injection alerts | D1 (and D3) |
| F13 | ZAP XSS-in-JSON alerts | D2 |
| F14 | Sanitizer settings | L5 |
| F15 | `price` email helper | L10 |
| F16 | Attribute name from rich text | L13 |

We classify an issue as **Confirmed** only when a test on the running instance shows that untrusted input is interpreted by the sink (injection) or rendered as markup (XSS or HTML injection). **Unconfirmed** means the weakness is real in the code but we could not show it reaching a victim. **False positive** means the code or a test shows the reported vulnerability cannot happen.

## 8.1 Consolidated findings matrix

| ID | Type | LLM | SAST | DAST | Final |
|---|---|:-:|:-:|:-:|---|
| F1 | `tsquery` injection | Yes | No | Yes | Confirmed (low) |
| F2 | HTML injection in email | Yes | No | Yes | Confirmed |
| F3 | Unsanitized content in response | Yes | No | Yes | Unconfirmed |
| F4 | External file link | Yes | No | Yes | False positive |
| F5 | Format string in phone error | Yes | No | Yes | Confirmed (low) |
| F6 | URL scheme in email link | Yes | No | Yes | Unconfirmed (low) |
| F7 | EditorJS fields | Yes | No | No | False positive |
| F8 | EditorJS URL host | Yes | No | No | False positive |
| F9 | Plain-text attribute | Yes | No | No | False positive |
| F10 | Sanitizer bypass on update | Yes | No | No | False positive |
| F11 | f-string SQL | No | Yes | No | False positive |
| F12 | ZAP SQL alerts | No | No | Yes | False positive |
| F13 | ZAP XSS-in-JSON alerts | No | No | Yes | False positive |
| F14 | Sanitizer settings | Yes | No | No | False positive |
| F15 | `price` helper | Yes | No | No | False positive |
| F16 | Name from rich text | Yes | No | No | False positive |

Totals: 3 confirmed, 2 unconfirmed, 11 false positives.

For F1-F6 the LLM reported the issue first. The DAST "Yes" comes from manual tests that we designed from the LLM's findings; the automated scanners (ZAP, sqlmap) reported none of them.

## 8.2 Discussion
1. **Which approach identified the most confirmed vulnerabilities?** The LLM: it discovered all three (F1, F2, F5). Manual DAST tests confirmed the same three on the running application, but they were designed from the LLM's findings. Automated DAST and SAST found none.
2. **Which approach produced the most false positives?** Automated DAST, with 59 false ZAP alerts. Counted as unique issues, the LLM had the most (8 of its 13), but each came with a specific hypothesis that was quick to test.
3. **Found only by the LLM:** F7-F10 and F14-F16, all false positives. Every real issue was also tested with DAST.
4. **Found only by SAST:** F11, a false positive. It is in a module (`discount`) outside the components given to the LLM.
5. **Found only by DAST:** F12 and F13, the automated ZAP alerts, both false positives.
6. **Which categories were harder for the LLM?** Stored XSS, because it cannot see how the dashboard renders a value (F7-F9), and database behaviour, because it could not tell from the code whether PostgreSQL would raise an error on a backslash (F1). All three approaches agreed that classic SQL injection is absent.
7. **Did more context help the LLM?** It improved prioritisation and precision, but not detection. It also added three false positives and lost one confirmed finding (F5).
8. **Did the LLM trace source-to-sink flows correctly?** Mostly. For the real issues the paths were right: for F2, the path from `firstName` through the order to the email behaved exactly as the model traced it. Where it was wrong, it was wrong about the source or the final sink, not about the code in between: F14 and F15 assume attacker control of values only operators or staff set, F16 missed that tags are removed, and F7-F9 assumed a renderer that puts values into HTML attributes.
9. **Did SAST flag patterns that were not exploitable?** Yes, F11: SQL built with an f-string, but from an integer.
10. **Did DAST miss things because it did not reach them?** Yes. The unguided ZAP scan reached Saleor code in only 187 of 2,473 operations. Even the guided scan could not find F2, because that needs a completed checkout and a look at the resulting email. Only the manual tests reached it.
11. **What combination do we recommend?** SAST in CI as a cheap check, LLM review with architecture context to find candidates, guided DAST and manual testing to prove or refute each candidate at the real sink, and a human making the final call.
