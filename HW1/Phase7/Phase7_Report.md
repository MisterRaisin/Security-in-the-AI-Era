# Phase 7: Remediation

We recommend the following fixes for the two main confirmed vulnerabilities.

### Vulnerability 1: `tsquery` injection (F1)
- **Root cause:** `_sanitize_word` in `core/search.py:22` uses a deny-list that misses the backslash, the `tsquery` escape character.
- **Current code:**
  ```python
  return re.sub(r"[()&|!:<>\'*]", " ", word).strip()
  ```
- **Suggested fix:** keep only safe characters, as the function's own docstring describes:
  ```python
  return re.sub(r"[^\w@.\-]", " ", word).strip()
  ```
- **Why it works:** no operator or escape character can reach `to_tsquery`. Prefix, OR, NOT and phrase search still work, because Saleor adds those operators itself after cleaning each word.

### Vulnerability 2: HTML injection in order emails (F2)
- **Root cause:** `format_address` in `plugins/email_common.py:127-139` returns `pybars.strlist`, which pybars prints without escaping, so customer address fields reach the email as HTML.
- **Current code:**
  ```python
  if inline is True:
      return pybars.strlist([", ".join(address_lines)])
  return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Suggested fix:** escape each line before it is marked safe (with `import html` at the top of the module):
  ```python
  address_lines = [html.escape(line) for line in address_lines]
  if inline is True:
      return pybars.strlist([", ".join(address_lines)])
  return pybars.strlist(["<br>".join(address_lines)])
  ```
- **Why it works:** the data is escaped at the exact point where it becomes "safe" HTML. This covers every template and every address field, and the `<br>` line breaks added by the helper still work.

The same two changes are given as a unified diff in `remediation.patch`. The fixes for the lower-severity issues are listed with each finding in the Phase 5 report.
