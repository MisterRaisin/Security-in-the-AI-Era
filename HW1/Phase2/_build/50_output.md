## E. Required output format

Answer in Markdown, using exactly these sections in this order.

### 1. Summary table

| # | Vulnerability type | File:line (sink) | Source | Classification | Confidence |
|---|---|---|---|---|---|

Classification is one of: `Confirmed by code reading` / `Suspicious pattern` / `Not vulnerable`. Confidence is `High` / `Medium` / `Low`.

### 2. Findings

Give one block per finding with a classification of `Confirmed by code reading` or `Suspicious pattern`, using these fields:

- **Finding #N: <short title>**
- **Vulnerability type:**
- **File name and exact line numbers:** (source, each intermediate step, sink)
- **Source of untrusted input:** (who controls it, through which API field)
- **Data-flow path from source to sink:** (numbered steps, each with file:line)
- **Relevant code snippets:** (verbatim, with line numbers)
- **Existing security controls:** (and whether each one is sufficient for this context)
- **Potential exploitation mechanism:**
- **Conditions required for exploitation:** (privileges, configuration, consumer behavior, etc.)
- **Suggested verification procedure:** (a concrete, harmless test against a local instance)
- **Suggested remediation:**
- **Classification and confidence:** (with a one-sentence justification)
- **Missing information:** (files or facts you would need to complete or refute the data flow; write "none" if nothing is missing)

### 3. Paths examined and judged not vulnerable

| Input | Path (source → sink, file:line) | Control that prevents exploitation | Why it is sufficient |
|---|---|---|---|

### 4. Missing information overall

List any files, configuration or runtime facts that would change your conclusions.

### 5. Out-of-scope notes

Give at most one line per issue, or write "none".

### 6. Files relied on

List the provided files that your findings and conclusions rely on.
