## D. Analysis requirements

Work through the following steps for the provided files:

1. **Identify externally controlled inputs.** These are values an HTTP/GraphQL client, or another external party, can set and that reach the provided code.
2. **Trace each input through the code** to every place it is used. Name every intermediate function, with file and line.
3. **Identify potentially dangerous sinks.** These include query construction and execution, raw query strings, command execution, template compilation and rendering, regex compilation, and insertion into HTML.
4. **Examine the existing security controls** on each path: parameterization, escaping, sanitization, allow-lists, type validation and encoding. Decide whether each control is sufficient *for the exact context the data ends up in*.
5. **Decide whether the input can influence** query structure, command execution, template evaluation, or browser script execution. Do not just state that a dangerous API is present.
6. **Distinguish a confirmed vulnerability from a suspicious code pattern.** "Confirmed by code reading" requires a complete source-to-sink path in the provided code, with no sufficient control on it. A dangerous-looking API with a controlled input, or with an unproven path, is a "suspicious pattern". A path whose control is sufficient is "not vulnerable".
7. **Explain what additional information or testing is needed** to verify each finding.

Do not assume that any particular function is vulnerable or safe. Investigate and explain your reasoning. If you cannot establish the complete data flow, state exactly which information or file is missing. **Never invent a source, a sink, a function, a file or a line number.**

### Evidence rules

- Cite file paths relative to the repository root, with exact 1-based line numbers taken from the line-number prefixes in section F.
- Quote code snippets verbatim from the provided files, without the line-number prefix. Do not paraphrase them.
- Cite only code that appears in section F.
