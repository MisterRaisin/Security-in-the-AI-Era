## C. Scope

Analyze the provided code **only** for the following vulnerability classes:

- **SQL injection**, including injection into any query language or expression syntax that the database evaluates, and **NoSQL injection**.
- **OS command injection** (shell, `subprocess`, `os.system` and similar).
- **Other applicable injection**: any case where untrusted input is interpreted as instructions or expressions by an interpreter or component. Examples are server-side template engines, regular-expression engines, and LDAP/XPath where applicable.
- **Cross-Site Scripting**: reflected, stored and DOM-based. This includes untrusted input inserted without suitable encoding into any HTML or JavaScript context that a browser or mail client will render, whether the backend renders it or a consumer of the backend's output does.

**Out of scope. Do not analyze these:** authentication, authorization, access control, IDOR, CSRF, session management, rate limiting, secrets and configuration, vulnerable dependencies, and business-logic flaws. Denial of service is in scope only if it is caused by untrusted input being interpreted by an interpreter, for example a query-syntax error. If you notice an out-of-scope issue, give it one line under "Out-of-scope notes" at the end and do not analyze it further.
