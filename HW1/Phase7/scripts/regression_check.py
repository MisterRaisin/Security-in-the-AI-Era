"""Phase 7 regression + fix assertions for F1 (_sanitize_word / parse_search_query) and
F2 (format_address). Mirrors the existing Saleor unit tests, then adds the fix assertions.
Run inside the api container:  docker exec saleor-api-1 python /app/phase7_regression_check.py
"""
import os, django
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "saleor.settings")
django.setup()

from saleor.core.search import _sanitize_word as s, parse_search_query as p
from saleor.plugins.email_common import format_address

# --- existing unit-test assertions (saleor/core/tests/test_search.py) still hold ---
assert s("test()&|!:<>'") == "test"
assert s("user-name_123@example.com") == "user-name_123@example.com"
assert s("") == "" and s("()&|!") == ""
assert p("coffee") == "coffee:*"
assert p("coffee shop") == "coffee:* & shop:*"
assert p("coffee OR tea") == "coffee:* | tea:*"
assert p("coffee -decaf") == "coffee:* & !decaf:*"
assert p('"green tea"') == "(green <-> tea)"
assert p("user@example.com") == "user@example.com:*"
print("F1 regression (existing unit tests): PASS")

# --- F1 fix: the backslash is now removed, so no escape reaches to_tsquery ---
assert s("juice\\") == "juice", repr(s("juice\\"))
assert "\\" not in (p('"apple juice\\"') or ""), repr(p('"apple juice\\"'))
assert "\\" not in (p('"juice\\"') or ""), repr(p('"juice\\"'))
print("F1 fix (backslash stripped): PASS; parse('\"apple juice\\\\\"') ->", repr(p('"apple juice\\"')))

# --- F2 fix: format_address HTML-escapes attacker-controlled address fields ---
addr = {"first_name": "<b>x</b>", "last_name": "P", "country": "US", "country_area": "NY",
        "city": "NEW YORK", "postal_code": "10001", "street_address_1": "1 Main St",
        "street_address_2": "", "phone": "+12025550123", "company_name": ""}
out = str(format_address(None, dict(addr)))
assert "<b>x</b>" not in out, out
assert "&lt;b&gt;x&lt;/b&gt;" in out, out
print("F2 fix (address HTML-escaped): PASS")
print("ALL PHASE 7 ASSERTIONS PASS")
