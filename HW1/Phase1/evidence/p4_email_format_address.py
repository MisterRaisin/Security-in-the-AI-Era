import pybars
from saleor.plugins.email_common import format_address
c = pybars.Compiler()
addr = {"first_name": "<i>PROBE</i>", "last_name": "L", "street_address_1": "Main 1", "street_address_2": "", "city": "WARSAW", "postal_code": "00-001", "country": "PL", "country_area": "", "company_name": "", "city_area": "", "phone": ""}
print("helper  :", c.compile("{{format_address a}}")({"a": dict(addr)}, helpers={"format_address": format_address}))
print("variable:", c.compile("{{a.first_name}}")({"a": dict(addr)}))
