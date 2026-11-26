from django.db import connection
from saleor.core.search import parse_search_query
B = chr(92)
for s in ["a" + B, B + "&", "a" + B + " b", B, "x" + B + "|y", "-"]:
    q = parse_search_query(s)
    try:
        with connection.cursor() as c:
            c.execute("select to_tsquery('simple', %s)::text", [q])
            r = c.fetchone()[0]
    except Exception as e:
        r = "DB ERROR: " + type(e).__name__ + ": " + str(e).splitlines()[0]
        connection.close()
    print(repr(s), "| tsquery:", repr(q), "| pg:", repr(r))
