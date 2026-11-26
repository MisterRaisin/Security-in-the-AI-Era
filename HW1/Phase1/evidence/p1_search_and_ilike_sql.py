from saleor.core.search import parse_search_query, prefix_search
from saleor.core.utils.text import strip_accents
from saleor.product.models import Product
from saleor.order.models import Order
from saleor.graphql.order.filters import filter_customer
print("== parse_search_query outputs ==")
for s in ["coffee shop", "coffee OR tea", "-decaf", '"green tea"', "a:*&b", "x' OR 1=1--", "＆ｂａｒ", "a<->b", "-\"x y\"", "OR OR", "a%_b"]:
    try:
        print(repr(s), "->", repr(parse_search_query(strip_accents(s))))
    except Exception as e:
        print(repr(s), "EXC", type(e).__name__, e)
print("== SQL for product search ==")
q = prefix_search(Product.objects.all(), "x' OR 1=1--").query
sql, params = q.sql_with_params()
i = sql.find("to_tsquery"); print(sql[i-60:i+80]); print("params:", params)
print("== SQL for order customer filter ==")
sql, params = filter_customer(Order.objects.all(), None, "50%_off").query.sql_with_params()
i = sql.find("ILIKE"); print(sql[i-80:i+60]); print("params:", params)
print("== counts ==", Product.objects.count(), Order.objects.count())
