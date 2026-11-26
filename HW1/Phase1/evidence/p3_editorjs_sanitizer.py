import json
from saleor.core.editorjs.converters import clean_editorjs
payloads = [
 {"blocks":[{"type":"paragraph","data":{"text":"<img src=x onerror=alert(1)>hi"}}]},
 {"blocks":[{"type":"paragraph","data":{"text":"<a href=\"javascript:alert(1)\">x</a>"}}]},
 {"blocks":[{"type":"paragraph","data":{"text":"<b>ok</b><script>alert(1)</script>"}}]},
 {"blocks":[{"type":"embed","data":{"embed":"javascript:alert(1)","source":"https://a.b"}}]},
 {"blocks":[{"type":"paragraph","data":{"text":"x","evil":"<svg onload=alert(1)>"}}]},
 {"blocks":[{"type":"unknownBlock","data":{"html":"<svg onload=alert(1)>"}}]},
]
for p in payloads:
    try: print(json.dumps(clean_editorjs(p))[:160])
    except Exception as e: print("REJECTED:", type(e).__name__, str(e)[:80])
