"""Build a self-contained FinalReport.html from FinalReport.md.
- renders Markdown (markdown-it-py, with tables + heading anchors)
- inlines figures/*.svg and base64-embeds local <img> (so the file is portable / PDF-ready)
- adds a title block, auto table of contents, and print CSS
Run:  python Final/build_html.py
"""
import base64, mimetypes, re, pathlib
from markdown_it import MarkdownIt
from mdit_py_plugins.anchors import anchors_plugin

HERE = pathlib.Path(__file__).resolve().parent
md_path = HERE / "FinalReport.md"
out_path = HERE / "FinalReport.html"
text = md_path.read_text(encoding="utf-8")

md = (MarkdownIt("commonmark", {"html": True, "linkify": True, "typographer": True})
      .enable("table").use(anchors_plugin, max_level=3, permalink=False))
body = md.render(text)

def embed(m):
    src = m.group(1)
    alt = m.group(2)
    p = (HERE / src).resolve()
    if not p.exists():
        return m.group(0)
    if p.suffix.lower() == ".svg":
        svg = p.read_text(encoding="utf-8")
        svg = re.sub(r'<\?xml.*?\?>', '', svg, flags=re.S).strip()
        return f'<figure class="fig">{svg}<figcaption>{alt}</figcaption></figure>'
    mime = mimetypes.guess_type(str(p))[0] or "image/png"
    b64 = base64.b64encode(p.read_bytes()).decode()
    return (f'<figure class="fig"><img alt="{alt}" src="data:{mime};base64,{b64}">'
            f'<figcaption>{alt}</figcaption></figure>')

# <img src="..." alt="..."> produced by markdown-it for ![alt](src)
body = re.sub(r'<img src="([^"]+)" alt="([^"]*)"\s*/?>', embed, body)

# Keep short table cells (IDs, Yes/No, short codes) on one line
def nowrap(m):
    inner = m.group(3)
    txt = re.sub("<.*?>", "", inner).strip()
    if len(txt) <= 14:
        return f'<{m.group(1)}{m.group(2)} style="white-space:nowrap">{inner}</{m.group(1)}>'
    return m.group(0)
body = re.sub(r'<(td|th)([^>]*)>(.*?)</>', nowrap, body, flags=re.S)

# Build a table of contents from h2/h3
toc = []
for m in re.finditer(r'<h([23]) id="([^"]+)">(.*?)</h[23]>', body, flags=re.S):
    lvl, hid, txt = m.group(1), m.group(2), re.sub("<.*?>", "", m.group(3))
    toc.append(f'<li class="toc{lvl}"><a href="#{hid}">{txt}</a></li>')
toc_html = "<ul class='toc'>" + "".join(toc) + "</ul>"

# the H1 is the title; split it out
h1 = re.search(r"<h1[^>]*>(.*?)</h1>", body, flags=re.S)
title = re.sub("<.*?>", "", h1.group(1)) if h1 else "Final Report"
body = body.replace(h1.group(0), "", 1) if h1 else body

html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root{{--ink:#0f172a;--muted:#475569;--line:#e2e8f0;--accent:#2563eb;--bg:#ffffff;--code:#f1f5f9;}}
  *{{box-sizing:border-box;}}
  html{{-webkit-text-size-adjust:100%;}}
  body{{margin:0;background:var(--bg);color:var(--ink);
    font-family:"Segoe UI",system-ui,-apple-system,Arial,sans-serif;line-height:1.6;}}
  .wrap{{max-width:900px;margin:0 auto;padding:40px 24px 80px;}}
  .title{{border-bottom:3px solid var(--accent);padding-bottom:18px;margin-bottom:8px;}}
  .title h1{{font-size:27px;line-height:1.25;margin:0 0 6px;}}
  .meta{{color:var(--muted);font-size:13px;}}
  h2{{font-size:21px;margin:38px 0 10px;padding-top:10px;border-top:1px solid var(--line);}}
  h3{{font-size:16px;margin:24px 0 8px;color:#1e293b;}}
  h4{{font-size:14px;margin:18px 0 6px;color:#334155;}}
  p{{margin:10px 0;}}
  a{{color:var(--accent);text-decoration:none;}} a:hover{{text-decoration:underline;}}
  code{{background:var(--code);padding:1px 5px;border-radius:4px;font-size:85%;
    font-family:"Cascadia Code",Consolas,monospace;font-variant-ligatures:none;font-feature-settings:"calt" 0,"liga" 0;}}
  pre{{background:var(--code);padding:12px 14px;border-radius:8px;overflow:auto;border:1px solid var(--line);}}
  pre code{{background:none;padding:0;font-size:12.5px;}}
  table{{border-collapse:collapse;width:100%;margin:14px 0;font-size:13px;}}
  td code{{overflow-wrap:break-word;}}
  th,td{{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top;}}
  th{{background:#f8fafc;font-weight:600;}}
  tr:nth-child(even) td{{background:#fcfdff;}}
  blockquote{{border-left:3px solid var(--accent);margin:12px 0;padding:2px 14px;color:var(--muted);background:#f8fafc;}}
  .fig{{margin:20px 0;text-align:center;}}
  .fig svg,.fig img{{max-width:100%;height:auto;border:1px solid var(--line);border-radius:8px;background:#fff;}}
  .fig figcaption{{color:var(--muted);font-size:12px;margin-top:6px;text-align:left;}}
  .toc{{list-style:none;padding:0;margin:0;columns:2;column-gap:28px;font-size:13.5px;}}
  .toc li{{margin:3px 0;break-inside:avoid;}}
  .toc3{{padding-left:16px;font-size:12.5px;}}
  .toc3 a{{color:var(--muted);}}
  .panel{{background:#f8fafc;border:1px solid var(--line);border-radius:10px;padding:6px 20px;margin:18px 0;}}
  hr{{border:none;border-top:1px solid var(--line);margin:28px 0;}}
  @media print{{
    .wrap{{max-width:none;padding:0 6mm;}}
    h2,h3{{break-after:avoid;}} .fig{{break-inside:avoid;}}
    table{{display:table;overflow:visible;font-size:10.5px;}} tr{{break-inside:avoid;}}
    th,td{{padding:4px 6px;overflow-wrap:break-word;}}
    pre{{white-space:pre-wrap;overflow-wrap:anywhere;}}
    a{{color:var(--ink);}}
  }}
</style></head>
<body><div class="wrap">
  <div class="title"><h1>{title}</h1>
  </div>
  <div class="panel"><h3 style="margin-top:14px">Contents</h3>{toc_html}</div>
  {body}
</div></body></html>"""
out_path.write_text(html, encoding="utf-8")
print(f"wrote {out_path}  ({len(html)//1024} KB)")
