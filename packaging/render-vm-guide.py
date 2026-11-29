#!/usr/bin/env python3
"""Render the bundled English Markdown guide to standalone, offline HTML."""
import html
from pathlib import Path
import re

def inline(value):
    value=html.escape(value)
    value=re.sub(r'`([^`]+)`',r'<code>\1</code>',value)
    value=re.sub(r'\*\*([^*]+)\*\*',r'<strong>\1</strong>',value)
    return re.sub(r'\[([^]]+)\]\((https://[^)]+)\)',r'<a href="\2">\1</a>',value)

def render(text):
    blocks=[];paragraph=[];code=[];fence=False;table=False;heading=True
    def flush():
        if paragraph:blocks.append('<p>'+inline(' '.join(paragraph))+'</p>');paragraph.clear()
    for line in text.splitlines():
        if table and not line.startswith('|'):
            blocks.append('</tbody></table>');table=False
        if line.startswith('```'):
            if fence:blocks.append('<pre><code>'+html.escape('\n'.join(code))+'</code></pre>');code=[]
            else:flush()
            fence=not fence;continue
        if fence:code.append(line);continue
        if line.startswith('|'):
            flush()
            cells=[c.strip() for c in line.strip('|').split('|')]
            if all(re.fullmatch('[-: ]+',c) for c in cells):continue
            if not table:blocks.append('<table>');table=True;heading=True
            if heading:blocks.append('<thead><tr>'+''.join('<th>'+inline(c)+'</th>' for c in cells)+'</tr></thead><tbody>');heading=False
            else:blocks.append('<tr>'+''.join('<td>'+inline(c)+'</td>' for c in cells)+'</tr>')
            continue
        if not line.strip():flush();continue
        if line.startswith('#'):
            flush();level=len(line)-len(line.lstrip('#'));blocks.append(f'<h{level}>'+inline(line[level:].strip())+f'</h{level}>')
        elif re.match(r'^(\d+\.|-) ',line):flush();blocks.append('<p class="step">'+inline(line)+'</p>')
        else:paragraph.append(line.strip())
    flush()
    if table:blocks.append('</tbody></table>')
    return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OFFGRID — English VM installation guide</title><style>body{font:17px/1.65 system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1.3rem;color:#191919;background:#fafafa}h1,h2{line-height:1.2;margin-top:2rem}h1{font-size:2.1rem}h2{border-top:1px solid #ccc;padding-top:1rem}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#171717;color:white;padding:1rem;border-radius:8px}code{font-size:.88em;overflow-wrap:anywhere}a{color:#1747a6}.step{margin-left:1.1rem}strong{font-weight:750}table{width:100%;border-collapse:collapse;font-size:.9em}th,td{padding:.6rem;text-align:left;border:1px solid #ccc}th{background:#eee}@media print{body{background:white;font-size:11pt}pre{color:black;background:#eee}h2{break-after:avoid}}</style><main>'''+''.join(blocks)+'</main></html>'

if __name__=='__main__':
    root=Path(__file__).resolve().parents[1]
    (root/'docs/vm-kit.html').write_text(
        render((root/'docs/vm-kit.md').read_text(encoding='utf-8')), encoding='utf-8'
    )
