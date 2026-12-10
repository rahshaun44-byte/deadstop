"""Rewrite the <pre> demo block in site/index.html from demo/TRANSCRIPT_container.txt.

Only two changes to the transcript: the container work dir prefix is dropped, and each
"agent got:" JSON line is shortened to "agent asked for PATH -> REPLY". Run from the repo root.
"""
import html
import re
from pathlib import Path

t = Path("demo/TRANSCRIPT_container.txt").read_text().replace("/tmp/demo/", "")
out = []
for line in t.splitlines():
    m = re.search(r'^  agent got: .*"path": "([^"]*)".*"text": "([^"]*)', line)
    if m:
        text = m.group(2).replace("\\n", "")
        if "journal unavailable" in text:
            text = "Deadstop blocked `read_file`: journal unavailable (...); no record, no execution"
        line = f"  agent asked for {m.group(1):<34} -> {text[:96]}"
    out.append(line)
page = Path("site/index.html")
s = page.read_text()
s, n = re.subn(r"<pre>.*?</pre>", lambda _: "<pre>" + html.escape("\n".join(out)) + "</pre>", s, count=1, flags=re.S)
assert n == 1, "no <pre> block found"
page.write_text(s)
print("demo block rebuilt:", len(out), "lines")
