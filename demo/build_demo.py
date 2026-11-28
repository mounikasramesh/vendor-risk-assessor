"""Builds demo/index.html: a self-contained browser demo running the same rules and data as the Python engine.

    python demo/build_demo.py
"""
import json
from pathlib import Path

from export_data import demo_data

HERE = Path(__file__).parent
html = (HERE / "template.html").read_text()
engine = (HERE / "engine.js").read_text()
data = json.dumps(demo_data()).replace("</", "<\\/")
out = html.replace("/*__ENGINE__*/", engine).replace("/*__DATA__*/", data)
(HERE / "index.html").write_text(out)
print(f"wrote {HERE / 'index.html'} ({len(out) // 1024} KB)")
