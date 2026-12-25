"""Print the top-level import names of the requested distribution (guide §19.3).

The import name can differ from the distribution name (pyyaml -> yaml), so read
top_level.txt, falling back to the installed files listed in RECORD.
"""
import json, re, sys
from importlib import metadata

report = json.load(open(sys.argv[1]))
names = [i["metadata"]["name"] for i in report.get("install", []) if i.get("requested")]
mods = set()
for name in names:
    try:
        dist = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        continue
    top = dist.read_text("top_level.txt")
    if top:
        mods.update(l.strip() for l in top.splitlines() if l.strip())
        continue
    for f in dist.files or []:
        first = f.parts[0]
        if first.endswith((".dist-info", ".data")) or first in ("..", "__pycache__"):
            continue
        if len(f.parts) == 1:
            if first.endswith(".py"):
                mods.add(first[:-3])
            elif first.endswith(".so"):
                mods.add(first.split(".")[0])
        else:
            mods.add(first)
print(" ".join(sorted(m for m in mods if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", m))))
