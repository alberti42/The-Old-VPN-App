#!/usr/bin/env python3
"""
inject_appcast_notes.py  APPCAST_PATH  NOTES_MD_PATH

Injects the contents of NOTES_MD_PATH as a
<description sparkle:format="markdown"><![CDATA[...]]></description>
element into the FIRST <item> in APPCAST_PATH (which is always the newest release).
The notes stay Markdown: the app puts its update reminder above Markdown notes
only (Updater.swift).
"""

import sys
import re
import xml.dom.minidom

if len(sys.argv) != 3:
    print(f"Usage: {sys.argv[0]} APPCAST_PATH NOTES_MD_PATH", file=sys.stderr)
    sys.exit(1)

appcast_path, notes_path = sys.argv[1], sys.argv[2]

with open(notes_path, encoding="utf-8") as f:
    notes_md = f.read().strip()

with open(appcast_path, encoding="utf-8") as f:
    content = f.read()

# "]]>" would end the CDATA section: split it between two sections.
notes_md = notes_md.replace("]]>", "]]]]><![CDATA[>")

desc_tag = ('<description sparkle:format="markdown"><![CDATA[\n'
            + notes_md + "\n            ]]></description>")

item_re = re.compile(r"(<item>.*?)(</item>)", re.DOTALL)

first_match = item_re.search(content)
if not first_match:
    print("ERROR: no <item> found in appcast", file=sys.stderr)
    sys.exit(1)

def inject(m):
    inner = m.group(1)
    if "<description" in inner:
        inner = re.sub(r"<description\b.*?</description>", lambda _: desc_tag, inner, flags=re.DOTALL)
    else:
        inner += "\n            " + desc_tag + "\n        "
    return inner + m.group(2)

# Replace only the first item
new_content = item_re.sub(inject, content, count=1)

build = re.search(r"<sparkle:version>(\d+)</sparkle:version>", first_match.group(0))
build_str = build.group(1) if build else "unknown"

# Raises an error, and leaves the file as it is, if the result is not valid XML.
xml.dom.minidom.parseString(new_content.encode("utf-8"))

with open(appcast_path, "w", encoding="utf-8") as f:
    f.write(new_content)

print(f"Release notes injected into first item (build {build_str}).")
