"""Generate versionfile.txt (Windows EXE properties) and _version.py.

Usage: python versionfilecreator.py [1.2.3]
Accepts a git tag like "v1.2.3"; falls back to 0.0.0 when missing/invalid.
"""
import re
import sys

import pyinstaller_versionfile

raw = sys.argv[1] if len(sys.argv) > 1 else ""
m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", raw)
parts = m.groups() if m else ("0", "0", "0")
short = ".".join(parts)

pyinstaller_versionfile.create_versionfile(
    output_file="versionfile.txt",
    version=short + ".0",
    company_name="Open Source",
    file_description="FolderVault",
    internal_name="FolderVault",
    legal_copyright="Open Source",
    original_filename="FolderVault.exe",
    product_name="FolderVault",
)

with open("_version.py", "w", encoding="utf-8") as f:
    f.write(f'__version__ = "{short}"\n')

print("Version:", short)
