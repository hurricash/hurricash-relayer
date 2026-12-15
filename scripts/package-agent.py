"""Build flat downloads for the operator guide from one skill source."""

import argparse
import hashlib
from pathlib import Path
from zipfile import ZipFile, ZipInfo

root = Path(__file__).resolve().parents[1] / "skills" / "hurricash-relayer"
base = "hurricash-relayer-1.0.0"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("destination", type=Path)
out = parser.parse_args().destination
out.mkdir(exist_ok=True, parents=True)

skill = (root / "SKILL.md").read_text()
body = skill.split("\n---\n", 1)[1].lstrip()
if f"/downloads/{base}.zip" not in body:
    raise SystemExit("Skill and download versions differ.")
files = ["SKILL.md", "agents/openai.yaml", "scripts/host.sh", "scripts/registry.mjs"]
contents = {}
for name in files:
    data = (root / name).read_bytes()
    if name.startswith("scripts/") and f"{hashlib.sha256(data).hexdigest()}  {name}" not in body:
        raise SystemExit(f"Refresh the reviewed hash for {name}.")
    contents[name] = data

archive = out / (base + ".zip")
with ZipFile(archive, "w") as package:
    for name, data in contents.items():
        entry = ZipInfo(f"{root.name}/{name}")
        entry.create_system = 3
        entry.external_attr = 0o100644 << 16
        package.writestr(entry, data)
(out / f"{base}-AGENT.md").write_text(body)
(out / f"{base}-SKILL.md").write_bytes(contents["SKILL.md"])
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
(out / (archive.name + ".sha256")).write_text(f"{digest}  {archive.name}\n")
print(digest)
