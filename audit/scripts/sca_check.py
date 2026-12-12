"""SCA для PHP-залежностей без мережі.

Зіставляє composer.lock з локальною копією бази FriendsOfPHP/security-advisories
і формує SBOM у форматі CycloneDX 1.5 (JSON).

Використання:
    python sca_check.py <composer.lock> <каталог security-advisories> <вихідний каталог>
"""
import json
import pathlib
import re
import sys
import uuid

import yaml
from packaging.version import InvalidVersion, Version


def norm(v: str) -> Version | None:
    v = v.strip().lstrip("vV")
    v = re.sub(r"[-_]?(p|patch|pl)\d*$", "", v)
    try:
        return Version(v)
    except InvalidVersion:
        return None


def satisfies(ver: Version, constraints: list[str]) -> bool:
    for c in constraints:
        m = re.match(r"(>=|<=|>|<|=)?\s*(.+)", c.strip())
        op, bound = m.group(1) or "=", norm(m.group(2))
        if bound is None:
            return False
        ok = {">=": ver >= bound, "<=": ver <= bound, ">": ver > bound,
              "<": ver < bound, "=": ver == bound}[op]
        if not ok:
            return False
    return True


def main() -> int:
    lock, db, out = map(pathlib.Path, sys.argv[1:4])
    out.mkdir(parents=True, exist_ok=True)
    data = json.loads(lock.read_text())
    pkgs = data.get("packages", []) + data.get("packages-dev", [])
    findings = []
    for p in pkgs:
        ver = norm(p["version"])
        adv_dir = db / p["name"]
        if ver is None or not adv_dir.is_dir():
            continue
        for f in sorted(adv_dir.glob("*.yaml")):
            adv = yaml.safe_load(f.read_text())
            for br in (adv.get("branches") or {}).values():
                if satisfies(ver, br.get("versions", [])):
                    findings.append({"package": p["name"], "version": p["version"],
                                     "advisory": adv.get("title"), "cve": adv.get("cve"),
                                     "link": adv.get("link")})
                    break
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"component": {"type": "application", "name": "dvwa-api-module"}},
        "components": [{"type": "library", "name": p["name"], "version": p["version"],
                        "purl": f"pkg:composer/{p['name']}@{p['version'].lstrip('v')}"}
                       for p in pkgs],
    }
    (out / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2, ensure_ascii=False))
    (out / "sca.json").write_text(json.dumps(findings, indent=2, ensure_ascii=False))
    print(f"компонентів: {len(pkgs)}; вразливих збігів: {len(findings)}")
    for x in findings:
        print(f"  {x['package']} {x['version']}: {x['advisory']} ({x['cve']})")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
