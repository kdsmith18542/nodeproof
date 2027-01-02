#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM for NodeProof from Cargo.lock.

No third-party Python packages are needed. The output lists every locked Cargo
package with its version, registry purl (when it has a source) and SHA-256
checksum from Cargo.lock.
"""

import argparse
import datetime
import json
import os
import pathlib
import subprocess
import sys
import tomllib


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def git_commit(root: pathlib.Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True
        ).strip()
    except Exception:
        return "unknown"


def timestamp(value: str | None) -> str:
    if value:
        return value
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        moment = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the NodeProof CycloneDX SBOM")
    parser.add_argument("--root", type=pathlib.Path, default=repo_root())
    parser.add_argument("--version")
    parser.add_argument("--commit")
    parser.add_argument("--timestamp", help="ISO-8601 UTC timestamp (or use SOURCE_DATE_EPOCH)")
    parser.add_argument("--output", type=pathlib.Path, help="Write to this file instead of stdout")
    args = parser.parse_args()

    root = args.root.resolve()
    lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    version = args.version
    if not version:
        workspace = manifest.get("workspace", {})
        version = workspace.get("package", {}).get("version")
    if not version:
        print("release-sbom: version not found in Cargo.toml or --version", file=sys.stderr)
        return 1

    packages = lock.get("package", [])
    if not packages:
        print("release-sbom: Cargo.lock contains no packages", file=sys.stderr)
        return 1

    components = []
    for package in sorted(packages, key=lambda item: (item["name"], item["version"])):
        name = package["name"]
        pkg_version = package["version"]
        component = {
            "type": "library",
            "name": name,
            "version": pkg_version,
            "bom-ref": f"pkg:cargo/{name}@{pkg_version}",
        }
        if package.get("source"):
            component["purl"] = f"pkg:cargo/{name}@{pkg_version}"
        checksum = package.get("checksum")
        if checksum:
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components.append(component)

    commit = args.commit or os.environ.get("GITHUB_SHA") or git_commit(root)
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp(args.timestamp),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "nodeproof-release-sbom",
                        "version": "1",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "nodeproof",
                "version": version,
                "bom-ref": f"pkg:cargo/nodeproof@{version}",
            },
            "properties": [
                {"name": "cdx:github:commit", "value": commit},
            ],
        },
        "components": components,
    }
    text = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
