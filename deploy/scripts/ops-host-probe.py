#!/usr/bin/env python3
"""Check the cold-bootstrap Python and Ed25519 dependency without using deployment keys."""
from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    if not (3, 12) <= sys.version_info[:2] < (3, 14):
        return 2

    import tomllib

    project = Path(__file__).resolve().parents[2] / "backend/packages/core/pyproject.toml"
    with project.open("rb") as handle:
        dependencies = tomllib.load(handle)["project"]["dependencies"]
    # Use the existing exact core pin, not a second independently maintained version.
    requirements = [dep for dep in dependencies if dep.startswith("cryptography==")]
    if len(requirements) != 1:
        print("Expected one exact cryptography pin in aiagent-core.", file=sys.stderr)
        return 2
    requirement = requirements[0]
    if sys.argv[1:] == ["--requirement"]:
        print(requirement)
        return 0

    try:
        from importlib.metadata import version

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
            load_pem_private_key,
            load_pem_public_key,
        )

        if version("cryptography") != requirement.split("==", 1)[1]:
            raise ValueError(f"Expected {requirement}")
        key = Ed25519PrivateKey.generate()
        private_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        public_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        payload = b"aiagent-ops-host-probe"
        signature = load_pem_private_key(private_pem, password=None).sign(payload)
        load_pem_public_key(public_pem).verify(signature, payload)
    except Exception as exc:
        print(f"aiagent-ops: Ed25519 dependency unavailable: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
