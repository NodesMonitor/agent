"""Подпись локального комплекта. Требуется cryptography >= 40."""
import argparse
import hashlib
import os
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    gen = sub.add_parser("keygen")
    gen.add_argument("directory", type=Path)
    sign = sub.add_parser("sign")
    sign.add_argument("key", type=Path)
    sign.add_argument("component", choices=("agent", "helper"))
    sign.add_argument("version")
    sign.add_argument("arch", choices=("amd64", "arm64"))
    sign.add_argument("binary", type=Path)
    sign.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.action == "keygen":
        key = Ed25519PrivateKey.generate()
        args.directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        fd = os.open(args.directory / "signing.key", os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                     getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(key.private_bytes_raw())
        (args.directory / "release.pub").write_bytes(key.public_key().public_bytes_raw())
        return
    if not re.fullmatch(r"(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}", args.version):
        parser.error("Нужна версия X.Y.Z")
    key = Ed25519PrivateKey.from_private_bytes(args.key.read_bytes())
    name = f"{args.component}-{args.version}-{args.arch}.nmu"
    data = args.binary.read_bytes()
    if not 0 < len(data) <= 64 << 20:
        parser.error("Допустимый размер файла от 1 байта до 64 МиБ")
    digest = hashlib.sha256(data).digest()
    signature = key.sign(f"NodeMonitor-v1:linux:{name}:".encode() + digest)
    with (args.destination / name).open("xb") as out:
        out.write(signature + digest + data)


if __name__ == "__main__":
    main()
