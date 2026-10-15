from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

HAVE_OPENSSL = shutil.which("openssl") is not None


def run(command: list[str]) -> None:
    subprocess.run(command, check=True, capture_output=True)


def make_ca(directory: Path, name: str = "root-ca") -> None:
    run(
        [
            "openssl",
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            str(directory / f"{name}.key"),
        ]
    )
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-sha256",
            "-days",
            "2",
            "-key",
            str(directory / f"{name}.key"),
            "-subj",
            f"/CN={name}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            str(directory / f"{name}.crt"),
        ]
    )


def make_leaf(directory: Path, name: str, dns: str, ca: str = "root-ca") -> None:
    run(
        [
            "openssl",
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            str(directory / f"{name}.key"),
        ]
    )
    run(
        [
            "openssl",
            "req",
            "-new",
            "-sha256",
            "-key",
            str(directory / f"{name}.key"),
            "-subj",
            f"/CN={dns}",
            "-out",
            str(directory / f"{name}.csr"),
        ]
    )
    extension = directory / f"{name}.ext"
    extension.write_text(
        f"subjectAltName=DNS:{dns}\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n",
        encoding="utf-8",
    )
    run(
        [
            "openssl",
            "x509",
            "-req",
            "-sha256",
            "-days",
            "2",
            "-in",
            str(directory / f"{name}.csr"),
            "-CA",
            str(directory / f"{ca}.crt"),
            "-CAkey",
            str(directory / f"{ca}.key"),
            "-CAcreateserial",
            "-extfile",
            str(extension),
            "-out",
            str(directory / f"{name}.crt"),
        ]
    )
