"""Builds the PyPI wheels for a release from the per-target archives:

    python3 packaging/pypi/build.py <version> <dir with oqalis-v<version>-<target>.tar.gz> <out dir>

One wheel per platform. Each holds only the prebuilt binary, which pip puts
on the PATH as `oqalis`; there is no Python code and nothing runs at install
time. Standard library only.
"""

import base64
import hashlib
import io
import os
import re
import sys
import tarfile
import zipfile

NAME = "oqalis"
# glibc 2.34 is the newest the Linux binaries ask for (built on Ubuntu 22.04).
TARGETS = [
    ("aarch64-apple-darwin", "macosx_11_0_arm64", "oqalis"),
    ("x86_64-apple-darwin", "macosx_10_12_x86_64", "oqalis"),
    ("aarch64-unknown-linux-gnu", "manylinux_2_34_aarch64", "oqalis"),
    ("x86_64-unknown-linux-gnu", "manylinux_2_34_x86_64", "oqalis"),
    ("x86_64-pc-windows-msvc", "win_amd64", "oqalis.exe"),
]


def record_line(path, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{path},sha256={digest},{len(data)}"


def main():
    if len(sys.argv) != 4 or not re.fullmatch(r"\d+\.\d+\.\d+([0-9A-Za-z.+-]*)", sys.argv[1]):
        sys.exit("usage: build.py <version> <dist dir> <out dir>")
    version, dist, out = sys.argv[1:]
    here = os.path.dirname(os.path.abspath(__file__))
    # One README for every channel, and the licence text in every wheel.
    with open(os.path.join(here, "..", "README.md"), encoding="utf-8") as f:
        readme = f.read()
    with open(os.path.join(here, "..", "..", "LICENSE"), "rb") as f:
        license_text = f.read()
    os.makedirs(out, exist_ok=True)

    metadata = (
        "Metadata-Version: 2.1\n"
        f"Name: {NAME}\n"
        f"Version: {version}\n"
        "Summary: End-to-end encrypted .env sync for you, your team and your AI coding assistant.\n"
        "Home-page: https://oqalis.com\n"
        "Author: OQALIS\n"
        "License: Apache-2.0\n"
        "License-File: LICENSE\n"
        "Project-URL: Homepage, https://oqalis.com\n"
        "Project-URL: Source, https://github.com/gregoriuseldwinp/oqalis-cli\n"
        "Project-URL: Releases, https://github.com/gregoriuseldwinp/oqalis-cli/releases\n"
        "Project-URL: Issues, https://github.com/gregoriuseldwinp/oqalis-cli/issues\n"
        "Keywords: dotenv,env,environment-variables,secrets,secrets-management,secret-manager,env-sync,"
        "encryption,end-to-end-encryption,e2ee,cli,devops,security,team,config,mcp,"
        "model-context-protocol,ai,ai-agents,claude,cursor,vibe-coding\n"
        "Classifier: Development Status :: 4 - Beta\n"
        "Classifier: Environment :: Console\n"
        "Classifier: Intended Audience :: Developers\n"
        "Classifier: Intended Audience :: System Administrators\n"
        "Classifier: License :: OSI Approved :: Apache Software License\n"
        "Classifier: Operating System :: MacOS\n"
        "Classifier: Operating System :: Microsoft :: Windows\n"
        "Classifier: Operating System :: POSIX :: Linux\n"
        "Classifier: Programming Language :: Rust\n"
        "Classifier: Topic :: Security\n"
        "Classifier: Topic :: Security :: Cryptography\n"
        "Classifier: Topic :: Software Development :: Build Tools\n"
        "Classifier: Topic :: System :: Systems Administration\n"
        "Classifier: Topic :: Utilities\n"
        "Requires-Python: >=3.7\n"
        "Description-Content-Type: text/markdown\n"
        "\n" + readme
    ).encode()

    for target, platform, exe in TARGETS:
        archive = os.path.join(dist, f"oqalis-v{version}-{target}.tar.gz")
        if not os.path.exists(archive):
            sys.exit(f"missing {archive}")
        with tarfile.open(archive) as tar:
            binary = tar.extractfile(exe).read()

        tag = f"py3-none-{platform}"
        info = f"{NAME}-{version}.dist-info"
        wheel = (
            "Wheel-Version: 1.0\nGenerator: oqalis-packaging\nRoot-Is-Purelib: false\n" f"Tag: {tag}\n"
        ).encode()
        files = [
            # Files under <name>.data/scripts/ are installed into the environment's bin directory.
            (f"{NAME}-{version}.data/scripts/{exe}", binary, 0o755),
            (f"{info}/METADATA", metadata, 0o644),
            (f"{info}/LICENSE", license_text, 0o644),
            (f"{info}/WHEEL", wheel, 0o644),
        ]
        record = "\n".join([record_line(p, d) for p, d, _ in files] + [f"{info}/RECORD,,"]) + "\n"
        files.append((f"{info}/RECORD", record.encode(), 0o644))

        path = os.path.join(out, f"{NAME}-{version}-{tag}.whl")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data, mode in files:
                entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.external_attr = (0o100000 | mode) << 16
                z.writestr(entry, data)
        with open(path, "wb") as f:
            f.write(buffer.getvalue())
        print(path)


if __name__ == "__main__":
    main()
