#!/usr/bin/env python3
"""Make the release keys and sign the update feed (see mycat/update_feed.py).

Runs on the maintainer's computer only. The private keys never go to GitHub:
whoever holds one can publish an update every myCat accepts. Needs ``openssl``,
and ``gh`` to download the builds and for ``--upload``.

Once:
    python tools/sign_update.py keygen ~/mycat-keys/main.pem
    python tools/sign_update.py keygen ~/mycat-keys/spare.pem   # then move it offline

Every release, after CI has attached the builds:
    python tools/sign_update.py sign 0.1.39 --key ~/mycat-keys/main.pem --upload

Moved to another host: put the files there and sign again with ``--files`` and
``--base-url``, then place the feed at any address the app already asks.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mycat import update_feed, updater  # noqa: E402

REPO = "batata4you/myCat"
# Every name updater.asset_name() can ask for.
BUILDS = (
    "mycat-windows-x64.exe",
    "mycat-macos-arm64.zip",
    "mycat-macos-x64.zip",
    "mycat-linux-x86_64.AppImage",
    "mycat-linux-amd64.deb",
)


def public_key(key: Path) -> str:
    done = subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], check=True, stdout=subprocess.PIPE
    )
    return base64.b64encode(done.stdout[-32:]).decode("ascii")


def keygen(key: Path, encrypt: bool = True) -> str:
    """Create a private key, asking for a passphrase, and return its public half."""
    if key.exists():
        raise SystemExit(f"{key} already exists, a release key is never overwritten")
    key.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # The file is private from the start; openssl then writes into it.
    os.close(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    command = ["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)]
    try:
        subprocess.run(command + (["-aes-256-cbc"] if encrypt else []), check=True)
        return public_key(key)
    except BaseException:
        key.unlink(missing_ok=True)
        raise


def sha256_of(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def check_versions(version: str, folder: Path) -> None:
    """Stop when the builds are not the version that was typed: a wrong number
    would be offered to every user again and again."""
    for name in BUILDS:
        if not name.endswith(".zip"):
            continue
        with zipfile.ZipFile(folder / name) as archive:
            built = plistlib.loads(archive.read("mycat.app/Contents/Info.plist"))["CFBundleShortVersionString"]
        if built != version:
            raise SystemExit(f"{name} is version {built}, not {version}")


def build_payload(version: str, folder: Path, base_urls: list, feeds: list, issued: str, page: str) -> str:
    missing = [name for name in BUILDS if not (folder / name).is_file()]
    if missing:
        raise SystemExit(f"These builds are missing: {', '.join(missing)}")
    assets = [
        {
            "name": name,
            "sha256": sha256_of(folder / name),
            "size": (folder / name).stat().st_size,
            "urls": [f"{base.rstrip('/')}/{name}" for base in base_urls],
        }
        for name in BUILDS
    ]
    content = {"version": version, "issued": issued, "page": page, "feeds": feeds, "assets": assets}
    return json.dumps(content, indent=1)


def sign_payload(payload: str, key: Path) -> bytes:
    """The finished feed file."""
    with tempfile.TemporaryDirectory() as folder:
        message = Path(folder) / "message"
        message.write_bytes(update_feed.signed_bytes(payload))
        done = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(message)],
            check=True,
            stdout=subprocess.PIPE,
        )
    signature = base64.b64encode(done.stdout).decode("ascii")
    return json.dumps({"payload": payload, "signature": signature}, indent=1).encode("utf-8")


def sign(args) -> None:
    version = args.version
    if args.upload and args.out.name != update_feed.FEED_NAME:
        raise SystemExit(f"The app asks for {update_feed.FEED_NAME}, so an uploaded feed must have that name")
    base_urls = args.base_url or [f"https://github.com/{REPO}/releases/download/{version}"]
    feeds = list(dict.fromkeys([*update_feed.FEED_URLS, *args.feed]))
    issued = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with tempfile.TemporaryDirectory() as temporary:
        folder = args.files
        if folder is None:
            folder = Path(temporary)
            patterns = [part for name in BUILDS for part in ("--pattern", name)]
            subprocess.run(
                ["gh", "release", "download", version, "--repo", REPO, "--dir", temporary, *patterns], check=True
            )
        payload = build_payload(version, folder, base_urls, feeds, issued, args.page)
        check_versions(version, folder)
        feed = sign_payload(payload, args.key)
    # The app's own check, with the app's own keys: a feed users would reject
    # must not leave this computer.
    checked = update_feed.parse_feed(feed)
    expected = (version, feeds, args.page, set(BUILDS))
    if (checked["version"], checked["feeds"], checked["page"], set(checked["assets"])) != expected:
        raise SystemExit("The app would read this feed differently, nothing was written")
    args.out.write_bytes(feed)
    print(f"Signed {version}: {args.out}")
    for name, asset in checked["assets"].items():
        print(f"  {asset['sha256']}  {name}")
    if args.upload:
        subprocess.run(["gh", "release", "upload", version, str(args.out), "--repo", REPO, "--clobber"], check=True)
        print("Uploaded to the GitHub release.")
    print("Copy the file to every other address in FEED_URLS as well.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Release keys and the signed update feed.")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("keygen", help="create a private key and print its public half")
    make.add_argument("key", type=Path)
    one = commands.add_parser("sign", help="sign the feed of a release")
    one.add_argument("version")
    one.add_argument("--key", type=Path, required=True)
    one.add_argument("--files", type=Path, help="folder with the builds; default: download them from the release")
    one.add_argument("--base-url", action="append", help="where the builds lie; repeat for mirrors")
    one.add_argument("--feed", action="append", default=[], help="one more address the app should ask from now on")
    one.add_argument("--page", default=updater.RELEASES_PAGE, help="what the Releases button opens")
    one.add_argument("--out", type=Path, default=Path(update_feed.FEED_NAME))
    one.add_argument("--upload", action="store_true", help="attach the feed to the GitHub release")
    args = parser.parse_args()
    if args.command == "keygen":
        print(f"Public key for PUBLIC_KEYS in mycat/update_feed.py: {keygen(args.key)}")
        return
    try:
        sign(args)
    except update_feed.FeedError as exc:
        raise SystemExit(f"The app would reject this feed: {exc}") from exc


if __name__ == "__main__":
    main()
