#!/usr/bin/env python3
"""Make the release keys and sign the update feed (see mycat/update_feed.py).

Runs on the maintainer's computer only. The private keys never go to GitHub:
whoever holds one can publish an update every myCat accepts. Needs ``openssl``
and ``dpkg-deb``, and ``gh`` to download the builds and for ``--upload``.

Once:
    python tools/sign_update.py keygen ~/mycat-keys/main.pem
    python tools/sign_update.py keygen ~/mycat-keys/spare.pem   # then move it offline

Every release, after CI has attached the builds:
    python tools/sign_update.py sign 0.1.39 --key ~/mycat-keys/main.pem --upload

The very first feed also needs ``--first``. Later ones carry over the addresses
of the feed before, found online or in the copy kept beside the key; only
``--drop-feed`` removes one.

A release was a mistake: sign the good version again the same way. The feed
signed last wins, whatever its version.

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
import threading
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mycat import update_feed, updater  # noqa: E402

REPO = "batata4you/myCat"
# Where the app finds a feed attached to the GitHub release: always the latest.
GITHUB_FEED = f"https://github.com/{REPO}/releases/latest/download/{update_feed.FEED_NAME}"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
CLOCK_TOLERANCE = 600  # seconds this computer may differ from a server
ASK_TIMEOUT = 30.0  # seconds all addresses together may take to answer
UPLOAD_CHECKS = 6  # tries, 5 s apart, until GitHub serves an uploaded feed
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
    would be offered to every user again and again.

    The Windows exe and the AppImage don't say their version without being run,
    so those two are only named as unchecked."""
    unchecked = []
    for name in BUILDS:
        if name.endswith(".zip"):
            with zipfile.ZipFile(folder / name) as archive:
                built = plistlib.loads(archive.read("mycat.app/Contents/Info.plist"))["CFBundleShortVersionString"]
        elif name.endswith(".deb"):
            command = ["dpkg-deb", "--field", str(folder / name), "Version"]
            built = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
        else:
            unchecked.append(name)
            continue
        if built != version:
            raise SystemExit(f"{name} is version {built}, not {version}")
    print(f"Make sure yourself that these are {version}: {', '.join(unchecked)}")


def kept_copy(key: Path) -> Path:
    """The last feed signed with ``key``, kept beside it."""
    return key.with_name("last-" + update_feed.FEED_NAME)


def release_feeds() -> list:
    """Where the feeds of the last GitHub releases are. The latest release has
    none yet while its own feed is being signed."""
    command = ["gh", "release", "list", "--repo", REPO, "--limit", "10", "--json", "tagName", "--jq", ".[].tagName"]
    try:
        tags = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True, timeout=30).stdout.split()
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"The GitHub releases could not be listed: {exc}")
        return []
    return [f"https://github.com/{REPO}/releases/download/{tag}/{update_feed.FEED_NAME}" for tag in tags]


def ask_feeds(urls: list) -> list:
    """The valid feeds at ``urls``, asked at once. An address that is dead or not
    done in time is only named: a daemon thread can't hold up the signer."""
    found: dict = {}
    problems: dict = {}

    def ask(url: str) -> None:
        try:
            found[url] = update_feed.parse_feed(update_feed.read_url(url))
        except Exception as exc:  # noqa: BLE001 - a dead address must not stop the others
            problems[url] = exc

    threads = [threading.Thread(target=ask, args=(url,), daemon=True) for url in urls]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + ASK_TIMEOUT
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    answers = dict(found)
    for url in urls:
        if url not in answers:
            print(f"No earlier feed at {url}: {problems.get(url, 'no answer in time')}")
    return list(answers.values())


def earlier_feeds(key: Path, more: list, trust_copy: bool = False) -> list:
    """Every earlier feed that can be found, the one signed last first."""
    copies = []
    copy = kept_copy(key)
    if copy.exists():
        try:
            copies.append(update_feed.parse_feed(copy.read_bytes()))
        except update_feed.FeedError as exc:
            raise SystemExit(f"{copy} cannot be used: {exc}") from exc
    online: list = []
    asked: set = set()
    waiting = [*update_feed.FEED_URLS, *release_feeds(), *more, *(url for feed in copies for url in feed["feeds"])]
    while waiting:
        asked.update(waiting)
        answers = ask_feeds(list(dict.fromkeys(waiting)))
        online += answers
        waiting = [url for feed in answers for url in feed["feeds"] if url not in asked]
    found = sorted(copies + online, key=update_feed.feed_order, reverse=True)
    if not found:
        return []
    print(f"The feed before this one: {found[0]['version']}, signed {found[0]['issued']}")
    if not online and not trust_copy:
        raise SystemExit(
            f"Only {copy} is left of the earlier feeds. If a newer one was signed elsewhere, its addresses "
            "would be lost. Add --trust-copy if this was the last one"
        )
    return found


def next_feeds(earlier: list, add: list, drop: list) -> list:
    """The addresses for the new feed: none is lost unless it is dropped by name."""
    if update_feed.https_urls(add) != list(dict.fromkeys(add)):
        raise SystemExit("Every --feed must be an https address")
    fixed = [url for url in drop if url in update_feed.FEED_URLS]
    if fixed:
        raise SystemExit(f"Built into the app, remove it from FEED_URLS first: {', '.join(fixed)}")
    # Any earlier feed will do: the last one may have dropped the address already
    # and then failed to upload.
    unknown = [url for url in drop if not any(url in feed["feeds"] for feed in earlier)]
    if unknown:
        raise SystemExit(f"In no earlier feed, so it cannot be dropped: {', '.join(unknown)}")
    known = [*update_feed.FEED_URLS, *(earlier[0]["feeds"] if earlier else []), *add]
    feeds = [url for url in dict.fromkeys(known) if url not in drop]
    if len(feeds) > update_feed.MAX_FEED_URLS:
        limit = update_feed.MAX_FEED_URLS
        raise SystemExit(f"The app keeps {limit} addresses, these are {len(feeds)}: use --drop-feed")
    return feeds


def check_link(asset: dict, url: str) -> None:
    """Download ``url`` the way the app does and compare it with the signed file."""
    with tempfile.TemporaryDirectory() as folder:
        try:
            updater.download(url, str(Path(folder) / "build"), sha256=asset["sha256"], size=asset["size"])
        except updater.DigestMismatch as exc:
            raise SystemExit(f"{url} serves another file than the one to be signed") from exc
        except Exception as exc:  # noqa: BLE001 - whatever failed here would fail for the users too
            raise SystemExit(f"{url} cannot be downloaded: {exc}") from exc


def check_links(assets: list) -> None:
    links = [(asset, url) for asset in assets for url in asset["urls"]]
    print(f"Checking {len(links)} download links...")
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda link: check_link(*link), links))


def clock_error(url: str) -> float | None:
    """Seconds this computer is ahead of the server at ``url``; None if unknown."""
    try:
        request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "mycat"})
        try:
            with update_feed.open_url(request, timeout=30) as response:
                headers = response.headers
        except urllib.error.HTTPError as exc:  # an error page tells the time as well
            headers = exc.headers
        return datetime.now(timezone.utc).timestamp() - parsedate_to_datetime(headers["Date"]).timestamp()
    except Exception as exc:  # noqa: BLE001 - another server may still answer
        print(f"No time from {url}: {exc}")
        return None


def check_clock(urls: list) -> None:
    """Stop when no server agrees with this computer's clock: installs refuse every
    feed dated earlier than one they have accepted."""
    errors = [error for error in map(clock_error, urls) if error is not None]
    if not errors:
        raise SystemExit("No server told the time, so the signing date cannot be checked")
    nearest = min(errors, key=abs)
    if abs(nearest) > CLOCK_TOLERANCE:
        way = "ahead" if nearest > 0 else "behind"
        raise SystemExit(f"This computer's clock is {abs(nearest) / 60:.0f} minutes {way}. Correct it and sign again")


def signing_date(earlier: list) -> str:
    """Now, or just after the previous feed when that one was dated ahead: an
    earlier date would be refused by everyone who accepted it."""
    issued = datetime.now(timezone.utc).strftime(DATE_FORMAT)
    if earlier and earlier[0]["issued"] >= issued:
        later = datetime.strptime(earlier[0]["issued"], DATE_FORMAT) + timedelta(seconds=1)
        issued = later.strftime(DATE_FORMAT)
        print(f"The feed before this one is dated {earlier[0]['issued']}, so this one is dated {issued}.")
    return issued


def upload(version: str, feed: Path) -> None:
    """Attach the feed to its release and to the latest one, the only one the app
    reads, and make sure the app's address now serves it."""
    command = ["gh", "release", "view", "--repo", REPO, "--json", "tagName", "--jq", ".tagName"]
    latest = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    for tag in dict.fromkeys([version, latest]):
        subprocess.run(["gh", "release", "upload", tag, str(feed), "--repo", REPO, "--clobber"], check=True)
        print(f"Uploaded to the GitHub release {tag}.")
    problem = "it serves another file"
    for attempt in range(UPLOAD_CHECKS):
        if attempt:
            time.sleep(5)
        try:
            if update_feed.read_url(GITHUB_FEED) == feed.read_bytes():
                print(f"{GITHUB_FEED} serves the new feed.")
                return
        except Exception as exc:  # noqa: BLE001 - reported below when it stays that way
            problem = str(exc)
    raise SystemExit(f"Users do NOT get this feed yet. {GITHUB_FEED}: {problem}")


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
    if update_feed.https_urls(base_urls) != base_urls:
        raise SystemExit("Every --base-url must be an https address, given once")
    earlier = earlier_feeds(args.key, args.feed, args.trust_copy)
    if not earlier and not args.first:
        raise SystemExit(
            f"No earlier feed was found, so its addresses would be lost. Put a copy at {kept_copy(args.key)}, "
            "or add --first if none was ever published"
        )
    feeds = next_feeds(earlier, args.feed, args.drop_feed)
    with tempfile.TemporaryDirectory() as temporary:
        folder = args.files
        if folder is None:
            folder = Path(temporary)
            patterns = [part for name in BUILDS for part in ("--pattern", name)]
            subprocess.run(
                ["gh", "release", "download", version, "--repo", REPO, "--dir", temporary, *patterns], check=True
            )
        payload = build_payload(version, folder, base_urls, feeds, signing_date(earlier), args.page)
        check_versions(version, folder)
        check_clock([*base_urls, *feeds])
        content = json.loads(payload)
        check_links(content["assets"])
        feed = sign_payload(payload, args.key)
    # The app's own check, with the app's own keys: a feed users would reject
    # must not leave this computer.
    checked = update_feed.parse_feed(feed)
    if {**checked, "assets": list(checked["assets"].values())} != content:
        raise SystemExit("The app would read this feed differently, nothing was written")
    args.out.write_bytes(feed)
    try:
        kept_copy(args.key).write_bytes(feed)
    except OSError as exc:
        print(f"Keep a copy of {args.out} yourself, it could not be put beside the key: {exc}")
    print(f"Signed {version}: {args.out}")
    for name, asset in checked["assets"].items():
        print(f"  {asset['sha256']}  {name}")
    if args.upload:
        upload(version, args.out)
    others = [url for url in feeds if not (args.upload and url == GITHUB_FEED)]
    if others:
        print("Now put the file at:", *others, sep="\n  ")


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
    one.add_argument("--drop-feed", action="append", default=[], help="an address the app should no longer ask")
    one.add_argument("--trust-copy", action="store_true", help="no address answers, go on from the copy beside the key")
    one.add_argument("--first", action="store_true", help="no feed was ever published before this one")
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
