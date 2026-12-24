"""The signed update feed: what the newest myCat is and where to get it.

The app trusts the maintainer's signature, not an address. One small file,
``mycat-update.json``, names the newest version, every build's sha256 and
download links, and the addresses to ask next time. It is signed on the
maintainer's computer (``tools/sign_update.py``) and can lie on any host, so
losing an account or a domain costs one address, not the update channel, and
whoever takes over an abandoned address cannot forge an update.

Every known address is asked and the valid answer signed last wins, so an old
file (a locked account, a stale mirror) cannot hide a newer one, and a release
signed by mistake can be taken back by signing again. The signing date and the
addresses of the newest feed ever accepted are kept beside ``config.ini``: the
addresses are asked next to the built-in ones, and an older feed is refused from
then on, even when it is the only one that can be reached.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from . import ed25519

logger = logging.getLogger(__name__)

FEED_NAME = "mycat-update.json"

# Addresses built into this version. Add the maintainer's own domain and a
# mirror outside GitHub here; a signed feed can add more later.
FEED_URLS = (f"https://github.com/batata4you/myCat/releases/latest/download/{FEED_NAME}",)

# Public halves (base64, 32 bytes) of the two release keys: the everyday one and
# the spare kept offline. A feed signed by either is accepted. While this is
# empty nothing can be verified, so no update is ever offered.
PUBLIC_KEYS: tuple = ()

# Signed together with the payload, so a signature made for anything else with
# the same key is never taken for an update feed.
SIGNATURE_CONTEXT = b"mycat-update-v1\n"

# Beside config.ini. Not a config.ini section: this is written from a background
# thread and must not race a settings save.
STATE_NAME = "update-feed-state.json"
FEED_LIMIT = 1 << 20  # bytes read from one address
MAX_FEED_URLS = 10
# The startup check and the menu check run on threads of their own.
STATE_LOCK = threading.Lock()
FEED_TIMEOUT = 6.0  # seconds one address may stay silent
TOTAL_TIMEOUT = 12.0  # seconds the whole check may take

VERSION_RE = re.compile(r"[0-9]+(\.[0-9]+){1,3}")
ISSUED_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}")


class FeedError(Exception):
    """The file is not a feed this app may trust."""


class BoundedRedirects(urllib.request.HTTPRedirectHandler):
    """Follows redirects without reading their bodies.

    The standard handler reads the body of a redirect to its end first, so an
    address that sends an endless one would fill the memory."""

    def http_error_302(self, req, fp, code, msg, headers):
        fp.read = lambda *args: b""
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def open_url(request, timeout: float):
    """urlopen for addresses that are not trusted."""
    return urllib.request.build_opener(BoundedRedirects).open(request, timeout=timeout)


def https_urls(values) -> list:
    """The https links of a list, in order and without repeats."""
    found = []
    for value in values if isinstance(values, list) else []:
        if isinstance(value, str) and re.fullmatch(r"https://[^\s\"'<>\\]+", value) and value not in found:
            found.append(value)
    return found


def signed_bytes(payload: str) -> bytes:
    """Exactly the bytes the signature covers."""
    return SIGNATURE_CONTEXT + payload.encode("utf-8")


def parse_feed(raw: bytes, public_keys=None) -> dict:
    """The verified content of a feed file; raises FeedError otherwise.

    The payload travels as a string and is parsed only after its signature has
    been checked, so nothing unsigned is ever interpreted.
    """
    keys = PUBLIC_KEYS if public_keys is None else public_keys
    try:
        envelope = json.loads(raw.decode("utf-8"))
        payload = envelope["payload"]
        message = signed_bytes(payload)
        signature = base64.b64decode(envelope["signature"], validate=True)
        trusted = any(ed25519.verify(base64.b64decode(key), message, signature) for key in keys)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise FeedError(f"not a feed file: {exc}") from exc
    if not trusted:
        raise FeedError("the signature is not from a myCat release key")
    try:
        data = json.loads(payload)
        version, issued = data["version"], data["issued"]
        if not VERSION_RE.fullmatch(version) or not ISSUED_RE.fullmatch(issued):
            raise FeedError("bad version or date")
        assets = {}
        for entry in data["assets"]:
            urls = https_urls(entry["urls"])
            name, sha256, size = str(entry["name"]), entry["sha256"], entry["size"]
            if not SHA256_RE.fullmatch(sha256) or type(size) is not int or size <= 0 or not urls:
                raise FeedError(f"bad entry for {name}")
            assets[name] = {"name": name, "sha256": sha256, "size": size, "urls": urls}
        pages = https_urls([data.get("page")])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FeedError(f"broken signed content: {exc}") from exc
    return {
        "version": version,
        "issued": issued,
        "assets": assets,
        "page": pages[0] if pages else "",
        "feeds": https_urls(data.get("feeds"))[:MAX_FEED_URLS],
    }


def feed_order(feed: dict) -> tuple:
    """Sort key: the feed signed last is the one that counts."""
    return feed["issued"], [int(part) for part in feed["version"].split(".")]


def load_state(config_dir: Path) -> dict:
    """The signing date and addresses of the newest feed this install accepted."""
    try:
        state = json.loads((config_dir / STATE_NAME).read_text(encoding="utf-8"))
        issued = state["issued"]
        if ISSUED_RE.fullmatch(issued):
            return {"issued": issued, "feeds": https_urls(state["feeds"])[:MAX_FEED_URLS]}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return {"issued": "", "feeds": []}


def save_state(state: dict, config_dir: Path) -> None:
    """Keep ``state``; the file on disk is always a whole one."""
    temp_name = ""
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        handle_fd, temp_name = tempfile.mkstemp(dir=config_dir, prefix=STATE_NAME + ".", suffix=".tmp")
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, config_dir / STATE_NAME)
    except OSError as exc:
        logger.debug("Could not keep the update addresses: %s", exc)
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def read_url(url: str, opener=None) -> bytes:
    """The body at ``url``. No GitHub token or other identity is ever sent."""
    open_fn = opener or open_url
    request = urllib.request.Request(url, headers={"User-Agent": "mycat", "Cache-Control": "no-cache"})
    with open_fn(request, timeout=FEED_TIMEOUT) as response:
        body = response.read(FEED_LIMIT + 1)
    if len(body) > FEED_LIMIT:
        raise FeedError("the file is too large")
    return body


def newest_feed(config_dir: Path, opener=None, public_keys=None, total_timeout: float = TOTAL_TIMEOUT) -> dict | None:
    """Ask every known address at once; the newest valid feed, or None.

    None means that no address gave a valid feed, or only feeds older than one
    this install has already accepted. It never means "you are up to date".
    """
    state = load_state(config_dir)
    urls = list(dict.fromkeys([*FEED_URLS, *state["feeds"]]))
    answers: list = []

    def ask(url: str) -> None:
        try:
            answers.append((url, parse_feed(read_url(url, opener), public_keys)))
        except Exception as exc:  # noqa: BLE001 - one dead address must not stop the others
            logger.debug("Update feed %s: %s", url, exc)

    threads = [threading.Thread(target=ask, args=(url,), name="mycat-update-feed", daemon=True) for url in urls]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + total_timeout
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    found = list(answers)
    if not found:
        return None
    best = max((feed for _, feed in found), key=feed_order)
    # Every address that gave the newest feed is kept, even when the feed itself
    # does not list it. The listed ones come first, so the limit never cuts them.
    feeds = best["feeds"] + [url for url, feed in found if feed["issued"] == best["issued"]]
    with STATE_LOCK:
        # Read again: another check may have accepted a newer feed meanwhile.
        state = load_state(config_dir)
        if best["issued"] < state["issued"]:
            logger.debug("The newest update feed found is older than one already accepted")
            return None
        if best["issued"] == state["issued"]:
            feeds += state["feeds"]
        fresh = {"issued": best["issued"], "feeds": list(dict.fromkeys(feeds))[:MAX_FEED_URLS]}
        if fresh["issued"] != state["issued"] or sorted(fresh["feeds"]) != sorted(state["feeds"]):
            save_state(fresh, config_dir)
    return best


__all__ = [
    "FEED_NAME",
    "FEED_URLS",
    "PUBLIC_KEYS",
    "FeedError",
    "newest_feed",
    "open_url",
    "parse_feed",
    "signed_bytes",
]
