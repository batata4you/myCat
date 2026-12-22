"""The signed update feed: only the maintainer's key decides, the address does not."""

import base64
import http.client
import http.server
import importlib.util
import json
import plistlib
import shutil
import threading
import urllib.request
import zipfile
from pathlib import Path

import pytest
from PySide6 import QtCore, QtWidgets

from mycat import ed25519, update_check, update_feed, updater

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sign_update", ROOT / "tools" / "sign_update.py")
sign_update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sign_update)

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl signs the test feeds")
ISSUED = "2026-12-22T10:00:00Z"
LATER = "2026-12-23T10:00:00Z"
PAGE = "https://example.com/releases"
GITHUB = update_feed.FEED_URLS[0]
MIRROR = "https://example.com/mycat-update.json"


@pytest.fixture
def key(tmp_path):
    path = tmp_path / "keys" / "main.pem"
    return path, sign_update.keygen(path, encrypt=False)


@pytest.fixture
def builds(tmp_path):
    folder = tmp_path / "builds"
    folder.mkdir()
    for name in sign_update.BUILDS:
        (folder / name).write_bytes(name.encode())
        if name.endswith(".zip"):
            with zipfile.ZipFile(folder / name, "w") as archive:
                plist = plistlib.dumps({"CFBundleShortVersionString": "0.1.39"})
                archive.writestr("mycat.app/Contents/Info.plist", plist)
    return folder


def feed_file(key_path, folder, version="0.1.39", issued=ISSUED, feeds=()):
    payload = sign_update.build_payload(version, folder, ["https://example.com/files"], list(feeds), issued, PAGE)
    return sign_update.sign_payload(payload, key_path)


class Response:
    def __init__(self, body):
        self.body = body

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener_for(answers, asked=None):
    """Serves ``answers`` by URL; an address without one is dead."""

    def opener(request, timeout=None):
        if asked is not None:
            asked.append(request)
        if request.full_url not in answers:
            raise OSError("unreachable")
        return Response(answers[request.full_url])

    return opener


# RFC 8032, section 7.1, tests 1 to 3.
VECTORS = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
        "387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc659"
        "4a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.mark.parametrize(("public", "message", "signature"), VECTORS)
def test_ed25519_rfc_vectors(public, message, signature):
    public, message, signature = bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature)
    assert ed25519.verify(public, message, signature)
    assert not ed25519.verify(public, message + b"x", signature)
    assert not ed25519.verify(public, message, signature[:-1] + bytes([signature[-1] ^ 1]))
    # The same signature with the group order added must not pass a second time.
    scalar = int.from_bytes(signature[32:], "little") + ed25519.ORDER
    assert not ed25519.verify(public, message, signature[:32] + scalar.to_bytes(32, "little"))
    assert not ed25519.verify(public[:-1], message, signature)


@needs_openssl
def test_a_feed_from_either_key_is_accepted(key, builds, tmp_path):
    spare_path = tmp_path / "keys" / "spare.pem"
    keys = (key[1], sign_update.keygen(spare_path, encrypt=False))
    for path in (key[0], spare_path):
        feed = update_feed.parse_feed(feed_file(path, builds, feeds=[MIRROR]), keys)
        assert feed["version"] == "0.1.39" and feed["feeds"] == [MIRROR]
        asset = updater.release_asset(feed, "mycat-windows-x64.exe")
        assert asset["urls"] == ["https://example.com/files/mycat-windows-x64.exe"]
        assert feed["page"] == PAGE
        assert asset["size"] == (builds / "mycat-windows-x64.exe").stat().st_size
        assert asset["sha256"] == sign_update.sha256_of(builds / "mycat-windows-x64.exe")
        assert updater.release_asset(feed, "mycat-windows-x64") is None
        assert updater.release_asset(None, "mycat-windows-x64.exe") is None


@needs_openssl
def test_forged_changed_or_unsigned_feeds_are_refused(key, builds, tmp_path):
    good = feed_file(key[0], builds)
    stranger_path = tmp_path / "keys" / "stranger.pem"
    sign_update.keygen(stranger_path, encrypt=False)
    changed = json.loads(good)
    changed["payload"] = changed["payload"].replace("0.1.39", "9.9.9")
    no_context = json.loads(good)
    no_context["payload"] = "x"
    refused = [
        feed_file(stranger_path, builds),
        json.dumps(changed).encode(),
        json.dumps(no_context).encode(),
        json.dumps({"payload": json.loads(good)["payload"]}).encode(),
        json.dumps({"payload": 5, "signature": ""}).encode(),
        b"[]",
        b"<html>Not Found</html>",
        b"\xff\xfe",
    ]
    for raw in refused:
        with pytest.raises(update_feed.FeedError):
            update_feed.parse_feed(raw, (key[1],))
    with pytest.raises(update_feed.FeedError):
        update_feed.parse_feed(good, ())  # no key built in: nothing is trusted


@needs_openssl
def test_signed_but_broken_content_is_refused(key, builds):
    good = json.loads(sign_update.build_payload("0.1.39", builds, ["https://example.com/f"], [], ISSUED, PAGE))
    for change in (
        {"version": "../../evil"},
        {"version": None},
        {"issued": "yesterday"},
        {"assets": [{"name": "a", "sha256": "0" * 63, "size": 1, "urls": ["https://example.com/a"]}]},
        {"assets": [{"name": "a", "sha256": "0" * 64, "size": 1, "urls": ["http://example.com/a"]}]},
        {"assets": [{"name": "a", "sha256": "0" * 64, "size": 0, "urls": ["https://example.com/a"]}]},
        {"assets": [{"name": "a", "sha256": "0" * 64, "size": "1", "urls": ["https://example.com/a"]}]},
    ):
        raw = sign_update.sign_payload(json.dumps({**good, **change}), key[0])
        with pytest.raises(update_feed.FeedError):
            update_feed.parse_feed(raw, (key[1],))


@needs_openssl
def test_a_stale_address_cannot_hide_the_new_version(key, builds, tmp_path, monkeypatch):
    """The old account still serves its last file; the mirror has the new one."""
    monkeypatch.setattr(update_feed, "FEED_URLS", (GITHUB, MIRROR))
    old, new = feed_file(key[0], builds, "0.1.9"), feed_file(key[0], builds, "0.1.10", issued=LATER)
    for answers in (
        {GITHUB: old, MIRROR: new},
        {GITHUB: new, MIRROR: old},
        {MIRROR: new},
        {GITHUB: b"junk", MIRROR: new},
    ):
        feed = update_feed.newest_feed(tmp_path, opener_for(answers), (key[1],))
        assert feed["version"] == "0.1.10"


@needs_openssl
def test_an_address_learned_from_a_feed_outlives_the_built_in_one(key, builds, tmp_path):
    first = feed_file(key[0], builds, feeds=[GITHUB, MIRROR])
    update_feed.newest_feed(tmp_path, opener_for({GITHUB: first}), (key[1],))
    # The account is gone; only the address learned earlier still answers.
    later = feed_file(key[0], builds, "0.1.40", feeds=[MIRROR])
    assert update_feed.newest_feed(tmp_path, opener_for({MIRROR: later}), (key[1],))["version"] == "0.1.40"


@needs_openssl
def test_a_later_signature_counts_more_than_a_higher_version(key, builds, tmp_path, monkeypatch):
    """A release signed with a wrong, too high number can be taken back."""
    monkeypatch.setattr(update_feed, "FEED_URLS", (GITHUB, MIRROR))
    wrong = feed_file(key[0], builds, "0.1.93", feeds=[GITHUB])
    right = feed_file(key[0], builds, "0.1.40", issued=LATER, feeds=[MIRROR])
    feed = update_feed.newest_feed(tmp_path, opener_for({GITHUB: wrong, MIRROR: right}), (key[1],))
    assert feed["version"] == "0.1.40"
    assert update_feed.load_state(tmp_path) == {"issued": LATER, "feeds": [MIRROR]}


@needs_openssl
def test_a_replayed_old_feed_is_refused_and_erases_nothing(key, builds, tmp_path):
    old = feed_file(key[0], builds, "0.1.39", feeds=[GITHUB])
    new = feed_file(key[0], builds, "0.1.40", issued=LATER, feeds=[GITHUB, MIRROR])
    newest = feed_file(key[0], builds, "0.1.41", issued="2026-12-24T10:00:00Z", feeds=[MIRROR])
    assert update_feed.newest_feed(tmp_path, opener_for({GITHUB: new}), (key[1],))["version"] == "0.1.40"
    # The lost address serves its old, still correctly signed file; the mirror is down.
    assert update_feed.newest_feed(tmp_path, opener_for({GITHUB: old}), (key[1],)) is None
    answers = {GITHUB: old, MIRROR: newest}
    assert update_feed.newest_feed(tmp_path, opener_for(answers), (key[1],))["version"] == "0.1.41"


@needs_openssl
def test_the_address_that_answered_is_kept_even_when_the_feed_omits_it(key, builds, tmp_path):
    first = feed_file(key[0], builds, feeds=[GITHUB, MIRROR])
    update_feed.newest_feed(tmp_path, opener_for({GITHUB: first}), (key[1],))
    forgot = feed_file(key[0], builds, "0.1.40", issued=LATER, feeds=[GITHUB])
    update_feed.newest_feed(tmp_path, opener_for({MIRROR: forgot}), (key[1],))
    assert MIRROR in update_feed.load_state(tmp_path)["feeds"]


@pytest.mark.parametrize("text", ["", "[]", "{", '{"issued": 5, "feeds": []}', '{"issued": "9", "feeds": []}'])
def test_a_damaged_state_file_is_ignored(tmp_path, text):
    (tmp_path / update_feed.STATE_NAME).write_text(text, encoding="utf-8")
    assert update_feed.load_state(tmp_path) == {"issued": "", "feeds": []}


def test_a_redirect_body_is_never_read():
    """The standard handler reads it to the end, however long it is."""
    sent = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/end":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"done")
                return
            self.send_response(302)
            self.send_header("Location", "/end")
            self.end_headers()
            try:
                for _ in range(200):  # 200 MB, far beyond any socket buffer
                    self.wfile.write(bytes(1 << 20))
                    sent.append(1)
            except OSError:
                pass

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        request = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/start")
        with update_feed.open_url(request, timeout=10) as response:
            assert response.read() == b"done"
        assert len(sent) < 100
    finally:
        server.shutdown()
        server.server_close()


def test_an_unverified_feed_teaches_no_addresses(tmp_path):
    raw = json.dumps({"payload": json.dumps({"feeds": [MIRROR]}), "signature": base64.b64encode(bytes(64)).decode()})
    assert update_feed.newest_feed(tmp_path, opener_for({GITHUB: raw.encode()}), ()) is None
    assert update_feed.load_state(tmp_path) == {"issued": "", "feeds": []}


def test_a_silent_address_does_not_hold_up_the_check(tmp_path):
    release = threading.Event()

    def opener(request, timeout=None):
        release.wait(20)
        raise OSError("late")

    assert update_feed.newest_feed(tmp_path, opener, (), total_timeout=0.2) is None
    release.set()


def test_the_check_sends_no_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    asked = []
    update_feed.newest_feed(tmp_path, opener_for({}, asked), ())
    assert [request.full_url for request in asked] == list(update_feed.FEED_URLS)
    assert not any("Authorization" in request.headers for request in asked)


def test_built_in_settings_are_usable():
    assert list(update_feed.FEED_URLS) == update_feed.https_urls(list(update_feed.FEED_URLS))
    assert all(len(base64.b64decode(key, validate=True)) == 32 for key in update_feed.PUBLIC_KEYS)


def test_the_signer_covers_every_build_the_app_can_ask_for(monkeypatch):
    names = {updater.asset_name(kind) for kind in ("windows", "appimage", "deb")}
    for machine in ("arm64", "x86_64"):
        monkeypatch.setattr(updater.platform, "machine", lambda value=machine: value)
        names.add(updater.asset_name("macos"))
    assert names == set(sign_update.BUILDS)


def test_the_signer_refuses_an_incomplete_release(builds):
    (builds / "mycat-linux-amd64.deb").unlink()
    with pytest.raises(SystemExit, match="mycat-linux-amd64.deb"):
        sign_update.build_payload("0.1.39", builds, ["https://example.com"], [], ISSUED, PAGE)


@needs_openssl
def test_a_key_is_private_and_never_overwritten(key):
    assert key[0].stat().st_mode & 0o777 == 0o600
    with pytest.raises(SystemExit):
        sign_update.keygen(key[0], encrypt=False)


def test_download_asset_moves_on_to_the_next_link(monkeypatch, tmp_path):
    tried = []

    def download(url, dest, progress=None, sha256="", size=0):
        tried.append(url)
        if url.endswith("dead"):
            raise OSError("gone")
        if url.endswith("cut"):
            raise http.client.IncompleteRead(b"half")
        if url.endswith("other"):
            raise updater.DigestMismatch("another file")

    monkeypatch.setattr(updater, "download", download)
    links = [f"https://example.com/{end}" for end in ("dead", "cut", "other", "good")]
    updater.download_asset({"name": "a", "urls": links, "sha256": "0" * 64, "size": 1}, str(tmp_path / "a"))
    assert tried == links
    with pytest.raises(updater.DigestMismatch):
        updater.download_asset({"name": "a", "urls": links[:3], "sha256": "0" * 64, "size": 1}, str(tmp_path / "a"))


def test_download_asset_stops_at_a_cancel(monkeypatch, tmp_path):
    tried = []

    def download(url, dest, progress=None, sha256="", size=0):
        tried.append(url)
        raise RuntimeError("cancelled")

    monkeypatch.setattr(updater, "download", download)
    asset = {"name": "a", "urls": ["https://a.example", "https://b.example"], "sha256": "", "size": 1}
    with pytest.raises(RuntimeError):
        updater.download_asset(asset, "x")
    assert tried == ["https://a.example"]


def test_update_check_survives_a_broken_feed_reader(monkeypatch):
    def boom(config_dir, **kwargs):
        raise ValueError("unexpected")

    monkeypatch.setattr(update_feed, "newest_feed", boom)
    assert update_check.latest_release() is None


class EndlessResponse:
    headers: dict = {}

    def read(self, size):
        return bytes(size)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_an_endless_download_is_cut_off_at_the_signed_size(monkeypatch, tmp_path):
    monkeypatch.setattr(update_feed, "open_url", lambda request, timeout: EndlessResponse())
    seen = []
    with pytest.raises(updater.DigestMismatch):
        updater.download("https://example.com/a", str(tmp_path / "a"), lambda *step: seen.append(step), size=200_000)
    assert seen and all(done <= 200_000 and total == 200_000 for done, total in seen)
    assert not (tmp_path / "a").exists()


def test_a_crawling_download_gives_way(monkeypatch, tmp_path):
    clock = iter(range(0, 10_000, 100))
    monkeypatch.setattr(updater.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(EndlessResponse, "read", lambda self, size: b"x")
    monkeypatch.setattr(update_feed, "open_url", lambda request, timeout: EndlessResponse())
    with pytest.raises(OSError, match="too slow"):
        updater.download("https://example.com/a", str(tmp_path / "a"), size=1000)


@needs_openssl
def test_the_sign_command_from_end_to_end(key, builds, tmp_path, monkeypatch, capsys):
    out = tmp_path / update_feed.FEED_NAME
    command = ["sign_update.py", "sign", "0.1.39", "--key", str(key[0]), "--files", str(builds), "--feed", MIRROR]

    def run(*extra):
        monkeypatch.setattr(sign_update.sys, "argv", [*command, "--out", str(out), *extra])
        sign_update.main()

    with pytest.raises(SystemExit, match="would reject"):  # the key is not built into the app
        run()
    monkeypatch.setattr(update_feed, "PUBLIC_KEYS", (key[1],))
    command[2] = "0.1.93"
    with pytest.raises(SystemExit, match="is version 0.1.39"):
        run()
    command[2] = "0.1.39"
    assert not out.exists()
    run("--page", PAGE)
    feed = update_feed.parse_feed(out.read_bytes())
    assert feed["feeds"] == [GITHUB, MIRROR] and feed["page"] == PAGE
    assert "PRIVATE" not in capsys.readouterr().out
    out = tmp_path / "other.json"
    with pytest.raises(SystemExit, match=update_feed.FEED_NAME):
        run("--upload")


def test_the_failure_box_shows_server_text_as_plain_text(qapp, monkeypatch):
    from mycat import main

    shown = []
    monkeypatch.setattr(QtWidgets.QMessageBox, "exec", lambda box: shown.append((box.textFormat(), box.text())))
    window = QtWidgets.QWidget()
    for releases in (False, True):
        main.PixelCatWindow.on_update_failed(window, '<a href="https://example.com">new version</a>', releases)
    assert [kind for kind, text in shown] == [QtCore.Qt.TextFormat.PlainText] * 2


def test_the_releases_button_follows_the_signed_page():
    from types import SimpleNamespace

    from mycat import main

    assert main.PixelCatWindow.releases_page(SimpleNamespace()) == updater.RELEASES_PAGE
    assert main.PixelCatWindow.releases_page(SimpleNamespace(signed_releases_page=PAGE)) == PAGE
