from mycat import update_check


def test_parse_version():
    assert update_check.parse_version("0.1.10") == (0, 1, 10)
    assert update_check.parse_version("v0.1.9") == (0, 1, 9)
    assert update_check.parse_version("0.1.10") > update_check.parse_version("0.1.9")
    assert update_check.parse_version("0.2.0") > update_check.parse_version("0.1.99")


def feed_answers(monkeypatch, version):
    monkeypatch.setattr(update_check, "latest_release", lambda **kwargs: version and {"version": version})


def test_newer_release_detects_update(monkeypatch):
    feed_answers(monkeypatch, "0.1.11")
    assert update_check.newer_release("0.1.10") == "0.1.11"


def test_newer_release_none_when_same_older_or_unknown(monkeypatch):
    for version in ("0.1.10", "0.1.9", None):
        feed_answers(monkeypatch, version)
        assert update_check.newer_release("0.1.10") is None


def test_newer_release_skips_dev_build_without_network(monkeypatch):
    called = []
    monkeypatch.setattr(update_check, "latest_release", lambda **kwargs: called.append(1))
    assert update_check.newer_release("0.0.0") is None
    assert called == []  # dev build: no network call at all
