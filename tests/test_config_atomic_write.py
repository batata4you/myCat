"""config.ini is replaced whole or left alone, never emptied halfway."""

import configparser
import os
import stat
import sys

import pytest

from mycat import config_store


def sample_config(**values) -> configparser.ConfigParser:
    config = configparser.ConfigParser()
    config.add_section("github")
    config["github"].update(values)
    return config


def test_write_config_round_trips(tmp_path):
    cfg = tmp_path / "config.ini"
    config_store.write_config(sample_config(token="abc", accounts="кот"), cfg)
    stored = config_store.read_config(cfg)
    assert stored["github"]["token"] == "abc"
    assert stored["github"]["accounts"] == "кот"
    assert [path.name for path in tmp_path.iterdir()] == ["config.ini"]  # no temp file left behind


def test_failed_write_keeps_the_old_config(tmp_path, monkeypatch):
    cfg = tmp_path / "config.ini"
    config_store.write_config(sample_config(token="precious"), cfg)

    def full_disk(descriptor):
        raise OSError("No space left on device")

    monkeypatch.setattr(config_store.os, "fsync", full_disk)
    with pytest.raises(OSError):
        config_store.write_config(sample_config(token="new"), cfg)
    monkeypatch.undo()

    assert config_store.read_config(cfg)["github"]["token"] == "precious"
    assert [path.name for path in tmp_path.iterdir()] == ["config.ini"]


def test_write_section_survives_a_failed_write(tmp_path, monkeypatch):
    cfg = tmp_path / "config.ini"
    config_store.write_section("github", {"token": "precious"}, cfg)

    def full_disk(descriptor):
        raise OSError("No space left on device")

    monkeypatch.setattr(config_store.os, "fsync", full_disk)
    config_store.write_section("window", {"x": 10}, cfg)  # logged, never raised
    monkeypatch.undo()

    stored = config_store.read_config(cfg)
    assert stored["github"]["token"] == "precious"
    assert not stored.has_section("window")


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX file modes and symlinks")
def test_write_config_is_private_and_keeps_a_symlink(tmp_path):
    real = tmp_path / "dotfiles" / "mycat.ini"
    real.parent.mkdir()
    real.write_text("[github]\ntoken = old\n", encoding="utf-8")
    link = tmp_path / "config.ini"
    link.symlink_to(real)

    config_store.write_config(sample_config(token="new"), link)

    assert link.is_symlink()
    assert os.path.realpath(link) == str(real)
    assert config_store.read_config(real)["github"]["token"] == "new"
    assert stat.S_IMODE(real.stat().st_mode) == 0o600
