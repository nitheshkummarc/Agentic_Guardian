"""Tests for core/config.py: defaults, user overrides, refused unknown keys."""

from pathlib import Path

import pytest

from guardian.core import config


def test_defaults_load() -> None:
    """The shipped defaults load and hold the section 10 tables."""
    cfg = config.load()
    assert cfg["sources"]["allow"] == ["github.com"]
    assert cfg["leaks"]["scan_history"] is True


def test_user_file_overrides_one_key(tmp_path: Path) -> None:
    """A user file changes only the keys it sets; sibling keys keep their defaults."""
    user = tmp_path / "user.toml"
    user.write_text("[sources]\nmax_mb = 50\n", encoding="utf-8")
    cfg = config.load(user)
    assert cfg["sources"]["max_mb"] == 50
    assert cfg["sources"]["allow"] == ["github.com"]


def test_unknown_key_is_refused(tmp_path: Path) -> None:
    """A misspelt key is an error, never silently ignored."""
    user = tmp_path / "user.toml"
    user.write_text("[sources]\nmax_mbb = 50\n", encoding="utf-8")
    with pytest.raises(config.ConfigError, match="sources.max_mbb"):
        config.load(user)


def test_wrong_type_is_refused(tmp_path: Path) -> None:
    """A value of another type than the default is an error."""
    user = tmp_path / "user.toml"
    user.write_text('[sources]\nmax_mb = "big"\n', encoding="utf-8")
    with pytest.raises(config.ConfigError, match="sources.max_mb"):
        config.load(user)


def test_plugin_settings_accept_new_plugin_tables(tmp_path: Path) -> None:
    """[plugin_settings.<name>] may name a plugin the defaults do not list (a new ecosystem folder)."""
    user = tmp_path / "user.toml"
    user.write_text("[plugin_settings.cargo]\nprivate_registries = []\n", encoding="utf-8")
    assert config.load(user)["plugin_settings"]["cargo"] == {"private_registries": []}
