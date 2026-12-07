"""core/edits.py: json_set and replace_line apply exactly, keep formatting, refuse stale or escaping edits."""

import json
from pathlib import Path

import pytest

from guardian.core import edits
from guardian.core.models import Edit

PKG = '{\n  "name": "app",\n  "dependencies": {\n    "lodash": "^4.17.4",\n    "debug": "2.6.8"\n  }\n}\n'


def write(root: Path, rel: str, text: str) -> Path:
    """Write text under root with no newline translation."""
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


def test_json_set_changes_only_the_named_key_and_keeps_indent_order_and_newline(tmp_path: Path) -> None:
    """A version edit changes that one value; key order, 2-space indent and the final newline stay."""
    path = write(tmp_path, "package.json", PKG)
    e = Edit(
        file="package.json", kind="json_set", path=["dependencies", "lodash"], old="^4.17.4", value="^4.18.0"
    )
    assert edits.apply(tmp_path, [e]) == ["package.json"]
    assert path.read_text(encoding="utf-8") == PKG.replace("^4.17.4", "^4.18.0")


def test_json_set_creates_missing_parents_for_an_override(tmp_path: Path) -> None:
    """An overrides entry is added when package.json has no overrides object yet (old None means absent)."""
    path = write(tmp_path, "package.json", PKG)
    e = Edit(file="package.json", kind="json_set", path=["overrides", "ms"], old=None, value="2.1.3")
    edits.apply(tmp_path, [e])
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["overrides"] == {"ms": "2.1.3"}
    assert list(doc) == ["name", "dependencies", "overrides"]


def test_json_set_keeps_four_space_and_tab_indents(tmp_path: Path) -> None:
    """The file's own indent is kept: 4 spaces stays 4 spaces, a tab stays a tab."""
    for indent in ("    ", "\t"):
        text = json.dumps({"dependencies": {"a": "1.0.0"}}, indent=indent) + "\n"
        path = write(tmp_path, "package.json", text)
        e = Edit(file="package.json", kind="json_set", path=["dependencies", "a"], old="1.0.0", value="1.0.1")
        edits.apply(tmp_path, [e])
        assert path.read_text(encoding="utf-8") == text.replace("1.0.0", "1.0.1")


def test_json_set_keeps_a_one_line_file_on_one_line(tmp_path: Path) -> None:
    """A minified package.json stays one line, so the set diff shows only that change."""
    path = write(tmp_path, "package.json", '{"name":"app","dependencies":{"ms":"2.0.0"}}')
    e = Edit(file="package.json", kind="json_set", path=["dependencies", "ms"], old="2.0.0", value="2.1.3")
    edits.apply(tmp_path, [e])
    assert path.read_text(encoding="utf-8") == '{"name": "app", "dependencies": {"ms": "2.1.3"}}'


def test_json_set_refuses_a_value_changed_since_the_plan(tmp_path: Path) -> None:
    """The current value must equal the plan's old value; otherwise nothing is written."""
    path = write(tmp_path, "package.json", PKG)
    e = Edit(
        file="package.json", kind="json_set", path=["dependencies", "lodash"], old="4.17.4", value="4.18.0"
    )
    with pytest.raises(edits.EditError, match="plan expected"):
        edits.apply(tmp_path, [e])
    assert path.read_text(encoding="utf-8") == PKG


def test_json_set_refuses_a_key_that_appeared_since_the_plan(tmp_path: Path) -> None:
    """old None means the key must be absent; an existing override is never overwritten silently."""
    write(tmp_path, "package.json", '{"overrides": {"ms": "2.0.0"}}')
    e = Edit(file="package.json", kind="json_set", path=["overrides", "ms"], old=None, value="2.1.3")
    with pytest.raises(edits.EditError):
        edits.apply(tmp_path, [e])


def test_json_set_refuses_a_non_object_parent(tmp_path: Path) -> None:
    """A parent key holding a string is not replaced by an object."""
    write(tmp_path, "package.json", '{"overrides": "x"}')
    e = Edit(file="package.json", kind="json_set", path=["overrides", "ms"], old=None, value="2.1.3")
    with pytest.raises(edits.EditError, match="not an object"):
        edits.apply(tmp_path, [e])


def test_replace_line_keeps_crlf_and_other_lines(tmp_path: Path) -> None:
    """replace_line swaps one line's text and keeps its CRLF ending and every other line."""
    path = write(tmp_path, "requirements.txt", "requests==2.19.1\r\nurllib3==1.24.1\r\n")
    e = Edit(
        file="requirements.txt", kind="replace_line", line=2, old="urllib3==1.24.1", value="urllib3==2.6.0"
    )
    assert edits.apply(tmp_path, [e]) == ["requirements.txt"]
    assert path.read_bytes() == b"requests==2.19.1\r\nurllib3==2.6.0\r\n"


def test_replace_line_refuses_a_changed_or_missing_line(tmp_path: Path) -> None:
    """A line that no longer reads as planned, or a line number past the end, is refused."""
    write(tmp_path, "requirements.txt", "requests==2.19.1\n")
    for line, old in ((1, "requests==2.0.0"), (5, "requests==2.19.1")):
        e = Edit(file="requirements.txt", kind="replace_line", line=line, old=old, value="requests==2.32.4")
        with pytest.raises(edits.EditError):
            edits.apply(tmp_path, [e])


@pytest.mark.parametrize("rel", ["../outside.json", "/etc/passwd", "sub/../../outside.json"])
def test_edit_paths_never_leave_the_project(tmp_path: Path, rel: str) -> None:
    """An edit naming a file outside the root is refused before any read or write."""
    root = tmp_path / "repo"
    root.mkdir()
    write(tmp_path, "outside.json", "{}")
    e = Edit(file=rel, kind="json_set", path=["a"], old=None, value="1")
    with pytest.raises(edits.EditError, match="leaves the project|missing"):
        edits.apply(root, [e])
    assert (tmp_path / "outside.json").read_text() == "{}"


def test_same_value_reports_no_change(tmp_path: Path) -> None:
    """An edit whose value equals the current one changes no file."""
    write(tmp_path, "package.json", PKG)
    e = Edit(file="package.json", kind="json_set", path=["name"], old="app", value="app")
    assert edits.apply(tmp_path, [e]) == []
