# Python facts for agent prompts

- A distribution name (`PyYAML`, `beautifulsoup4`) can differ from the module it installs (`yaml`, `bs4`); no import found is not proof of no use.
- PEP 503 names compare lowercased with runs of `-`, `_` and `.` as one `-`, so `zope.interface` and `zope-interface` are one package.
- Only `==X` or `===X` pins one version; `>=`, `~=`, `*` and bare names let pip choose at install time.
- A requirements file can include others (`-r`), add indexes (`-i`, `--extra-index-url`) and pin hashes (`--hash`); a new version needs new hashes.
- `pip.conf`, `pip.ini` and `PIP_*` environment variables can point pip at another index.
- A source distribution runs its build backend (`setup.py`) at install time; wheels do not run code at install.
- `pyproject.toml` `[project] dependencies` are ranges for a library, not a lock; `poetry.lock`, `uv.lock` and `Pipfile.lock` are the locks.
- Python imports run module-level code; a dynamic `importlib.import_module(name)` is invisible to text search.
- Version order is PEP 440: `1.0.dev1 < 1.0a1 < 1.0rc1 < 1.0 < 1.0.post1`.
