"""npm file routing: installed copies under node_modules are not project manifests."""

INSTALLED = ("node_modules", "bower_components")


def installed_copy(rel_path: str) -> bool:
    """Return whether rel_path lies inside an installed-packages folder."""
    return any(part in INSTALLED for part in rel_path.split("/")[:-1])
