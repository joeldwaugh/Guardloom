"""Map the compatibility packages ``guardloom`` and ``thread_lure``.

A meta-path finder makes every old module name resolve to the same module
object as the matching ``thread_loom`` module, including subpackages.
``thread_lure`` maps onto ``thread_loom.lurethread``. The implementation
lives only under ``thread_loom``.
"""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import sys
from pathlib import Path

# old package -> implementation package
ALIASES = (
    ("guardloom", "thread_loom"),
    ("thread_lure", "thread_loom.lurethread"),
)


def _real_name(fullname: str) -> str | None:
    for old, new in ALIASES:
        if fullname == old or fullname.startswith(old + "."):
            return new + fullname[len(old) :]
    return None


class _AliasLoader(importlib.abc.Loader):
    def __init__(self, real_name: str):
        self.real_name = real_name

    def create_module(self, spec):
        return importlib.import_module(self.real_name)

    def exec_module(self, module):
        return None

    def get_code(self, fullname):
        """Allow ``python -m guardloom`` and ``python -m guardloom.sub``."""
        real_mod = importlib.import_module(self.real_name)
        loader = getattr(real_mod, "__loader__", None)
        if loader is not None and hasattr(loader, "get_code"):
            return loader.get_code(self.real_name)
        origin = getattr(real_mod, "__file__", None)
        if not origin:
            return None
        source = Path(origin).read_text(encoding="utf-8")
        return compile(source, origin, "exec", dont_inherit=True)


class GuardloomAliasFinder(importlib.abc.MetaPathFinder):
    """Resolve compatibility names to the matching ``thread_loom`` module."""

    def find_spec(self, fullname, path, target=None):
        real_name = _real_name(fullname)
        if real_name is None:
            return None
        # Compatibility packages themselves are real packages on disk so that
        # ``python -m guardloom`` and package discovery keep working.
        # Submodules are aliases only.
        if fullname in {old for old, _ in ALIASES}:
            return None
        real_spec = importlib.util.find_spec(real_name)
        if real_spec is None:
            return None
        is_package = real_spec.submodule_search_locations is not None
        spec = importlib.machinery.ModuleSpec(
            fullname,
            _AliasLoader(real_name),
            origin=getattr(real_spec, "origin", None),
            is_package=is_package,
        )
        if is_package:
            spec.submodule_search_locations = real_spec.submodule_search_locations
        spec.has_location = getattr(real_spec, "has_location", False)
        return spec


def install() -> None:
    if any(isinstance(finder, GuardloomAliasFinder) for finder in sys.meta_path):
        _bind_loaded_modules()
        return
    sys.meta_path.insert(0, GuardloomAliasFinder())
    _bind_loaded_modules()


def _bind_loaded_modules() -> None:
    """Point already-imported ``thread_loom`` modules at the alias names too."""
    for name, module in list(sys.modules.items()):
        for old, new in ALIASES:
            if name == new or name.startswith(new + "."):
                alias = old + name[len(new) :]
                # thread_lure is a real alias package on disk, not the
                # lurethread module object. Bind only its submodules.
                if alias == "thread_lure":
                    continue
                sys.modules.setdefault(alias, module)
                parent_name, _, child = alias.rpartition(".")
                parent = sys.modules.get(parent_name)
                if parent is not None and child:
                    setattr(parent, child, module)
