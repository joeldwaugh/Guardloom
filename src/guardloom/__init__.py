"""Compatibility alias for :mod:`thread_loom`.

Importing ``guardloom`` installs a meta-path finder so ``guardloom.x`` and
``thread_loom.x`` are the same module object. The implementation lives in
``thread_loom``.
"""

from __future__ import annotations

from thread_loom._alias import install

install()

from thread_loom import __version__  # noqa: E402

__all__ = ["__version__"]
