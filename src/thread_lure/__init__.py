"""Compatibility alias for :mod:`thread_loom.lurethread`.

Importing ``thread_lure`` installs a meta-path finder so ``thread_lure.x``
and ``thread_loom.lurethread.x`` are the same module object. The
implementation lives in ``thread_loom.lurethread``. The data directory
``lurethread/`` stays at the repository root.
"""

from __future__ import annotations

from thread_loom._alias import install

install()

from thread_loom.lurethread import grade_decoy_events  # noqa: E402

__all__ = ["grade_decoy_events"]
