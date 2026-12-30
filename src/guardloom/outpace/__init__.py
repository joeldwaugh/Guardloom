"""Pinned outpace lab adapter. Calls upstream CLIs; does not vendor them."""

from guardloom.outpace.adapter import read_export
from guardloom.outpace.pin import ensure_outpace

__all__ = ["ensure_outpace", "read_export"]
