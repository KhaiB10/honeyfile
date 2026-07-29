"""honeyfile — AI security tripwire files.

Plant realistic decoy files; get a plain-English (optionally AI-written) alert the moment
anything touches them. Defensive, self-hosted, zero dependencies.
"""
from .decoys import plant, list_templates, load_manifest, save_manifest, snapshot
from .watcher import scan, check
from .analyst import analyze, rule_report, format_text
from .alerts import dispatch

__version__ = "1.0.0"
__all__ = ["plant", "list_templates", "load_manifest", "save_manifest", "snapshot",
           "scan", "check", "analyze", "rule_report", "format_text", "dispatch"]
