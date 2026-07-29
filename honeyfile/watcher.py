"""Change detection for decoy files.

Uses stat + content fingerprints (stdlib only, no inotify dependency, works everywhere).
Reliably detects the change types that matter for a breach: MODIFIED (e.g. ransomware
encryption), DELETED, MOVED/REPLACED (inode change). Pure read-access detection needs
OS auditing (auditd/inotify) and is out of scope for the portable core — noted in docs.
"""
from __future__ import annotations
import os, hashlib

def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def check(decoy):
    """Compare a decoy against its recorded snapshot. Returns an event dict or None."""
    path = decoy["path"]
    if not os.path.exists(path):
        return {"type": "deleted", "path": path, "detail": "the decoy file no longer exists"}
    try:
        st = os.stat(path)
    except OSError as e:
        return {"type": "unreadable", "path": path, "detail": str(e)}

    if st.st_ino != decoy["inode"]:
        return {"type": "replaced", "path": path,
                "detail": "the file was deleted and recreated, or moved and replaced (inode changed)"}

    if st.st_size != decoy["size"] or st.st_mtime != decoy["mtime"]:
        changed = _sha256(path) != decoy["sha256"]
        if changed:
            return {"type": "modified", "path": path,
                    "detail": f"file contents changed (size {decoy['size']}->{st.st_size} bytes)"}
        # touched but identical content (e.g. `touch`) — still worth a low-severity note
        return {"type": "touched", "path": path,
                "detail": "timestamp changed but contents are identical (file was opened/touched)"}
    return None

def scan(manifest):
    """Check every decoy once. Returns a list of events (possibly empty)."""
    return [e for e in (check(d) for d in manifest) if e]
