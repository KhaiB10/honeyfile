"""Decoy ("honeyfile") generation.

Decoys are realistic-looking bait files with fake, non-functional values. A legitimate
user never opens them, so any access is a strong signal of intrusion, ransomware, or a
rogue process. All secret-looking strings are randomly generated and do NOT work.
"""
from __future__ import annotations
import os, json, time, hashlib, secrets, string

# Each template returns realistic-looking bait. Values are random and non-functional.
def _rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(n))

def _env():
    return (
        "# Production environment — DO NOT COMMIT\n"
        f"DATABASE_URL=postgres://admin:{_rand(16)}@db.internal:5432/prod\n"
        f"STRIPE_SECRET_KEY=sk_live_{_rand(24)}\n"
        f"AWS_ACCESS_KEY_ID=AKIA{_rand(16, string.ascii_uppercase + string.digits)}\n"
        f"AWS_SECRET_ACCESS_KEY={_rand(40)}\n"
        f"JWT_SECRET={_rand(48)}\n"
    )

def _aws_credentials():
    return (
        "[default]\n"
        f"aws_access_key_id = AKIA{_rand(16, string.ascii_uppercase + string.digits)}\n"
        f"aws_secret_access_key = {_rand(40)}\n"
        "region = us-east-1\n"
    )

def _ssh_key():
    body = "\n".join(_rand(64) for _ in range(12))
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"

def _customers_csv():
    rows = ["id,name,email,card_last4,ssn"]
    for i in range(1, 26):
        rows.append(f"{i},Customer {i},user{i}@example.com,{_rand(4, string.digits)},"
                    f"{_rand(3, string.digits)}-{_rand(2, string.digits)}-{_rand(4, string.digits)}")
    return "\n".join(rows) + "\n"

def _passwords_txt():
    lines = ["service,username,password"]
    for svc in ("email", "bank", "vpn", "admin-panel", "backup-server"):
        lines.append(f"{svc},admin,{_rand(14)}")
    return "\n".join(lines) + "\n"

def _backup_sql():
    return (
        "-- MySQL dump (nightly backup)\n"
        "CREATE TABLE users (id INT, email VARCHAR(255), password_hash VARCHAR(255));\n"
        + "".join(f"INSERT INTO users VALUES ({i},'user{i}@corp.com','{_rand(60)}');\n"
                  for i in range(1, 11))
    )

TEMPLATES = {
    ".env": _env,
    "credentials": _aws_credentials,          # -> .aws/credentials style
    "id_rsa": _ssh_key,
    "customers.csv": _customers_csv,
    "passwords.txt": _passwords_txt,
    "backup.sql": _backup_sql,
}

def list_templates():
    return sorted(TEMPLATES)

def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def snapshot(path):
    """Record the stat fingerprint of a decoy so tampering can be detected."""
    st = os.stat(path)
    return {
        "path": os.path.abspath(path),
        "size": st.st_size,
        "mtime": st.st_mtime,
        "inode": st.st_ino,
        "sha256": _sha256(path),
        "planted_at": time.time(),
    }

def plant(directory, names=None, state_path=None):
    """Write decoy files into `directory` and save a manifest. Returns the manifest list."""
    os.makedirs(directory, exist_ok=True)
    names = names or list_templates()
    manifest = []
    for name in names:
        if name not in TEMPLATES:
            raise ValueError(f"unknown decoy template: {name} (have: {list_templates()})")
        target = os.path.join(directory, name)
        with open(target, "w") as f:
            f.write(TEMPLATES[name]())
        manifest.append(snapshot(target))
    if state_path:
        save_manifest(manifest, state_path)
    return manifest

def default_state_path(directory):
    return os.path.join(directory, ".honeyfile_state.json")

def save_manifest(manifest, state_path):
    with open(state_path, "w") as f:
        json.dump({"version": 1, "decoys": manifest}, f, indent=2)

def load_manifest(state_path):
    with open(state_path) as f:
        return json.load(f)["decoys"]
