# honeyfile

**An AI security tripwire for your server.** Plant realistic decoy files. The moment anything
touches them, get an instant **plain-English alert** — optionally written by a **local AI** that
explains what happened, how serious it is, and what to do.

Defensive. Self-hosted. **Zero dependencies** (Python standard library only).

---

## The idea (plain version)

Real intruders, ransomware, and rogue scripts go looking for valuable files — `.env` files with
API keys, `credentials`, customer databases. So you leave some **fake** ones lying around as bait.
A normal user or app never touches them. So if one of them is **modified, deleted, or replaced**,
that's not a false alarm — that's your early warning that *something is wrong right now.*

Plain honeytokens have existed for years, but they just fire a dumb "file accessed" alert.
**honeyfile adds an analyst**: a short, clear explanation of the event — and it can run on a
**local model** (Ollama), so your security alerts never leave your machine.

## Install

```bash
pip install honeyfile
```

## Use it in two commands

**1. Plant the decoys:**

```bash
honeyfile plant --dir /srv/app/config
```

This drops realistic bait (`.env`, `credentials`, `id_rsa`, `customers.csv`, `passwords.txt`,
`backup.sql`) and records their fingerprints.

**2. Watch them:**

```bash
honeyfile watch --dir /srv/app/config
```

Now, if anything changes a decoy, you get:

```
============================================================
[HIGH] Honeyfile tripwire: MODIFIED on .env
What happened:  A decoy file's contents were changed. Legitimate users never edit these.
                This is consistent with ransomware encryption or an attacker tampering with bait.
File:           /srv/app/config/.env
Detected at:    2026-07-28 14:03:11
What to do now:
  1. Isolate the host from the network if you can.
  2. Check who/what is running: sudo lsof /srv/app/config/.env ...
  ...
============================================================
```

## Turn on the AI analyst (optional)

Add a local model's take on the event — runs on your own machine via Ollama:

```bash
honeyfile watch --dir /srv/app/config --llm --llm-model llama3.1
```

Or any OpenAI-compatible endpoint:

```bash
export HONEYFILE_LLM_KEY=sk-...
honeyfile watch --dir /srv/app/config --llm --llm-url https://api.openai.com/v1 --llm-model gpt-4o-mini
```

If the model is unreachable, honeyfile **falls back to the built-in report** — it never breaks.

## Send alerts anywhere

```bash
# also log every alert as JSON lines
honeyfile watch --dir /srv/app/config --log /var/log/honeyfile.jsonl

# also POST to a webhook (Slack, Discord, Telegram, your own endpoint)
honeyfile watch --dir /srv/app/config --webhook https://hooks.slack.com/services/XXX
```

Telegram example: point `--webhook` at
`https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>&text=` style relays, or run any
tiny bridge that accepts `{ "text": ... }`.

## Run it as a service (cron / systemd)

One-shot mode for cron (`* * * * *`):

```bash
honeyfile watch --dir /srv/app/config --once --log /var/log/honeyfile.jsonl
```

## What it detects (and what it doesn't)

- ✅ **Modified** contents (e.g. ransomware encrypting the file)
- ✅ **Deleted** decoys
- ✅ **Replaced / moved** (inode changed)
- ✅ **Touched** (timestamp changed, contents identical — possible recon)
- ⚠️ Pure **read-only** access is *not* detected by the portable core (that needs OS-level auditing
  like `auditd`/`inotify`). honeyfile is honest about this — but modification/deletion/replacement
  cover the overwhelming majority of real breach and ransomware behavior.

## Use as a library

```python
from honeyfile import plant, scan, analyze, format_text

manifest = plant("/srv/app/config")
for event in scan(manifest):
    print(format_text(analyze(event)))
```

## Tested

```bash
python -m unittest discover -s tests -t .
```

Decoy generation, every detection type, the analyst, the AI fallback, and the alert sinks each
have tests.

## Security notes

- Decoys contain **fake, non-functional** secret-looking values (random strings) — they are bait,
  not real credentials.
- honeyfile is **defensive**: it monitors *your own* files. It is not an attack tool.

## License

MIT © Khai Bustos
