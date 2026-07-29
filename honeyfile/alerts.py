"""Where alerts go. Pluggable sinks: console, jsonl log file, and webhook (POST JSON).

Telegram, Slack, Discord and email are all just webhooks — point `webhook` at their
incoming-webhook URL. Examples are in the README.
"""
from __future__ import annotations
import json, sys, time, urllib.request
from .analyst import format_text

def console(report, stream=sys.stdout):
    stream.write("\n" + "=" * 60 + "\n")
    stream.write(format_text(report) + "\n")
    stream.write("=" * 60 + "\n")
    stream.flush()

def jsonl(report, path):
    with open(path, "a") as f:
        f.write(json.dumps({"ts": time.time(), **report}) + "\n")

def webhook(report, url, timeout=10):
    body = json.dumps({"text": format_text(report), "report": report}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status

def dispatch(report, sinks):
    """sinks: list of ('console'|'jsonl'|'webhook', arg) tuples. Returns list of (sink, ok/err)."""
    results = []
    for kind, arg in sinks:
        try:
            if kind == "console": console(report)
            elif kind == "jsonl": jsonl(report, arg)
            elif kind == "webhook": webhook(report, arg)
            else: raise ValueError(f"unknown sink: {kind}")
            results.append((kind, "ok"))
        except Exception as e:
            results.append((kind, f"error: {e}"))
    return results
