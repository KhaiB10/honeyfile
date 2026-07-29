"""The analyst — turns a raw detection event into a plain-English threat report.

Two modes:
  * Rule-based (default): always works, no dependencies, no network. Maps the event to a
    severity, an explanation, and recommended actions.
  * AI (optional): sends the event to a LOCAL model (Ollama) or any OpenAI-compatible
    endpoint for a richer narrative. Falls back to rule-based on any error, so the tool
    never breaks just because a model is unavailable.
"""
from __future__ import annotations
import os, json, time, urllib.request

SEVERITY = {
    "modified":   ("HIGH",     "A decoy file's contents were changed. Legitimate users never edit these. "
                               "This is consistent with ransomware encryption or an attacker tampering with bait."),
    "replaced":   ("HIGH",     "A decoy was deleted and recreated (its inode changed) — consistent with a "
                               "file being swapped, moved, or overwritten by an intruder or malware."),
    "deleted":    ("HIGH",     "A decoy file was deleted. Nobody legitimate deletes these — this suggests "
                               "cleanup by an intruder, or destructive malware."),
    "touched":    ("MEDIUM",   "A decoy's timestamp changed although its contents did not. Something opened "
                               "or `touch`ed the file — possibly reconnaissance."),
    "unreadable": ("MEDIUM",   "A decoy could not be read — permissions may have been changed underneath it."),
}
ACTIONS = [
    "Isolate the host from the network if you can (pull it off the LAN / cloud VPC).",
    "Check who/what is running: `sudo lsof {path}`, recent logins (`last`), and running processes (`ps aux`).",
    "Review auth and audit logs around {when} for the responsible session.",
    "Do NOT assume it is a false positive — decoys are not touched in normal use.",
]

def rule_report(event):
    sev, why = SEVERITY.get(event["type"], ("MEDIUM", "A decoy file changed unexpectedly."))
    when = time.strftime("%Y-%m-%d %H:%M:%S")
    actions = [a.format(path=event["path"], when=when) for a in ACTIONS]
    return {
        "severity": sev,
        "headline": f"[{sev}] Honeyfile tripwire: {event['type'].upper()} on {os.path.basename(event['path'])}",
        "what_happened": why + " " + event.get("detail", ""),
        "file": event["path"],
        "detected_at": when,
        "recommended_actions": actions,
        "source": "rule-based",
    }

def _llm_narrative(event, cfg):
    """Ask a local/remote model for a short plain-English analysis. Returns str or None."""
    prompt = (
        "You are a security analyst. In 3-4 plain sentences for a non-expert, explain what this "
        "honeyfile (decoy) tripwire event likely means, how worried they should be, and the single "
        "most important next step. Be calm and concrete.\n\n"
        f"Event: {json.dumps(event)}\n"
    )
    try:
        base = cfg.get("base_url", "http://localhost:11434/v1")
        body = json.dumps({
            "model": cfg.get("model", "llama3.1"),
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
            "stream": False,
        }).encode()
        req = urllib.request.Request(base.rstrip("/") + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {cfg['api_key']}"} if cfg.get("api_key") else {})})
        with urllib.request.urlopen(req, timeout=cfg.get("timeout", 30)) as r:
            data = json.loads(r.read())
        return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return None

def analyze(event, llm=None):
    """Produce the report. `llm` is an optional config dict to enable the AI narrative."""
    report = rule_report(event)
    if llm:
        narrative = _llm_narrative(event, llm)
        if narrative:
            report["ai_analysis"] = narrative
            report["source"] = f"rule-based + AI ({llm.get('model', 'llama3.1')})"
    return report

def format_text(report):
    lines = [
        report["headline"],
        "",
        "What happened:  " + report["what_happened"],
        "File:           " + report["file"],
        "Detected at:    " + report["detected_at"],
    ]
    if report.get("ai_analysis"):
        lines += ["", "AI analysis:", "  " + report["ai_analysis"].replace("\n", "\n  ")]
    lines += ["", "What to do now:"] + [f"  {i+1}. {a}" for i, a in enumerate(report["recommended_actions"])]
    return "\n".join(lines)
