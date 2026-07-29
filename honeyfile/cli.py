"""Command-line interface:  honeyfile plant  |  honeyfile watch"""
from __future__ import annotations
import argparse, os, sys, time
from . import decoys, watcher, analyst, alerts

def _llm_cfg(args):
    if not args.llm:
        return None
    return {"base_url": args.llm_url, "model": args.llm_model,
            "api_key": os.environ.get("HONEYFILE_LLM_KEY")}

def cmd_plant(args):
    state = args.state or decoys.default_state_path(args.dir)
    names = args.types.split(",") if args.types else None
    manifest = decoys.plant(args.dir, names=names, state_path=state)
    print(f"Planted {len(manifest)} decoy file(s) in {os.path.abspath(args.dir)}:")
    for d in manifest:
        print(f"  - {os.path.basename(d['path'])}")
    print(f"Manifest saved to {state}")
    print(f"\nNow watch them:\n  honeyfile watch --dir {args.dir}")
    return 0

def cmd_watch(args):
    state = args.state or decoys.default_state_path(args.dir)
    if not os.path.exists(state):
        print(f"No manifest at {state}. Run `honeyfile plant --dir {args.dir}` first.", file=sys.stderr)
        return 2
    manifest = decoys.load_manifest(state)
    sinks = [("console", None)]
    if args.log: sinks.append(("jsonl", args.log))
    if args.webhook: sinks.append(("webhook", args.webhook))
    llm = _llm_cfg(args)
    fired = set()
    print(f"Watching {len(manifest)} decoy(s) every {args.interval}s. Ctrl-C to stop."
          f"{'  [AI analysis ON]' if llm else ''}")
    try:
        while True:
            for event in watcher.scan(manifest):
                key = (event["path"], event["type"])
                if key in fired and not args.repeat:
                    continue
                fired.add(key)
                report = analyst.analyze(event, llm=llm)
                alerts.dispatch(report, sinks)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0

def build_parser():
    p = argparse.ArgumentParser(prog="honeyfile",
        description="AI security tripwire: plant decoy files, get a plain-English alert when they're touched.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("plant", help="create decoy files + a manifest")
    pl.add_argument("--dir", required=True, help="directory to plant decoys in")
    pl.add_argument("--types", help=f"comma list; default all. Available: {','.join(decoys.list_templates())}")
    pl.add_argument("--state", help="path for the manifest (default: <dir>/.honeyfile_state.json)")
    pl.set_defaults(func=cmd_plant)

    w = sub.add_parser("watch", help="watch planted decoys and alert on any change")
    w.add_argument("--dir", required=True, help="directory the decoys were planted in")
    w.add_argument("--state", help="manifest path (default: <dir>/.honeyfile_state.json)")
    w.add_argument("--interval", type=float, default=5.0, help="seconds between scans (default 5)")
    w.add_argument("--log", help="also append alerts as JSON lines to this file")
    w.add_argument("--webhook", help="also POST alerts to this URL (Slack/Discord/Telegram/etc.)")
    w.add_argument("--llm", action="store_true", help="add AI analysis via a local/remote model")
    w.add_argument("--llm-url", default="http://localhost:11434/v1", help="OpenAI-compatible base URL (default: local Ollama)")
    w.add_argument("--llm-model", default="llama3.1", help="model name (default llama3.1)")
    w.add_argument("--repeat", action="store_true", help="re-alert on every scan, not just the first time")
    w.add_argument("--once", action="store_true", help="scan a single time and exit (for cron/testing)")
    w.set_defaults(func=cmd_watch)
    return p

def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)

if __name__ == "__main__":
    sys.exit(main())
