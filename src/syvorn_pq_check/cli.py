from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path

from .scanner import VERSION, render_text, scan_path, to_cbom, to_sarif


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="syvorn-pq-check",
        description="Local EVM post-quantum readiness triage. Not an audit.")
    parser.add_argument("target", help="Repository directory, file, or ZIP archive")
    parser.add_argument("--format", choices=["text", "json", "sarif", "cbom"], default="text")
    parser.add_argument("--output", help="Write output to this file instead of stdout")
    parser.add_argument("--fail-on-unknown", action="store_true",
                        help="Exit 2 when any check is unknown")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)
    try:
        report = scan_path(args.target)
    except (FileNotFoundError, OSError, ValueError, zipfile.BadZipFile,
            zipfile.LargeZipFile, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        payload = json.dumps(report, indent=2)
    elif args.format == "sarif":
        payload = json.dumps(to_sarif(report), indent=2)
    elif args.format == "cbom":
        payload = json.dumps(to_cbom(report), indent=2)
    else:
        payload = render_text(report)
    try:
        if args.output:
            out = Path(args.output)
            # Never write through a symlink or over the scanned target:
            # a crafted repo/CI workspace must not turn the report writer
            # into an arbitrary-file overwrite.
            if out.is_symlink():
                print("error: refusing to write output through a symlink", file=sys.stderr)
                return 2
            target_path = Path(args.target)
            if out.exists() and target_path.is_file() and out.resolve() == target_path.resolve():
                print("error: refusing to overwrite the scanned target", file=sys.stderr)
                return 2
            out.write_text(payload + "\n", encoding="utf-8")
        else:
            print(payload)
    except (OSError, BrokenPipeError) as exc:
        print(f"error: cannot write output: {exc}", file=sys.stderr)
        return 2
    if report["summary"]["failed"]:
        return 1
    if args.fail_on_unknown and report["summary"]["unknown"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
