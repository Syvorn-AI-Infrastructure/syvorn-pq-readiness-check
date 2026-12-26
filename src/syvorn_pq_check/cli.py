from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import zipfile
from pathlib import Path

from ._fileio import open_parent, require_secure_access, same_file
from .scanner import VERSION, render_text, scan_path, to_cbom, to_sarif


def _write_output(out: Path, target: Path, target_before: os.stat_result, payload: str) -> None:
    target_stat = target.stat()
    with open_parent(out) as parent:
        try:
            before = os.stat(out.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            before = None
        if before is not None and (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1):
            raise OSError("output must be a regular file without hardlinks or symlinks")

        # Opening must not truncate anything. Exclusive creation also
        # prevents a concurrent insertion at a previously absent path.
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if before is None:
            flags |= os.O_CREAT | os.O_EXCL
        fd = os.open(out.name, flags, 0o666, dir_fd=parent)
        try:
            try:
                with open_parent(out) as current_parent:
                    current = os.stat(out.name, dir_fd=current_parent, follow_symlinks=False)
                    opened = os.fstat(fd)
                    if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                            or not same_file(opened, current)
                            or not same_file(os.fstat(parent), os.fstat(current_parent))
                            or (before is not None and not same_file(opened, before))):
                        raise OSError("output changed while opening")
                    if same_file(opened, target_before) or same_file(opened, target_stat):
                        raise OSError("refusing to overwrite the scanned target")
                    os.ftruncate(fd, 0)
                with open(fd, "w", encoding="utf-8", closefd=False) as handle:
                    handle.write(payload + "\n")
            except BaseException:
                if before is None:
                    try:
                        current = os.stat(out.name, dir_fd=parent, follow_symlinks=False)
                        opened = os.fstat(fd)
                        if stat.S_ISREG(current.st_mode) and same_file(opened, current):
                            os.unlink(out.name, dir_fd=parent)
                    except FileNotFoundError:
                        pass
                    except OSError as cleanup_error:
                        print(f"error: cannot remove incomplete output: {cleanup_error}", file=sys.stderr)
                raise
        finally:
            os.close(fd)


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
        require_secure_access()
        target = Path(args.target)
        target_before = target.stat() if args.output else None
        report = scan_path(target)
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
        if args.output and target_before is not None:
            _write_output(Path(args.output), target, target_before, payload)
        else:
            print(payload)
    except (OSError, ValueError) as exc:
        print(f"error: cannot write output: {exc}", file=sys.stderr)
        return 2
    if report["summary"]["failed"]:
        return 1
    if not report["scope"]["complete"]:
        return 2
    if args.fail_on_unknown and report["summary"]["unknown"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
