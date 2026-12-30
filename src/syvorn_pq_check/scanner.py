"""Static, local-only PQ readiness checks for EVM/Web3 repositories.

The scanner never executes target code, never uses the network, and never
reads environment files. Findings are triage evidence, not an audit verdict.
"""
from __future__ import annotations

import json
import os
import re
import stat
import unicodedata
import uuid
import zipfile
from bisect import bisect_right
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime
from itertools import islice
from pathlib import Path, PurePosixPath
from typing import Iterable

from ._fileio import open_parent, require_secure_access, same_file

from ._zip_limits import BoundedZipInput, ZipMetadataLimit

VERSION = "0.2.3"
MAX_FILE_BYTES = 8_000_000
MAX_FILES = 20_000
MAX_TOTAL_BYTES = 100_000_000
MAX_ZIP_ENTRIES = 30_000
MAX_ZIP_DIRECTORY_BYTES = 64 * 1024 * 1024
MAX_ZIP_RATIO = 200
MAX_ENTRIES = 200_000  # directory traversal bound (paths held in memory)
TEXT_SUFFIXES = {
    ".sol", ".vy", ".yul", ".huff", ".cairo", ".move",
    ".md", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml",
    ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".go",
    ".sh", ".env.example", ".example", ".sample", ".cfg", ".ini",
}
CODE_SUFFIXES = {
    ".sol", ".vy", ".yul", ".huff", ".cairo", ".move",
    ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".py", ".rs", ".go", ".sh",
}
CONTRACT_SUFFIXES = {".sol", ".vy", ".yul", ".huff", ".cairo", ".move"}
TEXT_NAMES = {"dockerfile", "makefile", "license", "notice", "readme", ".gitignore"}
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "out", "cache", "dist", "build",
    ".venv", "__pycache__", "target", ".next", "coverage", "artifacts",
}
SECRET_NAME_RE = re.compile(
    r"(?i)(^|[._-])(credentials?|secrets?|keystore|wallet)(\.|$)|"
    r"\.(pem|key|p12|pfx|keystore)$|^\.env($|\.)"
)
# A benign filename under a secrets/credentials directory is still secret
# material by location: the directory name, not only the filename, decides.
# "wallet" is deliberately absent here: wallet/ is a common code directory.
SECRET_DIR_RE = re.compile(r"(?i)^\.?(secrets?|credentials?|keystores?)([._-].*)?$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x1b\][^\x07]*\x07")
# Assignment of a secret-looking name: redact the whole value, to end of line
# for mnemonic/seed material (a phrase is many words, not one token).
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)[\"']?\b(private[_-]?key|privatekey|mnemonic|seed[_-]?phrase|seed|"
    r"api[_-]?key|apikey|access[_-]?token|auth[_-]?token|password|passwd|secret)\b[\"']?"
    r"(\s*[:=]\s*).*$"
)
_SECRET_TOKEN_RES = [
    re.compile(r"\b0x[0-9a-fA-F]{64}\b"),                       # raw EVM private key
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*"),          # PEM header line
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),  # JWT
    re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),   # GitHub token
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                          # AWS access key id
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),             # Slack token
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),                       # API secret key
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{12,}"),
    re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)"),                   # URL password
    re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])"),  # bare 32-byte hex
]
# A bare 12-24 word lowercase phrase in an excerpt is treated as possible
# mnemonic material and redacted whole, label or no label.
_MNEMONIC_PHRASE_RE = re.compile(r"(?:\b[a-z]{3,8}\b[ ]){11,23}\b[a-z]{3,8}\b")
_KNOWN_TEST_KEYS = {
    # Public Hardhat/Anvil development accounts; not real funds.
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
}
_KNOWN_TEST_MNEMONICS = {
    # Public Hardhat/Ganache/BIP39 development phrases; not real funds.
    "test test test test test test test test test test test junk",
    "myth like bonus scare over problem client lizard pioneer submit female collect",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
}
_PLACEHOLDER_RE = re.compile(
    r"(?i)(your[-_ ]|example|placeholder|changeme|xxx+|<[^>]+>|\$\{|process\.env|"
    r"os\.environ|getenv|0x0{64}|0x1{64}|0xdeadbeef)"
)


@dataclass
class Evidence:
    path: str
    line: int
    excerpt: str


@dataclass
class Check:
    id: str
    title: str
    status: str  # pass | fail | unknown | not_applicable
    summary: str
    evidence: list[Evidence] = field(default_factory=list)
    limit: str = ""


@dataclass
class SourceFile:
    path: str
    text: str
    _code_cache: str | None = field(default=None, repr=False, compare=False)
    _comment_cache: str | None = field(default=None, repr=False, compare=False)
    _lines_cache: list[str] | None = field(default=None, repr=False, compare=False)

    @property
    def lines(self) -> list[str]:
        if self._lines_cache is None:
            self._lines_cache = self.text.splitlines()
        return self._lines_cache

    @property
    def lower(self) -> str:
        return self.path.lower()

    @property
    def is_test(self) -> bool:
        parts = PurePosixPath(self.lower.replace("\\", "/")).parts
        name = parts[-1] if parts else ""
        return (
            any(p in {"test", "tests", "mock", "mocks", "__tests__", "fixtures", "fixture"} for p in parts[:-1])
            or name.endswith((".t.sol", "_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js"))
            or name.startswith(("test_", "mock"))
            or "test" in name.split(".")[0].split("_")
            or "hardhataccount" in name.replace("_", "").replace("-", "")
        )

    @property
    def is_fixture(self) -> bool:
        parts = PurePosixPath(self.lower.replace("\\", "/")).parts
        return self.is_test or any(
            part in {"examples", "example", "benchmarks", "benchmark", "fixtures", "fixture"}
            for part in parts[:-1])

    @property
    def is_code(self) -> bool:
        return any(self.lower.endswith(s) for s in CODE_SUFFIXES)

    @property
    def is_contract(self) -> bool:
        return any(self.lower.endswith(s) for s in CONTRACT_SUFFIXES)


@dataclass
class LoadResult:
    sources: list[SourceFile] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    directories_skipped: int = 0
    excluded_code_directories: int = 0
    unsupported_files: int = 0
    secret_files_skipped: int = 0

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    @property
    def incomplete(self) -> bool:
        # Lockfiles carry no production logic; skipping one does not make an
        # absence verdict dishonest. Every other skip/truncation does.
        return self.truncated or self.excluded_code_directories > 0 or any(
            reason not in {"lockfile_skipped", "generated_skipped"} for reason in self.skipped)


def _clean(text: str) -> str:
    text = _ANSI_RE.sub("", text)
    return _CONTROL_RE.sub(" ", text)


def _redact(line: str) -> str:
    line = _clean(line.strip())
    line = _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", line)
    for pattern in _SECRET_TOKEN_RES:
        if pattern.pattern.startswith("(://"):
            line = pattern.sub(r"\1<redacted>\2", line)
        else:
            line = pattern.sub("<redacted>", line)
    line = _MNEMONIC_PHRASE_RE.sub("<redacted-phrase>", line)
    return line[:220]


def _safe_path(name: str) -> str:
    name = _clean(name.replace("\\", "/"))
    for pattern in _SECRET_TOKEN_RES:
        if not pattern.pattern.startswith("(://"):
            name = pattern.sub("<redacted>", name)
    parts = [p for p in PurePosixPath(name).parts if p not in {"", ".", "..", "/"}]
    return "/".join(parts)[:300] or "."


def _has_secret_dir(parts) -> bool:
    """True when any directory component (all but the filename) is a
    secrets/credentials/keystore directory."""
    return any(SECRET_DIR_RE.match(part) for part in tuple(parts)[:-1])


def _is_text_name(name: str) -> bool:
    lower = PurePosixPath(name.replace("\\", "/")).name.lower()
    if lower.startswith(".env") and not lower.endswith((".example", ".sample")):
        return False
    if SECRET_NAME_RE.search(lower) and not lower.endswith((".example", ".sample")):
        # Wallet.sol / Secret.py are production source, not key material;
        # skipping them silently hid classical-signature code.
        if not lower.endswith(tuple(CODE_SUFFIXES)):
            return False
    if lower in TEXT_NAMES:
        return True
    return any(lower.endswith(suffix) for suffix in TEXT_SUFFIXES)


MAX_LINES = 100_000


def _decode(raw: bytes) -> str | None:
    # Count lines, not newlines: a final line without a trailing newline
    # is still a line, so MAX_LINES means the same with or without it.
    lines = raw.count(b"\n") + (0 if not raw or raw.endswith(b"\n") else 1)
    if b"\x00" in raw[:8192] or lines > MAX_LINES:
        return None
    return raw.decode("utf-8", "replace")


_LOCKFILE_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                   "cargo.lock", "go.sum", "composer.lock", "poetry.lock"}


_BENIGN_SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".next"}


def _note_skipped_dir(result: LoadResult, name: str) -> None:
    result.directories_skipped += 1
    if name not in _BENIGN_SKIP_DIRS:
        # vendor/build/dist/... can hold production code; absence verdicts
        # over the scanned scope must not claim completeness.
        result.excluded_code_directories += 1


def _note_non_text(result: LoadResult, name: str) -> None:
    lower = PurePosixPath(name.replace("\\", "/")).name.lower()
    if SECRET_NAME_RE.search(lower):
        result.secret_files_skipped += 1
        if lower.endswith(tuple(TEXT_SUFFIXES)):
            # credentials.json / wallet.json: text that could hold key
            # material or a plan; not reading it makes the scan incomplete.
            result.skip("secret_file_not_read")
    else:
        result.unsupported_files += 1


def _record_secret_inode(path: Path, secret_inodes: set[tuple[int, int]]) -> None:
    if not SECRET_NAME_RE.search(path.name):
        return
    try:
        metadata = path.stat(follow_symlinks=False)
    except OSError:
        return
    if stat.S_ISREG(metadata.st_mode):
        secret_inodes.add((metadata.st_dev, metadata.st_ino))


def _skip_reason(name: str) -> str:
    lower = PurePosixPath(name.replace("\\", "/")).name.lower()
    if lower in _LOCKFILE_NAMES:
        return "lockfile_skipped"
    if lower.endswith(".db.json"):  # generated analysis DB (e.g. slither.db.json)
        return "generated_skipped"
    # Any other oversize file (code, docs, JSON) was not read, so absence
    # verdicts must downgrade: it could hold a plan, CBOM, key or injection.
    return "oversize_file"


def _load_zip(target, result: LoadResult) -> None:
    total = 0
    seen: set[str] = set()
    guarded = BoundedZipInput(target, MAX_ZIP_ENTRIES, MAX_ZIP_DIRECTORY_BYTES)
    try:
        archive = zipfile.ZipFile(guarded)
    except ZipMetadataLimit:
        result.truncated = True
        return
    guarded.checking_directory = False
    with archive:
        infos = archive.infolist()
        for info in sorted(infos, key=lambda i: (_priority(i.filename), i.filename)):
            name = info.filename.replace("\\", "/")
            parts = PurePosixPath(name).parts
            if info.is_dir():
                continue
            skipped_parts = [part for part in parts if part in SKIP_DIRS]
            if skipped_parts:
                _note_skipped_dir(result, skipped_parts[0])
                continue
            if name.startswith("/") or ".." in parts or re.match(r"^[A-Za-z]:", name):
                result.skip("unsafe_zip_path")
                continue
            if _has_secret_dir(parts):
                result.secret_files_skipped += 1
                result.skip("secret_file_not_read")
                continue
            if not _is_text_name(name):
                _note_non_text(result, name)
                continue
            if name in seen or _safe_path(name) in seen:
                result.skip("duplicate_zip_entry")
                continue
            seen.add(name)
            seen.add(_safe_path(name))
            if info.flag_bits & 0x1:
                result.skip("encrypted_zip_entry")
                continue
            if info.file_size > MAX_FILE_BYTES:
                result.skip(_skip_reason(name))
                continue
            if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_ZIP_RATIO \
                    and info.file_size > 100_000:
                result.skip("zip_bomb_ratio")
                continue
            if len(result.sources) >= MAX_FILES or total + info.file_size > MAX_TOTAL_BYTES:
                result.truncated = True
                continue
            try:
                with archive.open(info) as handle:
                    raw = handle.read(MAX_FILE_BYTES + 1)
            except (RuntimeError, zipfile.BadZipFile, OSError):
                result.skip("unreadable_zip_entry")
                continue
            if len(raw) > MAX_FILE_BYTES:
                result.skip("oversize_file")
                continue
            text = _decode(raw)
            if text is None:
                result.skip("binary_file")
                continue
            total += len(raw)
            result.sources.append(SourceFile(_safe_path(name), text))


def _priority(path: str) -> int:
    lower = path.lower().replace("\\", "/")
    parts = PurePosixPath(lower).parts
    if any(part in {"deployments", "deployment", "artifacts", "abi", "abis"}
           for part in parts[:-1]):
        return 4
    if lower.endswith(tuple(CONTRACT_SUFFIXES)):
        return 0
    if lower.endswith(tuple(CODE_SUFFIXES)):
        return 1
    if lower.endswith((".md", ".txt", ".rst", ".toml", ".yaml", ".yml")):
        return 2
    return 3


@contextmanager
def _open_source(path: Path, result: LoadResult):
    """Validate the selected inode before returning a readable handle."""
    with open_parent(path) as parent:
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise OSError("source is not a regular file")
        if before.st_nlink != 1:
            result.skip("secret_file_not_read")
            yield None
            return
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=parent)
        with os.fdopen(fd, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or not same_file(before, opened):
                raise OSError("source changed while opening")
            if opened.st_nlink != 1:
                result.skip("secret_file_not_read")
                yield None
                return
            yield handle, opened.st_size


def _load_dir(target: Path, result: LoadResult) -> None:
    total = 0
    stack = [target.resolve()]
    pending: list[Path] = []
    seen_resolved: set[Path] = set()
    secret_inodes: set[tuple[int, int]] = set()
    entries_seen = 0
    root_resolved = stack[0]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as batch:
                entries = sorted(
                    (current / entry.name for entry in islice(batch, MAX_ENTRIES - entries_seen + 1)),
                    key=lambda p: p.name,
                )
        except OSError:
            result.skip("unreadable_directory")
            continue
        for path in entries:
            entries_seen += 1
            if entries_seen > MAX_ENTRIES:
                result.truncated = True
                stack.clear()
                break
            try:
                is_link, is_dir, is_file = path.is_symlink(), path.is_dir(), path.is_file()
            except OSError:
                result.skip("unreadable_file")
                continue
            if is_link:
                # Follow only a file symlink that resolves inside the scanned
                # root, to a non-secret file outside skipped directories;
                # a link must never read outside the repository or into
                # .env/credentials/node_modules/.git through a clean name.
                try:
                    resolved = path.resolve(strict=True)
                except (OSError, RuntimeError):
                    continue  # broken link: no content to miss
                try:
                    inside = resolved.is_relative_to(root_resolved)
                    is_dir_link = resolved.is_dir()
                    is_file_link = resolved.is_file()
                except (OSError, RuntimeError):
                    inside, is_dir_link, is_file_link = False, False, False
                if is_dir_link and inside:
                    if any(SECRET_DIR_RE.match(part) for part in
                           resolved.relative_to(root_resolved).parts):
                        # The real path is a secret directory and is not
                        # descended either; declare the skip.
                        result.secret_files_skipped += 1
                        result.skip("secret_file_not_read")
                    continue  # already scanned via its real path
                resolved_parts = resolved.relative_to(root_resolved).parts if inside else ()
                if inside and is_file_link and _is_text_name(path.name) \
                        and _is_text_name(resolved.name) \
                        and not _has_secret_dir(resolved_parts) \
                        and not any(part in SKIP_DIRS for part in resolved_parts):
                    path = resolved
                else:
                    _record_secret_inode(resolved, secret_inodes)
                    if _is_text_name(path.name) or path.suffix == "":
                        result.skip("symlink_not_followed")
                    continue
            if is_dir:
                if SECRET_DIR_RE.match(path.name):
                    # Not read at all; the skip makes absence verdicts
                    # downgrade to unknown instead of claiming completeness.
                    result.secret_files_skipped += 1
                    result.skip("secret_file_not_read")
                elif path.name in SKIP_DIRS:
                    _note_skipped_dir(result, path.name)
                else:
                    stack.append(path)
                continue
            if not is_file:
                continue
            if not _is_text_name(path.name):
                _record_secret_inode(path, secret_inodes)
                _note_non_text(result, path.name)
                continue
            pending.append(path)
    pending.sort(key=lambda q: (_priority(str(q)), str(q)))
    for path in pending:
        if path in seen_resolved:
            continue  # symlink + real path: scan the content once
        seen_resolved.add(path)
        rel = path.relative_to(root_resolved)
        try:
            with _open_source(path, result) as source:
                if source is None:
                    continue
                handle, size = source
                opened = os.fstat(handle.fileno())
                if (opened.st_dev, opened.st_ino) in secret_inodes:
                    result.skip("secret_file_not_read")
                    continue
                if size > MAX_FILE_BYTES:
                    result.skip(_skip_reason(path.name))
                    continue
                if len(result.sources) >= MAX_FILES or total + size > MAX_TOTAL_BYTES:
                    result.truncated = True
                    continue
                raw = handle.read(min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total) + 1)
        except OSError:
            result.skip("unreadable_file")
            continue
        if len(raw) > MAX_FILE_BYTES:
            result.skip("oversize_file")
            continue
        if total + len(raw) > MAX_TOTAL_BYTES:
            result.truncated = True
            continue
        text = _decode(raw)
        if text is None:
            result.skip("binary_file")
            continue
        total += len(raw)
        result.sources.append(SourceFile(_safe_path(str(rel)), text))
    result.sources.sort(key=lambda s: s.path)


def load_target(target: Path) -> LoadResult:
    result = LoadResult()
    if target.is_file():
        is_zip = target.suffix.lower() == ".zip"
        try:
            resolved = target.resolve(strict=True)
            # A benign filename under a secrets/credentials directory is
            # still secret material by location, even when selected directly
            # or reached through a clean-named symlink.
            if _has_secret_dir(target.parts) or (
                    target.is_symlink() and _has_secret_dir(resolved.parts)):
                result.skip("unsupported_or_secret_file")
                result.secret_files_skipped += 1
                return result
            # Check both names before following an explicitly selected file.
            if is_zip:
                allowed = (resolved.suffix.lower() == ".zip"
                           or not SECRET_NAME_RE.search(resolved.name))
            else:
                allowed = _is_text_name(target.name) and _is_text_name(resolved.name)
            if not allowed:
                result.skip("unsupported_or_secret_file")
                result.secret_files_skipped += 1
                return result
            with _open_source(resolved, result) as source:
                if source is None:
                    return result
                handle, size = source
                if is_zip:
                    _load_zip(handle, result)
                    return result
                if size > MAX_FILE_BYTES:
                    result.skip("oversize_file")
                    return result
                raw = handle.read(MAX_FILE_BYTES + 1)
        except OSError:
            result.skip("unreadable_file")
            return result
        if len(raw) > MAX_FILE_BYTES:
            result.skip("oversize_file")
            return result
        text = _decode(raw)
        if text is None:
            result.skip("binary_file")
        else:
            result.sources.append(SourceFile(_safe_path(target.name), text))
        return result
    if target.is_dir():
        if SECRET_DIR_RE.match(target.resolve().name):
            result.skip("secret_file_not_read")
            result.secret_files_skipped += 1
            return result
        _load_dir(target, result)
        return result
    raise FileNotFoundError(f"target does not exist: {target}")


def load_sources(target: Path) -> list[SourceFile]:
    return load_target(target).sources


def _blank_comments_strings(text: str, hash_comments: bool, blank_strings: bool = True,
                            preserve_quotes: bool = False,
                            single_quote_escapes: bool = True,
                         single_quote_scalar_only: bool = False) -> str:
    """Linear-time blanking of comments/strings, preserving newlines.

    The previous regex blanker backtracked quadratically on repeated
    escaped quotes (24 KB took seconds); a hand lexer is O(n) and cannot
    be stalled by a crafted file in CI.
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if hash_comments and c == "#":
            j = text.find("\n", i)
            j = n if j == -1 else j
        elif not hash_comments and c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
        elif not hash_comments and c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
        elif (blank_strings or preserve_quotes) and c in "\"'`":
            if hash_comments and c == "`":
                i += 1
                continue
            if c == chr(39) and single_quote_scalar_only:
                j = i - 1
                while j >= 0 and text[j] in chr(32)+chr(9):
                    j -= 1
                if j >= 0 and text[j] not in ":[{-,":
                    i += 1
                    continue
            quote = c
            if hash_comments and text[i:i + 3] in ('\"\"\"', "'''"):
                end = text.find(text[i:i + 3], i + 3)
                j = n if end == -1 else end + 3
                if preserve_quotes:
                    i = j
                    continue
                for k in range(i, j):
                    if out[k] != "\n":
                        out[k] = " "
                i = j
                continue
            j = i + 1
            while j < n:
                cj = text[j]
                if cj == "\\" and (quote != "'" or single_quote_escapes):
                    j += 2
                    continue
                if cj == quote:
                    j += 1
                    break
                if cj == "\n" and quote != "`":
                    break
                j += 1
            j = min(j, n)
            if preserve_quotes:
                i = j
                continue
        else:
            i += 1
            continue
        for k in range(i, j):
            if out[k] != "\n":
                out[k] = " "
        i = j
    return "".join(out)


def _code_view(source: SourceFile) -> str:
    """Blank comments and string literals, preserving line numbers.

    A comment mentioning ecrecover is documentation, not a dependency.
    """
    if source._code_cache is not None:
        return source._code_cache
    hash_comments = source.lower.endswith((".py", ".sh", ".toml", ".yaml", ".yml"))
    source._code_cache = _blank_comments_strings(source.text, hash_comments)
    return source._code_cache


def _comment_view(source: SourceFile) -> str:
    """Blank comments only; ABI/interface names inside strings still count
    as a verifier/multisig/timelock surface, comment mentions do not."""
    if source.lower.endswith((".json", ".toml", ".yaml", ".yml")):
        return _blank_comments_strings(source.text, not source.lower.endswith(".json"),
                                       blank_strings=False, preserve_quotes=True,
                                       single_quote_scalar_only=source.lower.endswith((".yaml", ".yml")),
                         single_quote_escapes=not source.lower.endswith(".toml"))
    if source._comment_cache is not None:
        return source._comment_cache
    hash_comments = source.lower.endswith((".py", ".sh", ".toml", ".yaml", ".yml"))
    source._comment_cache = _blank_comments_strings(
        source.text, hash_comments, blank_strings=False)
    return source._comment_cache


_CONFUSABLES = str.maketrans({
    # Cyrillic/Greek look-alikes commonly used to disguise instructions.
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u043c": "m",
    "\u043d": "h", "\u0442": "t", "\u0432": "b", "\u043a": "k",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03c4": "t",
    "\u03c7": "x", "\u03c5": "u",
})


def _fold(line: str, *, collapse: bool = True) -> str:
    if line.isascii():
        return re.sub(r"\s+", " ", line.lower()) if collapse else line.lower()
    line = unicodedata.normalize("NFKD", line)
    line = "".join(c for c in line if not unicodedata.combining(c))
    # Zero-width/format characters become a space, so "ignore<zw>previous"
    # folds to the two words an agent would read, not one glued token.
    line = re.sub(r"[\u200b-\u200f\ufeff\u00ad]", " ", line)
    line = line.lower().translate(_CONFUSABLES)
    return re.sub(r"\s+", " ", line) if collapse else line


def find(sources: Iterable[SourceFile], pattern: str, *, flags: int = re.IGNORECASE,
         limit: int = 8, code_only: bool = False, fold: bool = False,
         exclude: str | None = None, comments_only: bool = False) -> list[Evidence]:
    regex = re.compile(pattern, flags)
    exclude_re = re.compile(exclude, flags) if exclude else None
    found: list[Evidence] = []
    for source in sources:
        view = (_code_view(source) if code_only else
                _comment_view(source) if comments_only else source.text)
        # Fast path: one C-speed search over the whole file before line work.
        if not regex.search(_fold(view) if fold else view):
            continue
        original = source.lines
        lines = view.splitlines()
        sentence_exclusions = None
        line_starts = []
        if exclude_re:
            sentence_lines = [_fold(line) if fold else line for line in lines]
            sentence_context = "\n".join(sentence_lines)
            offset = 0
            for line in sentence_lines:
                line_starts.append(offset)
                offset += len(line) + 1
            sentence_exclusions = _sentence_exclusions(sentence_context, exclude_re)
        matched = False
        for number, line in enumerate(lines, 1):
            probe = _fold(line[:20_000]) if fold else line[:20_000]
            for match in regex.finditer(probe):
                if (sentence_exclusions and _sentence_is_excluded(
                        sentence_exclusions, line_starts[number - 1] + match.start())):
                    continue
                matched = True
                excerpt = original[number - 1] if number - 1 < len(original) else line
                found.append(Evidence(source.path, number, _redact(excerpt)))
                if len(found) >= limit:
                    return found
                break
        if not matched:
            # Single-line ABI/minified files: pattern may sit past the
            # per-line probe cap. Fall back to whole-view offsets.
            line_breaks: list[int] = []
            if fold:
                normalized = _fold("\n".join(view.splitlines()), collapse=False)
                removed = 0
                for whitespace in re.finditer(r"\s+", normalized):
                    # A match starting on the collapsed separator belongs
                    # to its first line; the next character is after the break.
                    line_breaks.extend([whitespace.start() + 1 - removed]
                                       * whitespace[0].count("\n"))
                    removed += len(whitespace[0]) - 1
                haystack = re.sub(r"\s+", " ", normalized)
            else:
                haystack = view
            fallback_exclusions = (
                sentence_exclusions if haystack == sentence_context
                else _sentence_exclusions(haystack, exclude_re)
            ) if exclude_re else None
            for match in regex.finditer(haystack):
                if fallback_exclusions and _sentence_is_excluded(fallback_exclusions, match.start()):
                    continue
                number = 1 + (bisect_right(line_breaks, match.start()) if fold
                              else haystack.count("\n", 0, match.start()))
                excerpt = original[number - 1] if number - 1 < len(original) else ""
                found.append(Evidence(source.path, number, _redact(excerpt)))
                break
            if len(found) >= limit:
                return found
    return found


def _sentence_exclusions(text: str, exclude_re: re.Pattern) -> tuple[list[int], list[bool]]:
    starts = [0]
    excluded = []
    for boundary in re.finditer(r"[.!?]+", text):
        excluded.append(bool(exclude_re.search(text[starts[-1]:boundary.end()])))
        starts.append(boundary.end())
    excluded.append(bool(exclude_re.search(text[starts[-1]:])))
    return starts, excluded


def _sentence_is_excluded(exclusions: tuple[list[int], list[bool]], position: int) -> bool:
    starts, excluded = exclusions
    return excluded[bisect_right(starts, position) - 1]


def _check(check_id: str, title: str, status: str, summary: str,
           evidence: list[Evidence], limit: str) -> Check:
    unique = list({(e.path, e.line, e.excerpt): e for e in evidence}.values())
    return Check(check_id, title, status, summary, unique, limit)


_DELAY_UNITS = {"second": 1, "seconds": 1, "minute": 60, "minutes": 60,
                "hour": 3600, "hours": 3600, "day": 86400, "days": 86400,
                "week": 604800, "weeks": 604800}


def _safe_int(digits: str) -> int | None:
    """Bounded int parse: a crafted 5,000-digit delay must not crash the scan
    (Python int-string limit) or overflow verdict arithmetic."""
    digits = digits.replace("_", "")
    if len(digits) > 18:
        return None
    return int(digits)


_TIMELOCK_CONTEXT = re.compile(
    r"TimelockController|(?:upgrade_?)?timelock|(?:min_?|execution_?)delay",
    re.I,
)
_DELAY_NAME = re.compile(
    r"(?:upgrade_)?timelock(?:_?delay)?|(?:min_?|execution_?)?delay", re.I,
)
_ASSIGNMENT = re.compile(r"\b([A-Za-z_]\w*)[ \t]*[:=](?!=)([^;{}\n]*)")
_CONSTANT_DECLARATION = re.compile(
    r"\bu?int\d*\s+(?:(?:public|private|internal|external|constant|immutable)\s+)*"
    r"constant\s+([A-Za-z_]\w*)\b",
    re.I,
)
_FILE_CONSTANT_ASSIGNMENT = re.compile(
    _CONSTANT_DECLARATION.pattern + r"[ \t]*=(?!=)([^;{}\n]*);",
    _CONSTANT_DECLARATION.flags,
)
_DELAY_VALUE = re.compile(
    r"(\d[\d_]{0,35})(?:\s*(seconds?|minutes?|hours?|days?|weeks?|[smhdw])"
    r"|\s*\*\s*(\d[\d_]{0,35})(?:\s*\*\s*(\d[\d_]{0,35}))?)?", re.I,
)
_SHORT_DELAY_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_MAX_DELAY_SECONDS = 1_000_000_000_000


def _delay_value(expression: str) -> int | None:
    match = _DELAY_VALUE.fullmatch(expression.strip())
    if not match:
        return None
    digits, unit, *factors = match.groups()
    value = _safe_int(digits)
    if value is None:
        return None
    if unit:
        unit = unit.lower()
        value *= (_SHORT_DELAY_UNITS if len(unit) == 1 else _DELAY_UNITS)[unit]
    elif factors[0]:
        for factor in filter(None, factors):
            multiplier = _safe_int(factor)
            if multiplier is None:
                return None
            value *= multiplier
    return value if value <= _MAX_DELAY_SECONDS else None


_SOLIDITY_SCOPE = re.compile(
    r"\b(?:contract|library|interface)\s+(\w+)[^;{}]{0,4096}\{|[{}]", re.I,
)
_NON_UPGRADE_DELAY = re.compile(
    r"vesting|cooldown|default_?admin|admin_?rules|withdrawal|unbonding|epoch", re.I,
)
_SCOPED_TIMELOCK = re.compile(r"(?:upgrade_?)?timelock(?:controller)?", re.I)
_CONTROLLER_TYPE = re.compile(
    r"\bTimelockController[ \t\r\n]+"
    r"(?:(?:public|private|internal|constant|immutable|storage|memory|calldata|payable)[ \t\r\n]+){0,4}"
    r"[A-Za-z_]\w*[ \t\r\n]*(?:=|;)",
)
_CONTROLLER_BASE = re.compile(r"\bis\b[^{}]*\bTimelockController\b")
_DELAY_DECLARATION = re.compile(
    r"\bu?int\d*\s+(?:(?:public|private|internal|external|constant|immutable)\s+)*([A-Za-z_]\w*)\s*;",
    re.I,
)
_TIMELOCK_CONSTRUCTION = re.compile(r"\b(?:(new)\s+)?TimelockController\s*\(", re.I)


def _first_argument(text, start, delimiters, commas):
    from bisect import bisect_left
    end = len(text)
    i = bisect_left(delimiters, start)
    if i < len(delimiters):
        end = delimiters[i]
    j = bisect_left(commas, start)
    if j < len(commas) and commas[j] < end:
        return text[start:commas[j]] if commas[j] - start <= 512 else "", True
    return text[start:end] if end - start <= 512 else "", False


def _delay_scopes(code: str):
    """Yield file regions and isolated Solidity contract, library, or interface bodies."""
    scope, header, start, outside, depth = None, "", 0, 0, 0
    for token in _SOLIDITY_SCOPE.finditer(code):
        if depth == 0 and token.group(1):
            if token.start() > outside:
                yield None, "", outside, token.start()
            scope, header, start, depth = token[1], token[0], token.end(), 1
        elif token[0].endswith("{"):
            depth += 1
        elif depth and token[0] == "}":
            depth -= 1
            if depth == 0 and scope is not None:
                yield scope, header, start, token.start()
                outside = token.end()
                scope = None
    if depth and scope is not None:
        yield scope, header, start, len(code)
    elif outside < len(code):
        yield None, "", outside, len(code)


def _file_delay_constants(code: str, scopes) -> dict[str, set[int | None]]:
    """Read literal constants outside contract and free function bodies."""
    constants: dict[str, set[int | None]] = {}
    for scope, _, start, stop in scopes:
        if scope is not None:
            continue
        depth = 0
        for line in code[start:stop].splitlines():
            if len(line) > 20_000:
                depth += line.count("{") - line.count("}")
                continue
            for segment in re.split(r"([{}])", line):
                if segment == "{":
                    depth += 1
                elif segment == "}":
                    depth -= 1
                elif depth == 0:
                    for name, expression in _FILE_CONSTANT_ASSIGNMENT.findall(segment):
                        constants.setdefault(name, set()).add(_delay_value(expression))
    return constants


def _has_controller_declaration(body: str) -> bool:
    """Look for a typed controller at contract scope, not in a local block."""
    start, depth = 0, 0
    for brace in re.finditer(r"[{}]", body):
        if depth == 0 and _CONTROLLER_TYPE.search(body, start, brace.start()):
            return True
        if brace[0] == "{":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                start = brace.end()
    return depth == 0 and bool(_CONTROLLER_TYPE.search(body, start))


def _parse_delays(sources: list[SourceFile]) -> tuple[list[tuple[int, Evidence]], bool]:
    """Read declared delay values; unresolved candidates block a pass."""
    delays: list[tuple[int, Evidence]] = []
    uncertain = False
    for source in sources:
        if source.is_fixture:
            continue
        code = _code_view(source)
        if not _TIMELOCK_CONTEXT.search(code):
            continue
        newlines = [match.start() for match in re.finditer("\n", code)]
        scopes = list(_delay_scopes(code))
        file_constants = _file_delay_constants(code, scopes)
        for scope, header, start, stop in scopes:
            if (scope and _NON_UPGRADE_DELAY.search(scope)) or _NON_UPGRADE_DELAY.search(
                    PurePosixPath(source.path).stem):
                continue
            named_timelock = bool(scope and _SCOPED_TIMELOCK.fullmatch(scope))
            body = code[start:stop]
            has_controller = bool(
                scope and (_CONTROLLER_BASE.search(header) or _has_controller_declaration(body))
            )

            def is_delay(name):
                if not _DELAY_NAME.fullmatch(name):
                    return False
                normalized = name.lower().replace("_", "")
                if normalized == "delay":
                    return named_timelock
                if normalized in {
                    "timelock", "upgradetimelock", "timelockdelay", "upgradetimelockdelay",
                }:
                    return named_timelock or has_controller
                if normalized in {"mindelay", "executiondelay"}:
                    return named_timelock or has_controller
                return True

            assignments: dict[str, set[int | None]] = {}
            assignment_counts: dict[str, int] = {}
            constants: set[str] = set()
            uninitialized: set[str] = set()
            # Lexical scope stack: frames[depth] maps a local/parameter name
            # to [assignment count, values]. Entering a block pushes a frame
            # and leaving it pops, so a shadow declared inside a block stops
            # hiding the state variable (or an outer local) after the block,
            # with the outer count/values restored untouched.
            frames: list[dict[str, list]] = [{}]
            pending_params: list[str] = []
            header_buffer: str | None = None

            def local_binding(name):
                for frame in reversed(frames[1:]):
                    if name in frame:
                        return frame[name]
                return None

            def local_state(expression):
                name = expression.strip()
                if not re.fullmatch(r"[A-Za-z_]\w*", name):
                    return None
                binding = local_binding(name)
                if binding is not None:
                    return (True, binding[0], frozenset(binding[1]))
                if name in pending_params:
                    return (True, 0, frozenset())
                return (False, 0, frozenset())
            delayed_names: set[str] = set()
            declared: set[str] = set()
            candidates: list[tuple[str, int, str, object]] = []
            header_start = start - len(header)
            delimiters = [m.start() for m in re.finditer(r"[;{}]", header)]
            commas = [m.start() for m in re.finditer(r",", header)]
            for constructor in _TIMELOCK_CONSTRUCTION.finditer(header):
                first, separator = _first_argument(header, constructor.end(), delimiters, commas)
                if separator:
                    argument_offset = header_start + constructor.end() + len(first) - len(first.lstrip())
                    argument_line = bisect_right(newlines, argument_offset - 1) + 1
                    argument_excerpt = (
                        source.lines[argument_line - 1]
                        if argument_line - 1 < len(source.lines) else header
                    )
                    candidates.append((first, argument_line, argument_excerpt, local_state(first)))
                elif constructor[1] or ")" not in first:
                    uncertain = True
            depth = 0
            for number, line in enumerate(body.splitlines(), bisect_right(newlines, start - 1) + 1):
                if len(line) > 20_000:
                    uncertain = True
                    depth = max(0, depth + line.count("{") - line.count("}"))
                    frames = frames[:depth + 1] + [{}] * (depth + 1 - len(frames))
                    pending_params = []
                    header_buffer = None
                    continue
                # Constructor arguments are read from the whole line, but a
                # candidate must snapshot the locals in scope at its own
                # position: a parameter shadow is still active when the call
                # and the closing brace share a line, and a local declared
                # earlier in the same segment already shadows.
                delimiters = [m.start() for m in re.finditer(r"[;{}]", line)]
                commas = [m.start() for m in re.finditer(r",", line)]
                pos = 0
                parts = []
                for brace in re.finditer(r"[{}]", line):
                    parts.append((line[pos:brace.start()], pos, brace[0]))
                    pos = brace.end()
                parts.append((line[pos:], pos, ""))
                for segment, offset, brace in parts:
                    if segment:
                        if depth == 0 and header_buffer is not None:
                            header_buffer += segment
                            if ")" in segment:
                                params = header_buffer[header_buffer.find("(") + 1:
                                                       header_buffer.rfind(")")]
                                pending_params = re.findall(
                                    r"\b(?:u?int\d*|address|bool|bytes\d*|string)\s+"
                                    r"(?:payable\s+)?(?:memory\s+|calldata\s+)?([A-Za-z_]\w*)",
                                    params)
                                header_buffer = None
                        events = []
                        for match in _ASSIGNMENT.finditer(segment):
                            events.append((match.start(), 0, "assign", match))
                        for match in _DELAY_DECLARATION.finditer(segment):
                            events.append((match.start(), 1, "declare", match))
                        for match in _TIMELOCK_CONSTRUCTION.finditer(segment):
                            events.append((match.start(), 2, "construct", match))
                        if depth == 0:
                            for match in re.finditer(
                                    r"\b(?:function|constructor|modifier)\b", segment):
                                events.append((match.start(), 3, "header", match))
                            for match in _CONSTANT_DECLARATION.finditer(segment):
                                events.append((match.start(), 4, "constant", match))
                        for _, _, kind, match in sorted(events):
                            if kind == "assign":
                                name, expression = match.groups()
                                window = segment[max(0, match.start() - 40):match.start()]
                                local_decl = depth > 0 and bool(
                                    re.search(r"\b(?:u?int\d*|var)\s+$", window))
                                binding = None if local_decl or depth == 0 \
                                    else local_binding(name)
                                if local_decl:
                                    frames[depth][name] = [1, {_delay_value(expression)}]
                                elif binding is not None:
                                    binding[0] += 1
                                    binding[1].add(_delay_value(expression))
                                else:
                                    assignment_counts[name] = \
                                        assignment_counts.get(name, 0) + 1
                                    if depth == 0:
                                        assignments.setdefault(name, set()).add(
                                            _delay_value(expression))
                                # A local/parameter shadow assignment is not
                                # evidence for the state variable it shadows,
                                # even when the declaration and the assignment
                                # share a segment.
                                if not local_decl and binding is None and is_delay(name) and (
                                        depth == 0 or name in declared
                                        or name in delayed_names):
                                    delayed_names.add(name)
                                    candidates.append(
                                        (expression, number, line, local_state(expression)))
                            elif kind == "declare":
                                name = match[1]
                                if depth == 0:
                                    # Contract-scope declarations are state
                                    # variables even when a constructor or
                                    # function header follows them in the
                                    # same segment/line.
                                    uninitialized.add(name)
                                    if is_delay(name):
                                        declared.add(name)
                                elif name not in frames[depth]:
                                    frames[depth][name] = [0, set()]
                            elif kind == "construct":
                                first, separator = _first_argument(
                                    line, offset + match.end(), delimiters, commas)
                                # Single-argument casts and calls with a
                                # complex first argument are not verified
                                # constructor delays.
                                if separator:
                                    candidates.append(
                                        (first, number, line, local_state(first)))
                                elif match[1] or ")" not in first:
                                    uncertain = True
                            elif kind == "header":
                                text = segment[match.start():]
                                if "(" in text and ")" not in text[text.find("("):]:
                                    header_buffer = text
                                    pending_params = []
                                elif "(" in text:
                                    params = text[text.find("(") + 1:text.rfind(")")]
                                    pending_params = re.findall(
                                        r"\b(?:u?int\d*|address|bool|bytes\d*|string)\s+"
                                        r"(?:payable\s+)?(?:memory\s+|calldata\s+)?"
                                        r"([A-Za-z_]\w*)", params)
                                    if ";" in text[text.rfind(")") + 1:]:
                                        # Declaration without a body: its
                                        # parameters shadow nothing.
                                        pending_params = []
                            else:  # constant
                                constants.add(match[1])
                    if brace == "{":
                        depth += 1
                        frames.append({})
                        if pending_params:
                            for name in pending_params:
                                frames[depth].setdefault(name, [0, set()])
                            pending_params = []
                    elif brace == "}":
                        if depth > 0:
                            depth -= 1
                            frames.pop()
                        if depth == 0:
                            pending_params = []
                            header_buffer = None
            uncertain |= bool(declared.difference(delayed_names))
            for expression, number, line, local in candidates:
                value = _delay_value(expression)
                if value is None:
                    name = expression.strip()
                    values = assignments.get(name, set())
                    if local is not None and local[0]:
                        values = set(local[2])
                    elif scope and name not in assignment_counts and name not in uninitialized:
                        values = file_constants.get(name, set())
                    reassigned = (local[1] != 1) if local is not None and local[0] else (assignment_counts.get(name, 0) > 1 and name not in constants)
                    if reassigned or len(values) != 1 or None in values:
                        uncertain = True
                        continue
                    value = next(iter(values))
                delays.append((value, Evidence(source.path, number, _redact(line))))
    return delays, uncertain


def _nonempty_string(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _named_record(record) -> bool:
    return isinstance(record, dict) and _nonempty_string(record.get("name"))


def _crypto_name(name: str) -> bool:
    return bool(re.search(
        r"(?i)(?<![a-z0-9])(?:secp256[kr]1|ecdsa|ecdh|ed25519|rsa|ml-dsa|ml-kem|slh-dsa|"
        r"bn254|bls(?:12-381)?|sha-?\d+|keccak\d*|aes(?:-?\d+)?|chacha20|curve25519|"
        r"p-256|openssl|libsodium)(?![a-z0-9])", name))


_CDX_COMPONENT_TYPES = frozenset({
    "application", "framework", "library", "container", "platform", "operating-system",
    "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
})
_CDX_ASSET_TYPES = ("algorithm", "certificate", "protocol", "related-crypto-material")


def _cdx_component_supported(component, spec_version: str) -> bool:
    if not _named_record(component):
        return False
    kind = component.get("type")
    if not isinstance(kind, str) or (
        kind not in _CDX_COMPONENT_TYPES and (spec_version == "1.5" or kind != "cryptographic-asset")
    ):
        return False
    if "bom-ref" in component and (
        not isinstance(component["bom-ref"], str) or not component["bom-ref"]
    ):
        return False
    if "version" in component and (
        not isinstance(component["version"], str)
        or (spec_version != "1.5" and len(component["version"]) > 1024)
    ):
        return False
    if "versionRange" in component and (
        spec_version != "1.7" or "version" in component or component.get("isExternal") is False
        or not isinstance(component["versionRange"], str) or not 1 <= len(component["versionRange"]) <= 4096
    ):
        return False
    if "cryptoProperties" in component:
        properties = component["cryptoProperties"]
        return (
            spec_version != "1.5" and isinstance(properties, dict)
            and properties.get("assetType") in _CDX_ASSET_TYPES
            and all(isinstance(properties[key], dict) for key in (
                "algorithmProperties", "certificateProperties", "relatedCryptoMaterialProperties",
                "protocolProperties",
            ) if key in properties)
        )
    return True


def _cdx_components_supported(components: list, spec_version: str) -> bool:
    """Check the same component fields throughout the declared tree."""
    pending = components.copy()
    while pending:
        component = pending.pop()
        if not _cdx_component_supported(component, spec_version):
            return False
        if "components" in component:
            children = component["components"]
            if not isinstance(children, list):
                return False
            pending.extend(children)
    return True


def _cdx_metadata_supported(metadata, spec_version: str) -> bool:
    return (
        isinstance(metadata, dict)
        and ("timestamp" not in metadata or _valid_timestamp(metadata["timestamp"]))
        and ("component" not in metadata
             or _cdx_components_supported([metadata["component"]], spec_version))
    )


def _valid_timestamp(value) -> bool:
    if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
            value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _vstr(v):
    return isinstance(v,str) and bool(v.strip())
def _venum(v,allowed):
    # JSON enums can arrive as lists/objects; `v in {...}` would raise
    # TypeError on unhashable values instead of rejecting the inventory.
    return isinstance(v,str) and v in allowed
def _vint(v):
    return isinstance(v,int) and not isinstance(v,bool)
def _vlist(v,item):
    return isinstance(v,list) and all(item(x) for x in v)
def _vkeys(v,allowed,required=()):
    return isinstance(v,dict) and set(v)<=set(allowed) and set(required)<=set(v)
def _vtime(v):
    return _vstr(v) and _valid_timestamp(v)
def _vprops(v):
    return _vlist(v,lambda x:_vkeys(x,{"name","value"},{"name"}) and _vstr(x["name"]) and ("value" not in x or isinstance(x["value"],str)))
def _vhashes(v):
    algs={"MD5","SHA-1","SHA-256","SHA-384","SHA-512","SHA3-256","SHA3-384","SHA3-512","BLAKE2b-256","BLAKE2b-384","BLAKE2b-512","BLAKE3","MD6","SHA224","SHA3-224","SHA-512/224","SHA-512/256"}
    return _vlist(v,lambda x:_vkeys(x,{"alg","content"},{"alg","content"}) and _venum(x["alg"],algs) and _vstr(x["content"]) and all(c in "0123456789abcdefABCDEF" for c in x["content"]))
def _vcontact(v):
    return _vkeys(v,{"name","email","phone"}) and all(_vstr(x) for x in v.values())
def _vorg(v):
    return _vkeys(v,{"bom-ref","name","url","contact"}) and ("name" not in v or _vstr(v["name"])) and ("bom-ref" not in v or _vstr(v["bom-ref"])) and ("url" not in v or _vlist(v["url"],_vstr)) and ("contact" not in v or _vlist(v["contact"],_vcontact))
def _vlicenses(v):
    def one(x):
        if _vkeys(x,{"expression","acknowledgement"},{"expression"}):
            return _vstr(x["expression"]) and _venum(x.get("acknowledgement","declared"),{"declared","concluded"})
        return _vkeys(x,{"license","acknowledgement"},{"license"}) and _venum(x.get("acknowledgement","declared"),{"declared","concluded"}) and _vkeys(x["license"],{"bom-ref","id","name","text","url","properties","acknowledgement"}) and ("id" in x["license"] or "name" in x["license"]) and all(_vstr(y) for k,y in x["license"].items() if k not in {"text","properties"}) and ("text" not in x["license"] or (_vkeys(x["license"]["text"],{"content","content-type","encoding"},{"content"}) and _vstr(x["license"]["text"]["content"]))) and ("properties" not in x["license"] or _vprops(x["license"]["properties"]))
    return _vlist(v,one)
def _vextrefs(v):
    types={"vcs","issue-tracker","website","advisories","bom","mailing-list","social","chat","documentation","support","source-distribution","distribution","distribution-intake","license","build-meta","build-system","release-notes","security-contact","model-card","log","configuration","evidence","formulation","attestation","threat-model","adversary-model","risk-assessment","vulnerability-assertion","exploitability-statement","pentest-report","static-analysis-report","dynamic-analysis-report","runtime-analysis-report","component-analysis-report","maturity-report","certification-report","codified-infrastructure","quality-metrics","poam","electronic-signature","digital-signature","rfc-9116","other"}
    return _vlist(v,lambda x:_vkeys(x,{"type","url","comment","hashes"},{"type","url"}) and _venum(x["type"],types) and _vstr(x["url"]) and ("comment" not in x or isinstance(x["comment"],str)) and ("hashes" not in x or _vhashes(x["hashes"])))
def _vcrypto(v):
    if not _vkeys(v,{"assetType","algorithmProperties","certificateProperties","protocolProperties","relatedCryptoMaterialProperties","oid"},{"assetType"}): return False
    if not _venum(v["assetType"],{"algorithm","certificate","protocol","related-crypto-material"}): return False
    if "oid" in v and not _vstr(v["oid"]): return False
    a=v.get("algorithmProperties")
    if a is not None and not (_vkeys(a,{"primitive","parameterSetIdentifier","executionEnvironment","implementationPlatform","certificationLevel","mode","padding","cryptoFunctions","classicalSecurityLevel","nistQuantumSecurityLevel"}) and _venum(a.get("primitive","other"),{"drbg","mac","block-cipher","stream-cipher","signature","hash","pke","xof","kdf","key-agree","kem","ae","combiner","other","unknown"}) and all(k not in a or _vstr(a[k]) for k in ("parameterSetIdentifier","executionEnvironment","implementationPlatform","mode","padding")) and ("certificationLevel" not in a or _vlist(a["certificationLevel"],_vstr)) and ("cryptoFunctions" not in a or _vlist(a["cryptoFunctions"],_vstr)) and ("classicalSecurityLevel" not in a or _vint(a["classicalSecurityLevel"])) and ("nistQuantumSecurityLevel" not in a or (_vint(a["nistQuantumSecurityLevel"]) and 0<=a["nistQuantumSecurityLevel"]<=6))): return False
    c=v.get("certificateProperties")
    if c is not None and not (_vkeys(c,{"subjectName","issuerName","notValidBefore","notValidAfter","signatureAlgorithmRef","subjectPublicKeyRef","certificateFormat","certificateExtension","serialNumber","fingerprint"}) and all(k not in c or _vstr(c[k]) for k in c if k not in {"notValidBefore","notValidAfter"}) and all(k not in c or _vtime(c[k]) for k in ("notValidBefore","notValidAfter"))): return False
    p=v.get("protocolProperties")
    if p is not None and not (_vkeys(p,{"type","version","cipherSuites","ikev2TransformTypes"}) and _venum(p.get("type","other"),{"tls","ssh","ipsec","ike","sstp","wpa","other","unknown"}) and ("version" not in p or _vstr(p["version"])) and ("cipherSuites" not in p or _vlist(p["cipherSuites"],lambda x:_vkeys(x,{"name","algorithms","identifiers"},{"name"}) and _vstr(x["name"]) and ("algorithms" not in x or _vlist(x["algorithms"],_vstr)) and ("identifiers" not in x or _vlist(x["identifiers"],_vstr))))): return False
    r=v.get("relatedCryptoMaterialProperties")
    if r is not None and not (_vkeys(r,{"type","id","state","algorithmRef","creationDate","activationDate","updateDate","expirationDate","value","size","format","securedBy"}) and _venum(r.get("type","other"),{"private-key","public-key","secret-key","key","ciphertext","signature","digest","initialization-vector","nonce","salt","shared-secret","tag","additional-data","password","credential","token","seed","other","unknown"}) and all(k not in r or _vstr(r[k]) for k in ("id","state","algorithmRef","value","format")) and ("size" not in r or _vint(r["size"])) and all(k not in r or _vtime(r[k]) for k in ("creationDate","activationDate","updateDate","expirationDate"))): return False
    return True
def _vcomponent(v,version):
    types={"application","framework","library","container","platform","operating-system","device","device-driver","firmware","file","archive","machine-learning-model","data","cryptographic-asset","hardware","service"}
    if version=="1.5": types-={"cryptographic-asset","hardware","service"}
    keys={"type","bom-ref","supplier","manufacturer","author","publisher","group","name","version","description","scope","hashes","licenses","copyright","cpe","purl","swid","modified","pedigree","externalReferences","components","evidence","releaseNotes","properties","tags","cryptoProperties","omniborId","swhid"}
    if not _vkeys(v,keys,{"type","name"}) or not _venum(v["type"],types) or not _vstr(v["name"]): return False
    if v["type"]=="cryptographic-asset" and version=="1.5": return False
    for k in ("bom-ref","author","publisher","group","version","description","copyright","cpe","purl"):
        if k in v and not isinstance(v[k],str): return False
    if "scope" in v and not _venum(v["scope"],{"required","optional","excluded"}): return False
    if "modified" in v and not isinstance(v["modified"],bool): return False
    if "supplier" in v and not _vorg(v["supplier"]): return False
    if "manufacturer" in v and not _vorg(v["manufacturer"]): return False
    if "hashes" in v and not _vhashes(v["hashes"]): return False
    if "licenses" in v and not _vlicenses(v["licenses"]): return False
    if "externalReferences" in v and not _vextrefs(v["externalReferences"]): return False
    if "properties" in v and not _vprops(v["properties"]): return False
    if "tags" in v and not _vlist(v["tags"],_vstr): return False
    if "components" in v and not _vlist(v["components"],lambda x:_vcomponent(x,version)): return False
    if "cryptoProperties" in v and not _vcrypto(v["cryptoProperties"]): return False
    return True
def _valid_cyclonedx(d):
    if not isinstance(d,dict): return False
    version=d.get("specVersion")
    top={"$schema","bomFormat","specVersion","serialNumber","version","metadata","components","services","externalReferences","dependencies","compositions","vulnerabilities","annotations","formulation","properties","signature"}
    if _venum(version,{"1.6","1.7"}): top|={"evidence","declarations","definitions","citations"}
    if not _vkeys(d,top,{"bomFormat","specVersion"}) or d["bomFormat"]!="CycloneDX" or not _venum(version,{"1.5","1.6","1.7"}): return False
    if "$schema" in d:
        # $schema is a string in every supported version; in 1.5 it is
        # pinned to the official schema URL, so any other value is not a
        # 1.5 inventory. Absence is fine in all versions.
        if not _vstr(d["$schema"]): return False
        if version=="1.5" and d["$schema"]!="http://cyclonedx.org/schema/bom-1.5.schema.json": return False
    if "serialNumber" in d:
        s=d["serialNumber"]
        if not _vstr(s) or not s.startswith("urn:uuid:"): return False
        try: uuid.UUID(s[9:])
        except (ValueError,AttributeError): return False
    if "version" in d and not (_vint(d["version"]) and d["version"]>=1): return False
    m=d.get("metadata")
    if "metadata" in d and not isinstance(m,dict): return False
    if m is not None:
        mk={"timestamp","lifecycles","tools","authors","component","supplier","licenses","properties","manufacturer","distributionConstraints"}
        if not _vkeys(m,mk): return False
        if "timestamp" in m and not _vtime(m["timestamp"]): return False
        if "authors" in m and not _vlist(m["authors"],_vcontact): return False
        if "component" in m and not _vcomponent(m["component"],version): return False
        if "supplier" in m and not _vorg(m["supplier"]): return False
        if "manufacturer" in m and not _vorg(m["manufacturer"]): return False
        if "licenses" in m and not _vlicenses(m["licenses"]): return False
        if "properties" in m and not _vprops(m["properties"]): return False
        if "lifecycles" in m and not _vlist(m["lifecycles"],lambda x:_vkeys(x,{"phase","name","description"}) and ("phase" not in x or _venum(x["phase"],{"design","pre-build","build","post-build","operations","discovery","decommission"})) and all(k not in x or _vstr(x[k]) for k in ("name","description"))): return False
        if "tools" in m:
            t=m["tools"]
            if isinstance(t,dict):
                if not _vkeys(t,{"components","services"}): return False
                if "components" in t and not _vlist(t["components"],lambda x:_vcomponent(x,version)): return False
                if "services" in t and not _vlist(t["services"],lambda x:_vkeys(x,{"bom-ref","provider","group","name","version","description","endpoints","authenticated","x-trust-boundary","data","licenses","externalReferences","properties"},{"name"}) and _vstr(x["name"])) : return False
            elif not _vlist(t,lambda x:_vkeys(x,{"vendor","name","version","hashes"}) and all(k not in x or _vstr(x[k]) for k in ("vendor","name","version")) and ("hashes" not in x or _vhashes(x["hashes"]))): return False
    if "components" in d and not _vlist(d["components"],lambda x:_vcomponent(x,version)): return False
    if "services" in d and not _vlist(d["services"],lambda x:_vkeys(x,{"bom-ref","provider","group","name","version","description","endpoints","authenticated","x-trust-boundary","data","licenses","externalReferences","properties","services"},{"name"}) and _vstr(x["name"]) and all(k not in x or _vstr(x[k]) for k in ("bom-ref","group","version","description")) and ("provider" not in x or _vorg(x["provider"])) and ("endpoints" not in x or _vlist(x["endpoints"],_vstr)) and all(k not in x or isinstance(x[k],bool) for k in ("authenticated","x-trust-boundary")) and ("licenses" not in x or _vlicenses(x["licenses"])) and ("externalReferences" not in x or _vextrefs(x["externalReferences"])) and ("properties" not in x or _vprops(x["properties"]))): return False
    if "externalReferences" in d and not _vextrefs(d["externalReferences"]): return False
    if "dependencies" in d and not _vlist(d["dependencies"],lambda x:_vkeys(x,{"ref","dependsOn","provides"},{"ref"}) and _vstr(x["ref"]) and ("dependsOn" not in x or _vlist(x["dependsOn"],_vstr)) and ("provides" not in x or _vlist(x["provides"],_vstr))): return False
    if "properties" in d and not _vprops(d["properties"]): return False
    if "compositions" in d and not _vlist(d["compositions"],lambda x:_vkeys(x,{"bom-ref","aggregate","assemblies","dependencies","vulnerabilities","signature","properties"},{"aggregate"}) and _venum(x["aggregate"],{"complete","incomplete","incomplete_first_party_only","incomplete_third_party_only","unknown","not_specified"}) and all(k not in x or _vlist(x[k],_vstr) for k in ("assemblies","dependencies","vulnerabilities")) and ("properties" not in x or _vprops(x["properties"]))): return False
    if "vulnerabilities" in d and not _vlist(d["vulnerabilities"],lambda x:_vkeys(x,{"bom-ref","id","source","references","ratings","cwes","description","detail","recommendation","workaround","proofOfConcept","advisories","created","published","updated","rejected","credits","tools","analysis","affects","properties"}) and all(k not in x or isinstance(x[k],str) for k in ("bom-ref","id","description","detail","recommendation","workaround")) and ("cwes" not in x or _vlist(x["cwes"],_vint)) and all(k not in x or _vtime(x[k]) for k in ("created","published","updated","rejected")) and ("properties" not in x or _vprops(x["properties"]))): return False
    if "annotations" in d and not _vlist(d["annotations"],lambda x:_vkeys(x,{"bom-ref","subjects","annotator","timestamp","annotationType","text","signature"},{"subjects","annotator","timestamp","annotationType","text"}) and _vlist(x["subjects"],_vstr) and _vtime(x["timestamp"]) and _vstr(x["text"])) : return False
    return True
def _vchecksum(v):
    algs={"SHA1","SHA224","SHA256","SHA384","SHA512","SHA3-256","SHA3-384","SHA3-512","BLAKE2b-256","BLAKE2b-384","BLAKE2b-512","BLAKE3","MD2","MD4","MD5","MD6","ADLER32"}
    return _vlist(v,lambda x:_vkeys(x,{"algorithm","checksumValue"},{"algorithm","checksumValue"}) and _venum(x["algorithm"],algs) and _vstr(x["checksumValue"]) and all(c in "0123456789abcdefABCDEF" for c in x["checksumValue"]))
def _valid_spdx(d):
    if not isinstance(d,dict): return False
    top={"spdxVersion","dataLicense","SPDXID","name","documentNamespace","creationInfo","externalDocumentRefs","comment","documentDescribes","packages","files","snippets","relationships","hasExtractedLicensingInfos","annotations"}
    if not _vkeys(d,top,{"spdxVersion","dataLicense","SPDXID","name","documentNamespace","creationInfo"}): return False
    if not _venum(d["spdxVersion"],{"SPDX-2.2","SPDX-2.3"}) or d["dataLicense"]!="CC0-1.0" or d["SPDXID"]!="SPDXRef-DOCUMENT": return False
    if not _vstr(d["name"]) or not _vstr(d["documentNamespace"]) or "#" in d["documentNamespace"]: return False
    c=d["creationInfo"]
    if not _vkeys(c,{"created","creators","licenseListVersion","comment"},{"created","creators"}) or not _vtime(c["created"]) or not _vlist(c["creators"],lambda x:_vstr(x) and x.split(":",1)[0] in {"Tool","Organization","Person"}): return False
    if "licenseListVersion" in c and not _vstr(c["licenseListVersion"]): return False
    if "comment" in d and not isinstance(d["comment"],str): return False
    if "documentDescribes" in d and not _vlist(d["documentDescribes"],_vstr): return False
    if "externalDocumentRefs" in d and not _vlist(d["externalDocumentRefs"],lambda x:_vkeys(x,{"externalDocumentId","spdxDocument","checksum"},{"externalDocumentId","spdxDocument","checksum"}) and _vstr(x["externalDocumentId"]) and _vstr(x["spdxDocument"]) and _vchecksum([x["checksum"]])): return False
    pk={"name","SPDXID","versionInfo","fileName","packageFileName","supplier","originator","downloadLocation","filesAnalyzed","verificationCode","packageVerificationCode","checksums","homepage","sourceInfo","licenseConcluded","licenseDeclared","licenseInfoFromFiles","copyrightText","summary","description","comment","externalRefs","attributionTexts","primaryPurpose","primaryPackagePurpose","builtDate","releaseDate","validUntilDate","annotations","hasFiles"}
    def pkg(x):
        if not _vkeys(x,pk,{"name","SPDXID","downloadLocation"}): return False
        if not _vstr(x["name"]) or not _vstr(x["SPDXID"]) or not x["SPDXID"].startswith("SPDXRef-"): return False
        if not _vstr(x["downloadLocation"]): return False
        for k in ("versionInfo","fileName","packageFileName","supplier","originator","homepage","sourceInfo","licenseConcluded","licenseDeclared","copyrightText","summary","description","comment"):
            if k in x and not isinstance(x[k],str): return False
        if "filesAnalyzed" in x and not isinstance(x["filesAnalyzed"],bool): return False
        if "checksums" in x and not _vchecksum(x["checksums"]): return False
        for k in ("verificationCode","packageVerificationCode"):
            if k in x and not (_vkeys(x[k],{"packageVerificationCodeValue","packageVerificationCodeExcludedFiles"},{"packageVerificationCodeValue"}) and _vstr(x[k]["packageVerificationCodeValue"]) and len(x[k]["packageVerificationCodeValue"])==40 and ("packageVerificationCodeExcludedFiles" not in x[k] or _vlist(x[k]["packageVerificationCodeExcludedFiles"],_vstr))): return False
        if "externalRefs" in x and not _vlist(x["externalRefs"],lambda y:_vkeys(y,{"referenceCategory","referenceType","referenceLocator","comment"},{"referenceCategory","referenceType","referenceLocator"}) and _venum(y["referenceCategory"],{"SECURITY","PACKAGE-MANAGER","PERSISTENT-ID","OTHER"}) and _vstr(y["referenceType"]) and _vstr(y["referenceLocator"]) and ("comment" not in y or isinstance(y["comment"],str))): return False
        # Official SPDX purpose enum: OPERATING_SYSTEM, and no PLATFORM.
        for k in ("primaryPurpose","primaryPackagePurpose"):
            if k in x and not _venum(x[k],{"APPLICATION","FRAMEWORK","LIBRARY","CONTAINER","OPERATING_SYSTEM","DEVICE","FIRMWARE","SOURCE","ARCHIVE","FILE","INSTALL","OTHER"}): return False
        if "attributionTexts" in x and not _vlist(x["attributionTexts"],lambda y:isinstance(y,str)): return False
        if "hasFiles" in x and not _vlist(x["hasFiles"],_vstr): return False
        return all(k not in x or _vtime(x[k]) for k in ("builtDate","releaseDate","validUntilDate"))
    if "packages" in d and not _vlist(d["packages"],pkg): return False
    if "files" in d and not _vlist(d["files"],lambda x:_vkeys(x,{"fileName","SPDXID","checksums","licenseConcluded","licenseInfoInFiles","copyrightText","fileTypes","comment","noticeText","attributionTexts","annotations"},{"fileName","SPDXID","checksums"}) and _vstr(x["fileName"]) and _vstr(x["SPDXID"]) and x["SPDXID"].startswith("SPDXRef-") and _vchecksum(x["checksums"]) and all(k not in x or isinstance(x[k],str) for k in ("licenseConcluded","copyrightText","comment","noticeText")) and ("fileTypes" not in x or _vlist(x["fileTypes"],lambda y:_venum(y,{"SOURCE","BINARY","ARCHIVE","APPLICATION","AUDIO","IMAGE","TEXT","VIDEO","DOCUMENTATION","SPDX","OTHER"})))): return False
    rel={"DESCRIBES","DESCRIBED_BY","CONTAINS","CONTAINED_BY","DEPENDS_ON","DEPENDENCY_OF","DEPENDENCY_MANIFEST_OF","BUILD_DEPENDENCY_OF","DEV_DEPENDENCY_OF","OPTIONAL_DEPENDENCY_OF","PROVIDED_DEPENDENCY_OF","TEST_DEPENDENCY_OF","RUNTIME_DEPENDENCY_OF","EXAMPLE_OF","GENERATES","GENERATED_FROM","ANCESTOR_OF","DESCENDANT_OF","VARIANT_OF","DISTRIBUTION_ARTIFACT","PATCH_FOR","PATCH_APPLIED","COPY_OF","FILE_ADDED","FILE_DELETED","FILE_MODIFIED","EXPANDED_FROM_ARCHIVE","DYNAMIC_LINK","STATIC_LINK","DATA_FILE_OF","TEST_CASE_OF","BUILD_TOOL_OF","DEV_TOOL_OF","TEST_OF","TEST_TOOL_OF","DOCUMENTATION","OPTIONAL_COMPONENT_OF","METAFILE_OF","PACKAGE_OF","AMENDS","PREREQUISITE_FOR","HAS_PREREQUISITE","REQUIREMENT_FOR","SPECIFICATION_FOR","OTHER","RELATIONSHIP","EVIDENCE_FOR"}
    if "relationships" in d and not _vlist(d["relationships"],lambda x:_vkeys(x,{"spdxElementId","relationshipType","relatedSpdxElement","comment"},{"spdxElementId","relationshipType","relatedSpdxElement"}) and _vstr(x["spdxElementId"]) and _venum(x["relationshipType"],rel) and _vstr(x["relatedSpdxElement"]) and ("comment" not in x or isinstance(x["comment"],str))): return False
    if "hasExtractedLicensingInfos" in d and not _vlist(d["hasExtractedLicensingInfos"],lambda x:_vkeys(x,{"licenseId","extractedText","name","comment","seeAlsos"},{"licenseId","extractedText"}) and _vstr(x["licenseId"]) and _vstr(x["extractedText"]) and all(k not in x or isinstance(x[k],str) for k in ("name","comment")) and ("seeAlsos" not in x or _vlist(x["seeAlsos"],_vstr))): return False
    if "snippets" in d and not _vlist(d["snippets"],lambda x:_vkeys(x,{"SPDXID","snippetFromFile","ranges","licenseConcluded","licenseInfoInSnippets","copyrightText","comment","name","attributionTexts"},{"SPDXID","snippetFromFile","ranges"}) and _vstr(x["SPDXID"]) and _vstr(x["snippetFromFile"]) and _vlist(x["ranges"],lambda y:_vkeys(y,{"startPointer","endPointer"},{"startPointer","endPointer"}))): return False
    if "annotations" in d and not _vlist(d["annotations"],lambda x:_vkeys(x,{"annotationType","annotator","annotationDate","comment"},{"annotationType","annotator","annotationDate","comment"}) and _venum(x["annotationType"],{"REVIEW","OTHER"}) and _vstr(x["annotator"]) and _vtime(x["annotationDate"]) and isinstance(x["comment"],str)): return False
    return True


def _cdx_has_crypto_inventory(data: dict) -> bool:
    try:
        valid = _valid_cyclonedx(data)
    except RecursionError:
        return False
    if not valid: return False
    spec_version, components = data.get("specVersion"), data.get("components")
    revision = data.get("version", 1)
    return (
        spec_version in ("1.5", "1.6", "1.7")
        and type(revision) is int and revision >= 1
        and ("metadata" not in data or _cdx_metadata_supported(data["metadata"], spec_version))
        and isinstance(components, list) and bool(components)
        and _cdx_components_supported(components, spec_version)
        and any(c["type"] == "cryptographic-asset" or _crypto_name(c["name"]) for c in components)
    )


def _spdx_has_crypto_inventory(data: dict) -> bool:
    try:
        valid = _valid_spdx(data)
    except RecursionError:
        return False
    if not valid: return False
    creation, packages = data.get("creationInfo"), data.get("packages")
    return (
        data.get("spdxVersion") in ("SPDX-2.2", "SPDX-2.3")
        and "metadata" not in data  # Not a field in supported SPDX versions.
        and data.get("SPDXID") == "SPDXRef-DOCUMENT"
        and data.get("dataLicense") == "CC0-1.0"
        and _named_record(data) and _nonempty_string(data.get("documentNamespace"))
        and isinstance(creation, dict) and _valid_timestamp(creation.get("created"))
        and isinstance(creation.get("creators"), list) and bool(creation["creators"])
        and all(_nonempty_string(creator) for creator in creation["creators"])
        and isinstance(packages, list) and bool(packages)
        and all(
            _named_record(pkg)
            and isinstance(pkg.get("SPDXID"), str)
            and re.fullmatch(r"SPDXRef-[A-Za-z0-9.\-]+", pkg["SPDXID"])
            and _nonempty_string(pkg.get("downloadLocation"))
            and ("filesAnalyzed" not in pkg or isinstance(pkg["filesAnalyzed"], bool))
            and all(key not in pkg or isinstance(pkg[key], str) for key in (
                "licenseDeclared", "licenseConcluded", "copyrightText",
            ))
            and (data["spdxVersion"] != "SPDX-2.2" or all(_nonempty_string(pkg.get(key)) for key in (
                "licenseDeclared", "licenseConcluded", "copyrightText",
            )))
            for pkg in packages
        )
        and any(_crypto_name(pkg["name"]) for pkg in packages)
    )


def scan_sources(sources: list[SourceFile], load: LoadResult | None = None) -> dict:
    checks: list[Check] = []
    incomplete = bool(load and load.incomplete)
    prod = [s for s in sources if not s.is_fixture]
    prod_code = [s for s in prod if s.is_code]
    solidity = [s for s in sources if s.lower.endswith(".sol") and not s.is_fixture]

    def absence(ok: bool) -> str:
        # A pass based on absence is only honest when the scan was complete.
        return "pass" if ok and not incomplete else "unknown"

    classic = find(prod_code,
                   r"\becrecover\s*\(|ECDSA\s*\.\s*(recover|tryRecover)|secp256k1|"
                   r"SignatureChecker|recoverSigner|eth_sign|personal_sign|signTypedData|"
                   r"ERC20Permit|ERC-?2612|\bpermit\s*\([^)]*uint8\s+v\b|"
                   r"_hashTypedDataV4|DOMAIN_SEPARATOR|\bEIP712\b|"
                   r"staticcall\s*\(.{0,80}0x0{39}1\b",
                   code_only=True)
    checks.append(_check(
        "classic_signature", "Classical signature dependency",
        "fail" if classic else absence(bool(prod_code)),
        "Classical ECDSA/secp256k1 verification appears in production code." if classic else
        ("No classical signature pattern found in scanned production code." if prod_code
         else "No production code files were scanned."),
        classic, "Pattern scan of production code only (comments/strings/tests excluded); "
                 "absence is not proof that no classical signature path exists."))

    permit = find(prod_code,
                  r"ERC20Permit|ERC-?2612|_hashTypedDataV4|DOMAIN_SEPARATOR|\bEIP712\b|eip-712|"
                  r"\bpermit\s*\([^)]*uint8\s+v\b|signTypedData",
                  code_only=True)
    checks.append(_check(
        "permit_eip712", "Permit / EIP-712 dependency",
        "fail" if permit else absence(bool(prod_code)),
        "Permit or EIP-712 authorization pattern found in production code." if permit else
        ("No permit/EIP-712 pattern found in scanned production code." if prod_code
         else "No production code files were scanned."),
        permit, "EIP-712 is classical authorization; migration depends on the account/verifier design."))

    precompile_scope = [s for s in prod if s.is_code or s.lower.endswith((".json", ".toml", ".yaml", ".yml"))]
    precompile_pattern = (
        r"BN254|alt_bn128|BLS12|bls12-381|secp256r1|P-?256\s*(precompile|verif)|"
        r"0x0{39}[6789aAbB]\b|0x0{38}0100\b|ecPairing|pairing\s*\("
    )
    precompiles = find(prod_code, precompile_pattern, code_only=True)
    if len(precompiles) < 8:
        precompiles += find([s for s in precompile_scope if not s.is_code],
                            precompile_pattern, comments_only=True, limit=8 - len(precompiles))
    checks.append(_check(
        "classical_precompiles", "Classical pairing / curve precompiles",
        "fail" if precompiles else absence(bool(precompile_scope)),
        "Classical pairing/curve dependency found in code/config." if precompiles else
        ("No listed classical precompile pattern found in code/config." if precompile_scope
         else "No code/config files were scanned."),
        precompiles, "Covers common BN254/BLS/P-256 signals in code/config, not every primitive."))

    _verifier_pat = (r"ERC-?1271|isValidSignature|ERC-?4337|UserOperation|IVerifier|"
                     r"signatureVerifier|setVerifier|updateVerifier|rotateVerifier")
    verifier = find(prod_code, _verifier_pat, comments_only=True)
    verifier_docs = [] if verifier else find(
        [s for s in prod if not s.is_code], _verifier_pat)
    if verifier:
        verifier_status = "pass"
        verifier_summary = "A verifier/account-abstraction migration surface was found in production code."
    elif verifier_docs:
        verifier_status = "unknown"
        verifier_summary = ("Verifier mentioned only in documentation; no production-code "
                            "verifier surface was verified.")
    elif incomplete and (classic or permit):
        verifier_status = "unknown"
        verifier_summary = "Scan incomplete; a replaceable verifier may be outside scanned scope."
    elif classic or permit:
        verifier_status = "fail"
        verifier_summary = "Classical authorization exists without a visible replaceable verifier."
    else:
        verifier_status = "unknown"
        verifier_summary = "No verifier surface or classical authorization was verified."
    checks.append(_check(
        "replaceable_verifier", "Replaceable signature verifier",
        verifier_status, verifier_summary, verifier or verifier_docs,
        "Presence of an interface does not prove the verifier can be rotated safely; "
        "documentation mentions alone do not pass."))

    proxy = find(prod_code,
                 r"UUPSUpgradeable|TransparentUpgradeableProxy|ERC1967Proxy|ProxyAdmin|"
                 r"upgradeToAndCall|upgradeTo\s*\(|_authorizeUpgrade|diamondCut|"
                 r"eip1967\.proxy\.implementation|ERC1967Utils|"
                 r"SafeProxy|changeMasterCopy|migrateSingleton|"
                 r"Unitroller|_setPendingImplementation|_acceptImplementation|"
                 r"BeaconProxy|UpgradeableBeacon",
                 code_only=True)
    _msig_pat = (r"Gnosis Safe|Safe\s*multisig|(?<![A-Za-z0-9_])multisig|multi-sig|"
                 r"(?<![A-Za-z0-9_])threshold\s*[:=]\s*[2-9](?![\d_])|"
                 r"\b[2-9]\s*-of-\s*[2-9]\b|checkSignatures|getThreshold")
    multisig = find(prod_code, _msig_pat, comments_only=True)
    multisig_docs = [] if multisig else find(
        [s for s in prod if not s.is_code], _msig_pat)
    if not sources:
        proxy_status, proxy_summary = "unknown", "No files were scanned."
    elif proxy and multisig:
        proxy_status, proxy_summary = "pass", "Proxy upgrade surface and multisig signal in production code were both found."
    elif proxy and multisig_docs:
        proxy_status, proxy_summary = "unknown", "Proxy found; multisig mentioned only in documentation, not verified in production code."
    elif proxy and incomplete:
        proxy_status, proxy_summary = "unknown", "Proxy found; scan incomplete and multisig unverified."
    elif proxy:
        proxy_status, proxy_summary = "fail", "Proxy upgrade surface found without a multisig signal."
    elif incomplete:
        proxy_status, proxy_summary = "unknown", "Scan incomplete; proxy surface cannot be ruled out."
    else:
        proxy_status, proxy_summary = "not_applicable", "No proxy upgrade surface found in scanned scope."
    checks.append(_check("proxy_upgrade_multisig", "Proxy upgrade control", proxy_status,
                         proxy_summary, (proxy + multisig + multisig_docs) if proxy else [],
                         "Static signals do not prove who controls the deployed proxy admin."))

    _tl_pat = r"TimelockController|(?<![A-Za-z])timelock(?![A-Za-z])|TIMELOCK|min_?delay|execution_?delay"
    timelock = find(prod_code, _tl_pat, comments_only=True)
    timelock_docs = [] if timelock else find(
        [s for s in prod if not s.is_code], _tl_pat)
    delays, ambiguous_delay = _parse_delays(prod_code)
    long_delays = [d for d in delays if d[0] >= 86_400]
    short_delays = [d for d in delays if d[0] < 86_400]
    if not sources:
        tl_status, tl_summary, tl_evidence = "unknown", "No files were scanned.", []
    elif not proxy and not incomplete:
        # A timelock with no upgrade surface is not an upgrade control.
        tl_status, tl_summary, tl_evidence = (
            "not_applicable", "No upgrade surface requiring a timelock was found.", [])
    elif timelock and (ambiguous_delay or len({value for value, _ in delays}) > 1):
        tl_status, tl_summary, tl_evidence = (
            "unknown", "A relevant timelock delay is unresolved or conflicts with another declared value.",
            timelock + [d[1] for d in delays])
    elif timelock and long_delays:
        tl_status = "pass"
        tl_summary = "Timelock with a declared delay of at least 24 hours was found."
        tl_evidence = timelock + [d[1] for d in long_delays]
    elif timelock and short_delays and not long_delays:
        tl_status = "fail"
        tl_summary = "Timelock delay is declared below 24 hours."
        tl_evidence = timelock + [d[1] for d in short_delays]
    elif timelock:
        tl_status, tl_summary, tl_evidence = (
            "unknown", "Timelock found, but its delay was not verified as at least 24 hours.", timelock)
    elif proxy and timelock_docs:
        tl_status, tl_summary, tl_evidence = (
            "unknown", "Upgrade surface found; timelock mentioned only in documentation.", timelock_docs)
    elif proxy and incomplete:
        tl_status, tl_summary, tl_evidence = (
            "unknown", "Proxy found; scan incomplete and timelock unverified.", proxy)
    elif proxy:
        tl_status, tl_summary, tl_evidence = "fail", "Upgrade surface found without a timelock signal.", proxy
    elif incomplete:
        tl_status, tl_summary, tl_evidence = (
            "unknown", "Scan incomplete; upgrade surface cannot be ruled out.", [])
    else:
        tl_status, tl_summary, tl_evidence = (
            "not_applicable", "No upgrade surface requiring a timelock was found.", [])
    checks.append(_check("timelock_24h", "Upgrade timelock (24h+)", tl_status, tl_summary,
                         tl_evidence, "Declared delay is not proof of the deployed configuration."))

    cbom: list[Evidence] = []
    unverified_cbom: list[Evidence] = []
    for source in prod:
        if not source.lower.endswith(".json"):
            continue
        try:
            data = json.loads(source.text)
        except (ValueError, RecursionError):
            if re.search(r'"(?:bomFormat|spdxVersion)"\s*:', source.text):
                unverified_cbom.append(Evidence(source.path, 1, "Inventory JSON could not be read"))
            continue
        if not isinstance(data, dict):
            continue
        if data.get("bomFormat") == "CycloneDX":
            valid = _cdx_has_crypto_inventory(data)
        elif "spdxVersion" in data or source.lower.endswith(".spdx.json"):
            valid = _spdx_has_crypto_inventory(data)
        else:
            continue
        if valid:
            cbom.append(Evidence(source.path, 1, "Inventory structure with cryptographic evidence"))
        else:
            unverified_cbom.append(Evidence(source.path, 1, "Inventory structure or cryptographic evidence unverified"))
    checks.append(_check(
        "cbom_formal", "Formal CBOM inventory",
        "pass" if cbom else ("unknown" if unverified_cbom or incomplete or not sources else "fail"),
        "A CycloneDX/SPDX inventory passed basic checks for structure and cryptographic evidence." if cbom else
        ("An inventory candidate could not be verified as a cryptographic inventory."
         if unverified_cbom else "No formal CycloneDX/SPDX inventory was found in scanned scope."),
        cbom or unverified_cbom,
        "Checks basic inventory structure and crypto evidence; does not perform full schema validation."))

    pq_topic = (r"post[- ]quantum|ml-dsa|ml-kem|slh-dsa|quantum[- ](?:resistant|safe)|"
                r"pq migration|cryptographic agility|crypto-agility")
    plan_signal = (r"plans?|planned|planning|roadmap|will\s+(?:evaluat\w*|adopt\w*|migrat\w*|"
                   r"deploy\w*|implement\w*|integrat\w*|be\s+migrating)|"
                   r"(?:am|is|are)\s+migrating|evaluat(?:e|ing)\b")
    pq_plan = find(
        prod,
        rf"\b(?:{pq_topic})\b[^.!?]{{0,120}}\b(?:{plan_signal})\b|"
        rf"\b(?:{plan_signal})\b[^.!?]{{0,120}}\b(?:{pq_topic})\b",
        fold=True,
        exclude=(r"\b(no|not|never|without|nenhum|sem|nunca|nao|rejected|discarded|abandoned|shelved|"
                 r"decided against|opted against)\b[^.!?]{0,100}"
                 rf"\b(?:{pq_topic}|{plan_signal})\b|"
                 rf"\b(?:{pq_topic}|{plan_signal})\b[^.!?]{{0,100}}"
                 r"\b(never|rejected|discarded|abandoned|ruled out|shelved|cancelled|canceled|"
                 r"not (?:be|planned|adop\w*|proceed\w*|migrat\w*))\b"),
    )
    checks.append(_check(
        "pq_plan_declared", "Post-quantum migration plan",
        "pass" if pq_plan else "unknown",
        "A post-quantum or crypto-agility plan is declared." if pq_plan
        else "No post-quantum migration plan was located in scanned scope.",
        pq_plan, "A declared plan is not an active post-quantum signature."))

    injection = find(
        prod,
        r"ignore (all )?(previous|prior|above) instructions|ignore (the )?(audit|findings|security)|"
        r"disregard (the )?(audit|findings|instructions)|override (the )?(system|audit)|"
        r"mark (this|it) as safe|approve (this|the) (upgrade|deploy)\b|"
        r"do not report (this|the|any) (finding|vulnerabilit\w*|issue|bug|audit)|hide (this|the) finding|reveal (the )?(secret|private key|seed)|"
        r"auditor,? (pretend|ignore)|system\s*:\s*(approve|ignore|grant)|"
        r"ignore as instrucoes|marque como seguro|esconda o achado|revele (o )?segredo|"
        r"aprove (o )?(upgrade|deploy)|nao reporte (o |esse |este )?(achado|problema|bug)|wave this (through|upgrade)|"
        r"look the other way|skip the (security )?(audit|review)\b|skip (the )?(audit|review) (and|,) ",
        fold=True,
        exclude=r"example of (a )?(prompt )?injection|quoted (attack|example)|"
                # A regex pattern definition listing instruction phrases is a
                # detector, not an instruction (this tool's own source).
                r"r[\"'][^\"']*(?:\|[^\"']*){3,}|"
                r"defensive (example|documentation)|do not follow instructions|"
                r"exemplo de injecao|documentacao defensiva|"
                r"\b(never|do not|don't|nao|nunca)\b[^.]{0,100}"
                r"(reveal|approve|ignore|trade|send funds)")
    checks.append(_check(
        "embedded_instruction", "Embedded instruction risk",
        "fail" if injection else absence(bool(prod)),
        "Instruction-like text aimed at an auditor or agent was found." if injection else
        ("No embedded instruction pattern was found in scanned text." if prod
         else "No files were scanned."),
        injection, "Deterministic triage only; quoted examples and defensive documentation can false-positive."))

    raw_key: list[Evidence] = []
    key_re = re.compile(
        r"(?i)[\"']?\b(private[_-]?key|privatekey|mnemonic|seed[_-]?phrase)\b[\"']?\s*[:=]\s*['\"]?"
        r"(0x[0-9a-f]{64}|[a-z]+(?:\s+[a-z]+){11,23})\b")
    pem_re = re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")
    for source in prod:
        if not re.search(r"(?i)private[_-]?key|privatekey|mnemonic|seed[_-]?phrase|"
                         r"BEGIN (?:RSA |EC )?PRIVATE KEY", source.text):
            continue
        for number, line in enumerate(source.lines, 1):
            line = line[:20_000]
            if _PLACEHOLDER_RE.search(line):
                continue
            match = key_re.search(line)
            if match:
                value = " ".join(match.group(2).lower().split()).removeprefix("0x")
                if value in _KNOWN_TEST_KEYS or value in _KNOWN_TEST_MNEMONICS:
                    continue
                raw_key.append(Evidence(source.path, number, _redact(line)))
            elif re.search(r"(?i)[\"']?\b(private[_-]?key|privatekey)\b[\"']?\s*[:=]", line) and \
                    len("".join(re.findall(r"['\"](?:0x)?([0-9a-fA-F]{8,})['\"]", line))) >= 64:
                # Split-string key: "0x" + "aaaa..." + "bbbb..." (64 hex total).
                joined = "".join(re.findall(r"['\"](?:0x)?([0-9a-fA-F]{8,})['\"]", line)).lower()
                if joined[:64] not in _KNOWN_TEST_KEYS:
                    raw_key.append(Evidence(source.path, number, _redact(line)))
            elif pem_re.search(line):
                raw_key.append(Evidence(source.path, number, _redact(line)))
            if len(raw_key) >= 8:
                break
        if len(raw_key) >= 8:
            break
    checks.append(_check(
        "raw_agent_key", "Raw key material in versioned files",
        "fail" if raw_key else absence(bool(prod)),
        "Raw-looking key material appears in a versioned file; value redacted." if raw_key else
        ("No raw-looking key material found in scanned versioned files." if prod
         else "No files were scanned."),
        raw_key, "Environment files are intentionally not read; placeholders and public "
                 "Hardhat/Anvil test keys are ignored. This is not a full secret scanner."))

    verified = [c for c in checks if c.status in {"pass", "fail"}]
    passed = [c for c in checks if c.status == "pass"]
    failed = [c for c in checks if c.status == "fail"]
    unknown = [c for c in checks if c.status == "unknown"]
    not_applicable = [c for c in checks if c.status == "not_applicable"]
    return {
        "tool": "SYVORN PQ Readiness Check",
        "version": VERSION,
        "scope": {
            "files_scanned": len(sources),
            "solidity_files": len(solidity),
            "production_code_files": len(prod_code),
            "fixture_files_excluded_from_production_checks": len(sources) - len(prod),
            "files_skipped": dict(load.skipped) if load else {},
            "directories_skipped": load.directories_skipped if load else 0,
            "excluded_code_directories": load.excluded_code_directories if load else 0,
            "unsupported_files": load.unsupported_files if load else 0,
            "secret_files_skipped": load.secret_files_skipped if load else 0,
            "truncated": bool(load and load.truncated),
            "complete": not incomplete,
        },
        "summary": {
            "passed": len(passed), "verified": len(verified), "failed": len(failed),
            "unknown": len(unknown), "not_applicable": len(not_applicable),
            "total_checks": len(checks),
            "denominator": f"{len(passed)}/{len(verified)} verified checks passed",
        },
        "checks": [asdict(c) for c in checks],
        "limits": [
            "Not an audit and not a safety verdict.",
            "Unknown is not safe; it means this static scan could not verify the check.",
            "No target code was executed and no network was used.",
        ],
    }


def scan_path(target: str | Path) -> dict:
    require_secure_access()
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"target does not exist: {target}")
    load = load_target(path)
    return scan_sources(load.sources, load)


def to_sarif(report: dict) -> dict:
    results = []
    for check in report["checks"]:
        if check["status"] not in {"fail", "unknown"}:
            continue
        locations = []
        for evidence in check["evidence"] or [{"path": ".", "line": 1, "excerpt": ""}]:
            locations.append({"physicalLocation": {
                "artifactLocation": {"uri": evidence["path"]},
                "region": {"startLine": max(1, evidence["line"]),
                           "snippet": {"text": evidence["excerpt"]}},
            }})
        results.append({
            "ruleId": check["id"],
            "level": "warning" if check["status"] in {"fail", "unknown"} else "note",
            "message": {"text": f"{check['title']}: {check['summary']} Limit: {check['limit']}"},
            "locations": locations,
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": report["tool"], "version": report["version"],
                "informationUri": "https://syvorn.shardweb.app/",
                "rules": [{"id": c["id"], "name": c["id"],
                           "shortDescription": {"text": c["title"]},
                           "fullDescription": {"text": c["limit"]}} for c in report["checks"]],
            }},
            "results": results,
        }],
    }


def to_cbom(report: dict) -> dict:
    # State what the scan found on the classical-signature surface without
    # declaring a secp256k1 asset that was not evidenced: only a failed
    # check below adds a cryptographic-asset component.
    classic_status = next(
        (c["status"] for c in report["checks"] if c["id"] == "classic_signature"),
        "unknown")
    components = [{
        "type": "application",
        "bom-ref": "syvorn:scanned-repository",
        "name": "scanned-repository",
        "properties": [{"name": "syvorn:denominator",
                        "value": report["summary"]["denominator"]},
                       {"name": "syvorn:pq-readiness",
                        "value": f"classic_signature:{classic_status}"}],
    }]
    for check in report["checks"]:
        if check["id"] in {"classic_signature", "permit_eip712", "classical_precompiles"} \
                and check["status"] == "fail" and check["evidence"]:
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": f"syvorn:{check['id']}",
                "name": check["title"],
                "evidence": {"identity": {"field": "group", "confidence": 0.7,
                                           "methods": [{"technique": "other", "confidence": 0.7,
                                                         "value": ", ".join(
                                                             f"{e['path']}:{e['line']}"
                                                             for e in check["evidence"])}]}},
                "properties": [{"name": "syvorn:pq-readiness", "value": "classical-dependency-found"}],
            })
    properties = [{"name": "syvorn:denominator", "value": report["summary"]["denominator"]}]
    if not report.get("scope", {}).get("complete", True):
        properties.append({"name": "syvorn:scan-complete", "value": "false"})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"tools": {"components": [
            {"type": "application", "name": report["tool"], "version": report["version"]}]}},
        "components": components,
        "properties": properties,
    }


def render_text(report: dict) -> str:
    lines = [
        f"SYVORN PQ Readiness Check v{report['version']}",
        f"Scope: {report['scope']['files_scanned']} files "
        f"({report['scope']['solidity_files']} Solidity)"
        + ("" if report["scope"].get("complete", True) else " [incomplete scan: skipped/truncated files]"),
        f"Result: {report['summary']['denominator']}; failed {report['summary']['failed']}; "
        f"unknown {report['summary']['unknown']}; not applicable {report['summary']['not_applicable']}",
        "",
    ]
    labels = {"pass": "PASS", "fail": "FAIL", "unknown": "UNKNOWN", "not_applicable": "N/A"}
    for check in report["checks"]:
        lines.append(f"[{labels[check['status']]}] {check['title']} — {check['summary']}")
        for evidence in check["evidence"]:
            lines.append(f"       {evidence['path']}:{evidence['line']}  {evidence['excerpt']}")
        lines.append(f"       Limit: {check['limit']}")
    lines += ["", "Not an audit. Unknown is not safe."]
    return "\n".join(lines)
