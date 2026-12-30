"""Descriptor-relative helpers for opening untrusted filesystem paths."""
import os
from contextlib import contextmanager
from pathlib import Path


_SUPPORTS_DIR_FD = os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd


def require_secure_access() -> None:
    """Fail explicitly when the platform cannot enforce secure opens."""
    if (not _SUPPORTS_DIR_FD
            or not all(isinstance(getattr(os, flag, None), int) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"))):
        raise OSError("safe file access is unavailable on this platform")


@contextmanager
def open_parent(path: Path):
    """Pin the parent directory without following links in any component."""
    require_secure_access()
    path = path.absolute()
    flags = getattr(os, "O_SEARCH", getattr(os, "O_PATH", os.O_RDONLY))
    flags |= os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def same_file(left: os.stat_result, right: os.stat_result) -> bool:
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)
