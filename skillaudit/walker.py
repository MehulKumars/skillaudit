"""Filesystem traversal. Never follows symlinks/junctions; records everything.

On Windows also reads file attributes (hidden/system/reparse points) and NTFS
alternate data streams (ADS) via the Win32 API (ctypes, stdlib only).
"""
from __future__ import annotations

import hashlib
import itertools
import os
import stat
import sys
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Optional, Tuple

IS_WINDOWS = sys.platform == "win32"
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
IO_REPARSE_TAG_SYMLINK = 0xA000000C
HASH_CAP = 1 << 31      # bytes; a larger file gets no hash instead of the hash of its beginning
OPEN_FLAGS = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOINHERIT", 0)
              | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))


def has_unix_modes() -> bool:
    """False where stat() makes the permission bits up: Windows, and Python in the browser (Pyodide reports 0o666
    for every file) or under WASI. Modes stored inside archives are real everywhere."""
    return sys.platform not in ("win32", "emscripten", "wasi")


@dataclass
class Entry:
    relpath: str
    abspath: str = ""
    is_dir: bool = False
    is_link: bool = False
    is_junction: bool = False
    reparse_tag: int = 0
    link_target: str = ""
    size: int = 0
    mode: int = 0
    mtime: float = 0.0
    nlink: int = 1
    win_attrs: int = 0
    st_flags: int = 0
    special: str = ""
    ads: List[Tuple[str, int]] = field(default_factory=list)
    data: Optional[bytes] = None
    container: str = ""
    depth: int = 0
    meta: dict = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.relpath.rsplit("/", 1)[-1].rsplit("!/", 1)[-1]

    def open(self):
        """Open the file on disk, but only if it still is the regular file that the walk saw. It may have been replaced
        since: a link would lead out of the scanned folder, and opening a FIFO would block for ever."""
        fd = os.open(self.abspath, OPEN_FLAGS)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise OSError("no longer a regular file")
        return os.fdopen(fd, "rb")

    def load(self, limit: int, tail: int = 65536) -> Tuple[bytes, bytes, int, str]:
        """(first `limit` bytes, last `tail` bytes, total size, SHA-256) from a single pass over the content, so the
        hash belongs to the very bytes that are scanned. The hash is "" when the file is larger than HASH_CAP."""
        if self.data is not None:
            return (self.data[:limit], self.data[-tail:], max(self.size, len(self.data)),
                    hashlib.sha256(self.data).hexdigest())
        if self.container:
            raise OSError("the archive reader could not extract it")
        h = hashlib.sha256()
        with self.open() as fh:
            head = fh.read(limit)
            h.update(head)
            size, end = len(head), head[-tail:]
            while size < HASH_CAP:
                chunk = fh.read(1 << 20)
                if not chunk:
                    return head, end, size, h.hexdigest()
                h.update(chunk)
                size += len(chunk)
                end = (end + chunk)[-tail:]
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - tail))
            return head, fh.read(tail), size, ""


# ---------------------------------------------------------------- Windows ADS

def list_ads(path: str) -> List[Tuple[str, int]]:
    """Return [(stream_name, size)] excluding the default ::$DATA stream."""
    if not IS_WINDOWS:
        return []
    try:
        import ctypes
        from ctypes import wintypes
    except ImportError:
        return []

    class WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [("StreamSize", ctypes.c_longlong), ("cStreamName", ctypes.c_wchar * 296)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    find_first = k32.FindFirstStreamW
    find_first.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    find_first.restype = wintypes.HANDLE
    find_next = k32.FindNextStreamW
    find_next.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    find_next.restype = wintypes.BOOL
    find_close = k32.FindClose
    find_close.argtypes = [wintypes.HANDLE]
    invalid = wintypes.HANDLE(-1).value

    data = WIN32_FIND_STREAM_DATA()
    p = path if len(path) < 250 or path.startswith("\\\\?\\") else "\\\\?\\" + os.path.abspath(path)
    handle = find_first(p, 0, ctypes.byref(data), 0)
    if handle in (invalid, None, 0):
        return []
    out = []
    try:
        while True:
            name = data.cStreamName
            if name and name != "::$DATA":
                stream = name[1:].rsplit(":$DATA", 1)[0] if name.endswith(":$DATA") else name[1:]
                out.append((stream, int(data.StreamSize)))
            if not find_next(handle, ctypes.byref(data)):
                break
    finally:
        find_close(handle)
    return out


def read_ads(path: str, stream: str, limit: int) -> bytes:
    with open("%s:%s" % (path, stream), "rb") as fh:
        return fh.read(limit)


# ---------------------------------------------------------------- walking

def _make_entry(abspath: str, relpath: str, st: os.stat_result, depth: int) -> Entry:
    e = Entry(relpath=relpath, abspath=abspath, size=st.st_size, mode=st.st_mode, mtime=st.st_mtime,
              nlink=getattr(st, "st_nlink", 1) or 1, depth=depth)
    e.win_attrs = getattr(st, "st_file_attributes", 0) or 0
    e.st_flags = getattr(st, "st_flags", 0) or 0
    e.reparse_tag = getattr(st, "st_reparse_tag", 0) or 0
    if stat.S_ISLNK(st.st_mode) or e.reparse_tag == IO_REPARSE_TAG_SYMLINK:
        e.is_link = True
    elif e.reparse_tag == IO_REPARSE_TAG_MOUNT_POINT:
        e.is_junction = True
    if e.is_link or e.is_junction:
        try:
            e.link_target = os.readlink(abspath)
        except (OSError, ValueError, NotImplementedError):
            e.link_target = "?"
    elif stat.S_ISDIR(st.st_mode):
        e.is_dir = True
    elif stat.S_ISREG(st.st_mode):
        pass
    elif stat.S_ISFIFO(st.st_mode):
        e.special = "fifo"
    elif stat.S_ISSOCK(st.st_mode):
        e.special = "socket"
    elif stat.S_ISCHR(st.st_mode):
        e.special = "char-device"
    elif stat.S_ISBLK(st.st_mode):
        e.special = "block-device"
    if IS_WINDOWS and not (e.is_link or e.is_junction):
        try:
            e.ads = list_ads(abspath)
        except Exception:
            e.ads = []
    return e


def walk(root: str, max_files: int = 50000, max_depth: int = 64, errors: Optional[list] = None,
         gaps: Optional[list] = None, exclude: Iterable[str] = ()) -> Iterator[Entry]:
    """Yield an Entry for root's contents (or root itself when it is a file).

    What could not be listed goes to `errors` (text) and `gaps` ((relative path, reason, "limit" | "unreadable")).
    `exclude` holds absolute paths of files and folders that are left out together with everything below them."""
    errors = errors if errors is not None else []
    gaps = gaps if gaps is not None else []
    exclude = set(exclude)

    def gap(rel: str, what: str, reason: str, kind: str = "unreadable") -> None:
        errors.append("%s %s: %s" % (what, rel or ".", reason))
        gaps.append((rel, reason, kind))
    root = os.path.abspath(root)
    try:
        st = os.lstat(root)
    except OSError as exc:
        gap("", "cannot stat", _reason(exc))
        return
    if not stat.S_ISDIR(st.st_mode):
        yield _make_entry(root, os.path.basename(root), st, 0)
        return
    # ADS on the root directory itself
    if IS_WINDOWS:
        try:
            ads = list_ads(root)
            if ads:
                e = _make_entry(root, ".", st, 0)
                yield e
        except Exception:
            pass
    count = 0
    stack = [(root, "", 0)]
    while stack:
        absdir, rel, depth = stack.pop()
        if depth > max_depth:
            gap(rel, "not opened", "nested more than %d folders deep" % max_depth, "limit")
            continue
        try:
            with os.scandir(absdir) as it:
                items = sorted(itertools.islice(it, max_files + 1), key=lambda d: d.name)
        except OSError as exc:
            gap(rel, "cannot list", _reason(exc))
            continue
        subdirs = []
        for de in items:
            if de.path in exclude:
                continue
            relpath = (rel + "/" + de.name) if rel else de.name
            try:
                st = de.stat(follow_symlinks=False)
            except OSError as exc:
                gap(relpath, "cannot stat", _reason(exc))
                continue
            entry = _make_entry(de.path, relpath, st, depth + 1)
            count += 1
            if count > max_files:
                gap("", "stopped at", "the limit of %d files was reached; the rest was not looked at" % max_files, "limit")
                return
            yield entry
            if entry.is_dir:
                subdirs.append((de.path, relpath, depth + 1))
        for sd in reversed(subdirs):
            stack.append(sd)


def _reason(exc: OSError) -> str:
    """The error without the absolute path that str(exc) adds."""
    return exc.strerror or str(exc) or type(exc).__name__


def find_skill_dirs(base: str, skip: Iterable[str], max_depth: int = 64) -> Tuple[List[str], List[str], List[str]]:
    """(folders that hold a SKILL.md, links to folders, folders that could not be searched) under `base`.

    A skill's own subfolders belong to it and are not searched. Links are never followed, only returned."""
    skills: List[str] = []
    links: List[str] = []
    unsearched: List[str] = []
    skip = set(skip)
    stack = [(base, 0)]
    while stack:
        folder, depth = stack.pop()
        try:
            with os.scandir(folder) as it:
                items = sorted(it, key=lambda d: d.name)
        except OSError:
            unsearched.append(folder)
            continue
        dirs, dir_links, is_skill = [], [], False
        for de in items:
            try:
                if de.is_dir(follow_symlinks=False):
                    dirs.append(de.path)
                    continue
                if de.is_symlink() and os.path.isdir(de.path):
                    dir_links.append(de.path)
                    continue
            except OSError:
                unsearched.append(de.path)
                continue
            is_skill = is_skill or de.name.lower() == "skill.md"
        if is_skill:
            skills.append(folder)
            continue
        links += dir_links
        dirs = [d for d in dirs if os.path.basename(d) not in skip]
        if depth < max_depth:
            stack.extend((d, depth + 1) for d in dirs)
        elif dirs:
            unsearched.append(folder)
    return sorted(skills), sorted(links), sorted(unsearched)
