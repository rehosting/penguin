import os
import io
import stat
from typing import Any, Dict, Optional, IO, Tuple
from penguin import Plugin
from ratarmountcore.mountsource.factory import open_mount_source
from ratarmountcore.mountsource import MountSource, FileInfo


class StaticFS(Plugin):
    _fs_tar: str
    _config: Dict[str, Any]
    _fs_dir: str
    _fs: MountSource
    _exists_cache: Dict[str, bool]
    _fileinfo_cache: Dict[str, Optional[FileInfo]]

    def __init__(self) -> None:
        self._fs_tar = self.get_arg("fs")
        self._config = self.get_arg("conf")
        self._fs_dir = os.path.dirname(os.path.abspath(self._fs_tar))
        self._fs = open_mount_source(self._fs_tar, lazyMounting=True, openMode='ro')
        self._exists_cache = {}
        self._fileinfo_cache = {}

    def _host_path(self, action: Dict[str, Any]) -> Optional[str]:
        """
        Host path of a ``host_file`` action. A relative ``host_path`` is
        relative to the project directory, as when the image is built
        (live_image), not to this process's working directory.
        """
        host_path = action.get("host_path")
        if host_path and not os.path.isabs(host_path):
            proj_dir = self.get_arg("proj_dir")
            if proj_dir:
                host_path = os.path.join(proj_dir, host_path)
        return host_path

    def _normalize_path(self, path: str) -> str:
        # Ensure leading slash for ratarmountcore
        norm_path = os.path.normpath(path)
        if not norm_path.startswith("/"):
            norm_path = "/" + norm_path
        return norm_path

    def _resolve_path(self, path: str, max_depth: int = 40,
                      transparent: frozenset = frozenset()) -> Tuple[Optional[str], Optional[FileInfo]]:
        """
        Resolves symlinks in both static_files and ratarmountcore up to a max_depth limit.
        Returns a tuple of the resolved path and its FileInfo (if applicable).

        ``transparent`` names static_files action *types* that modify an
        existing file in place (e.g. ``binary_patch``) rather than defining a
        new one. For those, resolution falls through to the underlying file
        instead of treating the action as a concrete/opaque entry, so callers
        can query the real file (its size, bytes, ...).
        """
        norm_path = self._normalize_path(path)

        for _ in range(max_depth):
            # Check static files first (they take precedence)
            static_action = self._config.get("static_files", {}).get(norm_path)
            if static_action:
                atype = static_action.get("type")
                if atype == "symlink":
                    link_target = static_action.get("target")
                    if not link_target:
                        return None, None  # Invalid symlink
                    if link_target.startswith("/"):
                        norm_path = self._normalize_path(link_target)
                    else:
                        norm_path = self._normalize_path(os.path.join(os.path.dirname(norm_path), link_target))
                    continue   # Follow the symlink defined in config
                elif atype not in transparent:
                    return norm_path, None  # Found a concrete static file
                # else: in-place action -> fall through to the underlying file

            # Lookup with cache for ratarmountcore
            if norm_path not in self._fileinfo_cache:
                try:
                    self._fileinfo_cache[norm_path] = self._fs.lookup(norm_path)
                except Exception:
                    self._fileinfo_cache[norm_path] = None

            fileInfo = self._fileinfo_cache[norm_path]

            if fileInfo is None:
                # Neither knows this path, but a directory on the way to it
                # may be a symlink (/var -> /tmp/var).
                norm_path = self._follow_dir_symlink(norm_path)
                if norm_path is None:
                    return None, None
                continue

            # If the file is a ratarmountcore symlink, resolve the target
            if stat.S_ISLNK(fileInfo.mode) and fileInfo.linkname:
                link_target = fileInfo.linkname
                if link_target.startswith("/"):
                    norm_path = self._normalize_path(link_target)
                else:
                    norm_path = self._normalize_path(os.path.join(os.path.dirname(norm_path), link_target))
                continue
            else:
                return norm_path, fileInfo

        return None, None  # Symlink loop detected

    def _follow_dir_symlink(self, norm_path: str) -> Optional[str]:
        """``norm_path`` with the first of its parent directories that is a
        symlink replaced by the link's target; None if there is none."""
        parts = norm_path.strip("/").split("/")
        for i in range(1, len(parts)):
            parent = "/" + "/".join(parts[:i])
            action = self._config.get("static_files", {}).get(parent)
            if action:
                target = action.get("target") if action.get("type") == "symlink" else None
            else:
                try:
                    info = self._fs.lookup(parent)
                except Exception:
                    info = None
                target = info.linkname if info is not None and stat.S_ISLNK(info.mode) else None
            if target:
                return self._normalize_path(os.path.join(os.path.dirname(parent), target, *parts[i:]))
        return None

    def exists(self, path: str) -> bool:
        norm_path = self._normalize_path(path)
        if norm_path in self._exists_cache:
            return self._exists_cache[norm_path]

        resolved_path, _ = self._resolve_path(path)
        exists = resolved_path is not None
        self._exists_cache[norm_path] = exists
        return exists

    def get_size(self, path: str, transparent: frozenset = frozenset()) -> Optional[int]:
        """
        Returns the size of the file in bytes without opening it.

        ``transparent`` (see :meth:`_resolve_path`) lets in-place action types
        such as ``binary_patch`` resolve to the underlying file's size instead
        of the action's (0-byte) placeholder.
        """
        resolved_path, fileInfo = self._resolve_path(path, transparent=transparent)
        if not resolved_path:
            return None

        # Check static_files first, unless this path is only an in-place
        # (transparent) action, in which case use the underlying file below.
        action = self._config.get("static_files", {}).get(resolved_path)
        if action is not None and action.get("type") not in transparent:
            if action.get("type") == "inline_file":
                contents = action.get("contents", b"")
                if isinstance(contents, str):
                    contents = contents.encode()
                return len(contents)
            elif action.get("type") == "host_file":
                host_path = self._host_path(action)
                try:
                    return os.path.getsize(host_path)
                except Exception:
                    return None
            return 0

        # Use the resolved FileInfo
        if fileInfo is not None:
            return fileInfo.size
        return None

    def open(self, path: str) -> Optional[IO[bytes]]:
        resolved_path, fileInfo = self._resolve_path(path)
        if not resolved_path:
            return None

        # Check static_files first
        if resolved_path in self._config.get("static_files", {}):
            action = self._config["static_files"][resolved_path]
            if action.get("type") == "inline_file":
                contents = action.get("contents", b"")
                if isinstance(contents, str):
                    contents = contents.encode()
                return io.BytesIO(contents)
            elif action.get("type") == "host_file":
                host_path = self._host_path(action)
                try:
                    return open(host_path, "rb")
                except Exception:
                    return None
            # For other types, not supported for open
            return None
        if fileInfo is not None:
            try:
                return self._fs.open(fileInfo, buffering=0)
            except Exception:
                return None
        return None

    def read(self, path: str, size: int, offset: int = 0) -> Optional[bytes]:
        resolved_path, fileInfo = self._resolve_path(path)
        if not resolved_path:
            return None
        # Check static_files first
        if resolved_path in self._config.get("static_files", {}):
            action = self._config["static_files"][resolved_path]
            if action.get("type") == "inline_file":
                contents = action.get("contents", b"")
                if isinstance(contents, str):
                    contents = contents.encode()
                return contents[offset:offset+size]
            elif action.get("type") == "host_file":
                host_path = self._host_path(action)
                try:
                    with open(host_path, "rb") as f:
                        f.seek(offset)
                        return f.read(size)
                except Exception:
                    return None
            return None
        if fileInfo is not None:
            # The archive reader doesn't stop at the end of the file: what
            # follows is padding, then the next file.
            size = min(size, fileInfo.size - offset)
            if size <= 0:
                return b""
            try:
                return self._fs.read(fileInfo, size, offset)
            except Exception:
                return None
        return None

    def list_xattr(self, path: str) -> list[str]:
        resolved_path, fileInfo = self._resolve_path(path)
        if not resolved_path or resolved_path in self._config.get("static_files", {}):
            return []
        if fileInfo is not None:
            try:
                return self._fs.list_xattr(fileInfo)
            except Exception:
                return []
        return []

    def get_xattr(self, path: str, key: str) -> Optional[bytes]:
        resolved_path, fileInfo = self._resolve_path(path)
        if not resolved_path or resolved_path in self._config.get("static_files", {}):
            return None
        if fileInfo is not None:
            try:
                return self._fs.get_xattr(fileInfo, key)
            except Exception:
                return None
        return None

    def statfs(self, path: Optional[str] = None) -> Dict[str, Any]:
        """
        Returns a dictionary with keys named like the POSIX statvfs struct.
        For static files, returns default values.
        For ratarmountcore files, delegates to the underlying mount source.
        """
        norm_path = self._normalize_path(path) if path is not None else "/"
        if norm_path in self._config.get("static_files", {}):
            # Return default statfs for static files
            return {"f_bsize": 512, "f_namemax": 255}
        try:
            return self._fs.statfs()
        except Exception:
            return {"f_bsize": 512, "f_namemax": 255}

    def _static_children(self, path: str, target_path: str):
        """(name, action) of the static files under a directory, given by the
        path asked for and by the path it resolves to."""
        prefixes = {p if p.endswith("/") else p + "/"
                    for p in (self._normalize_path(path), target_path)}
        for p, action in self._config.get("static_files", {}).items():
            for prefix in prefixes:
                if p.startswith(prefix) and p != prefix:
                    yield p[len(prefix):].split("/", 1)[0], action

    def list(self, path: str) -> Optional[list[str]]:
        resolved_path, _ = self._resolve_path(path)
        target_path = resolved_path if resolved_path else self._normalize_path(path)
        static_entries = [name for name, _ in self._static_children(path, target_path)]
        # Fallback to ratarmountcore
        try:
            fs_entries = self._fs.list(target_path)
            if isinstance(fs_entries, dict):
                fs_entries = list(fs_entries.keys())
            elif fs_entries is None:
                fs_entries = []
            else:
                fs_entries = list(fs_entries)
        except Exception:
            fs_entries = []
        # Merge and deduplicate
        return sorted(set(static_entries) | set(fs_entries))

    def list_mode(self, path: str) -> Optional[Dict[str, int]]:
        resolved_path, _ = self._resolve_path(path)
        target_path = resolved_path if resolved_path else self._normalize_path(path)
        result: Dict[str, int] = {}
        # Static files
        for name, action in self._static_children(path, target_path):
            # Try to get mode from action, fallback to 0
            result.setdefault(name, action.get("mode", 0))
        # Fallback to ratarmountcore
        try:
            fs_modes = self._fs.list_mode(target_path)
            if isinstance(fs_modes, dict):
                for k, v in fs_modes.items():
                    result[k] = v
        except Exception:
            pass
        return result if result else None

    def uninit(self):
        """
        Cleanly closes the underlying MountSource and forces a disk sync.
        """
        if self._fs:
            fs = self._fs
            self._fs = None
            fs.close()
