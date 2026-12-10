# SPDX-FileCopyrightText: 2022-present deepset GmbH <info@deepset.ai>
#
# SPDX-License-Identifier: Apache-2.0

import ctypes
import errno
import json
import os
import stat
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from uuid import uuid4

from haystack import logging

logger = logging.getLogger(__name__)


def _set_macos_acl(destination: int, *, source: int | None = None) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd.restype = libc.acl_init.restype = ctypes.c_void_p
    acl = libc.acl_get_fd(source) if source is not None else None
    if source is None or (not acl and ctypes.get_errno() == errno.ENOENT):
        # An empty ACL also clears entries inherited by the temporary file.
        acl = libc.acl_init(0)
    if not acl:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    try:
        if libc.acl_set_fd(destination, ctypes.c_void_p(acl)) == -1:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    finally:
        libc.acl_free(ctypes.c_void_p(acl))


if sys.platform == "linux":
    import fcntl

    def _check_create_label(target: Path, fd: int) -> None:
        try:
            parent_label = os.getxattr(target.parent, "security.selinux")
        except OSError as error:
            if error.errno in (errno.ENODATA, errno.ENOTSUP):
                return
            raise

        # Check the actual create policy, including the calling thread's fscreate override and named transitions.
        try:
            selinux = ctypes.CDLL("libselinux.so.1", use_errno=True)
        except OSError as error:
            raise OSError(
                f"Cannot verify the SELinux label for {target}. Install the libselinux.so.1 runtime "
                "or pre-create a writable snapshot file with the correct label."
            ) from error
        process = ctypes.c_char_p()
        expected = ctypes.c_char_p()
        try:
            if selinux.getfscreatecon_raw(ctypes.byref(expected)) < 0:
                raise OSError(ctypes.get_errno(), "Cannot read SELinux create context", target)
            if expected.value is None:
                if selinux.getcon_raw(ctypes.byref(process)) < 0:
                    raise OSError(ctypes.get_errno(), "Cannot read SELinux process context", target)
                file_class = selinux.string_to_security_class(b"file")
                if (
                    not file_class
                    or selinux.security_compute_create_name_raw(
                        process, parent_label, file_class, os.fsencode(target.name), ctypes.byref(expected)
                    )
                    < 0
                ):
                    raise OSError(ctypes.get_errno(), "Cannot determine SELinux snapshot label", target)
            if os.getxattr(fd, "security.selinux").rstrip(b"\0") != expected.value:
                raise PermissionError(f"Staging file does not have the SELinux label required for {target}")
        finally:
            selinux.freecon(process)
            selinux.freecon(expected)

    def _copy_linux_inode_attributes(source: int, destination: int) -> None:
        # FS_IOC_{GET,SET}FLAGS encode sizeof(long) but take an int buffer. Some Linux ABIs swap direction bits.
        size = ctypes.sizeof(ctypes.c_long) << 16
        read, write = 0x80000000, 0x40000000
        if os.uname().machine.startswith(("alpha", "mips", "parisc", "ppc", "powerpc", "sparc")):
            read, write = write, read
        # FS_IOC_FS{GET,SET}XATTR use struct fsxattr (five u32 fields and eight bytes of padding).
        fsxattr = bytes(28)
        get_attrs = read | (len(fsxattr) << 16) | 0x581F
        set_attrs = write | (len(fsxattr) << 16) | 0x5820
        project = slice(12, 16)
        project_id = fcntl.ioctl(source, get_attrs, fsxattr)[project]
        staged = bytearray(fcntl.ioctl(destination, get_attrs, fsxattr))
        if staged[project] != project_id:
            staged[project] = project_id
            fcntl.ioctl(destination, set_attrs, staged)
            if fcntl.ioctl(destination, get_attrs, fsxattr)[project] != project_id:
                raise OSError("Cannot preserve snapshot project ID")

        get_flags = read | size | 0x6601
        set_flags = write | size | 0x6602
        buffer = bytes(ctypes.sizeof(ctypes.c_int))
        original = fcntl.ioctl(source, get_flags, buffer)
        if fcntl.ioctl(destination, get_flags, buffer) != original:
            fcntl.ioctl(destination, set_flags, original)
            if fcntl.ioctl(destination, get_flags, buffer) != original:
                raise OSError("Cannot preserve snapshot inode flags")

    def _copy_linux_xattrs(source: int, destination: int) -> None:
        original = {name: os.getxattr(source, name) for name in os.listxattr(source)}
        staged = {name: os.getxattr(destination, name) for name in os.listxattr(destination)}
        for name in staged.keys() - original.keys():
            os.removexattr(destination, name)
        for name, value in original.items():
            if staged.get(name) != value:
                os.setxattr(destination, name, value)


if sys.platform == "win32":
    import msvcrt
    from ctypes import wintypes

    def _write_windows_snapshot(path: Path, data: dict[str, Any], *, existing: bool) -> None:
        # Update the unnamed stream in one NTFS transaction. The file keeps its security descriptor and named streams.
        ktm = ctypes.WinDLL("ktmw32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        ktm.CreateTransaction.restype = kernel.CreateFileTransactedW.restype = wintypes.HANDLE
        invalid_handle = ctypes.c_void_p(-1).value
        transaction = ktm.CreateTransaction(None, None, 0, 0, 0, 0, None)
        if transaction == invalid_handle:
            raise ctypes.WinError(ctypes.get_last_error())
        transaction_handle = wintypes.HANDLE(transaction)

        def open_transacted(filename: str, flags: int) -> int:
            # GENERIC_WRITE, exclusive access, OPEN_EXISTING or CREATE_NEW.
            disposition = 3 if existing else 1
            handle = kernel.CreateFileTransactedW(
                filename, 0x40000000, 0, None, disposition, 0, None, transaction_handle, None, None
            )
            if handle == invalid_handle:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return msvcrt.open_osfhandle(handle, flags & (os.O_WRONLY | os.O_BINARY))
            except OSError:
                kernel.CloseHandle(wintypes.HANDLE(handle))
                raise

        try:
            with open(path, "w", opener=open_transacted) as snapshot:
                if existing:
                    snapshot.truncate(0)
                json.dump(data, snapshot)
            if not ktm.CommitTransaction(transaction_handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            # Closing the last handle rolls back a transaction that has not committed.
            kernel.CloseHandle(transaction_handle)


def _prepare_replacement(target: Path, original: os.stat_result, temporary_path: Path, destination: int) -> None:
    # Require the same write access as an in-place save, without truncating the snapshot.
    source = os.open(target, os.O_WRONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not os.path.samestat(original, os.fstat(source)):
            raise OSError(f"Snapshot destination changed during save: {target}")
        if sys.platform in ("darwin", "linux"):
            staged = os.fstat(destination)
            if (staged.st_uid, staged.st_gid) != (original.st_uid, original.st_gid):
                os.fchown(destination, original.st_uid, original.st_gid)
            os.fchmod(destination, stat.S_IMODE(original.st_mode))
            if sys.platform == "darwin":
                if original.st_flags & stat.UF_COMPRESSED:
                    raise OSError(f"Cannot transfer compression metadata to new snapshot contents: {target}")
                # COPYFILE_XATTR copies extended attributes without copying the old data fork.
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.fcopyfile(source, destination, None, 1 << 2) != 0:
                    error = ctypes.get_errno()
                    raise OSError(error, os.strerror(error), target)
                os.chflags(temporary_path, original.st_flags)
                _set_macos_acl(destination, source=source)
            else:
                _copy_linux_inode_attributes(source, destination)
                _copy_linux_xattrs(source, destination)
        else:
            raise OSError(f"Cannot preserve snapshot access controls on {sys.platform}")
    finally:
        os.close(source)


def _snapshot_target(path: str) -> tuple[Path, os.stat_result | None]:
    if os.path.basename(path) in ("", ".", ".."):
        raise IsADirectoryError(f"Expected a snapshot file path, got {path!r}")
    try:
        original = os.stat(path)
    except FileNotFoundError:
        # readlink preserves '..' and trailing separators in a dangling link's target.
        while os.path.islink(path):
            path = os.path.join(os.path.dirname(path), os.readlink(path))
        if os.path.basename(path) in ("", ".", ".."):
            raise IsADirectoryError(f"Expected a snapshot file path, got {path!r}")
        os.stat(os.path.dirname(path) or ".")
        original = None
    target = Path(path).resolve()
    if original is not None and not stat.S_ISREG(original.st_mode):
        raise OSError(f"Snapshot destination is not a regular file: {target}")
    return target, original


def _write_snapshot(path: str, data: dict[str, Any]) -> None:
    target, original = _snapshot_target(path)
    if sys.platform == "win32":
        _write_windows_snapshot(target, data, existing=original is not None)
        return
    # A new file must inherit access controls directly from its destination directory.
    directory = TemporaryDirectory(dir=target.parent) if original is not None else None
    parent = Path(directory.name) if directory is not None else target.parent
    temporary_path = parent / f".haystack-{uuid4().hex}.tmp"
    created = False
    try:
        if directory is not None and sys.platform == "darwin":
            # Mode 0700 alone does not revoke inherited macOS ACL grants.
            directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                _set_macos_acl(directory_fd)
            finally:
                os.close(directory_fd)
        with temporary_path.open("x") as snapshot:
            created = True
            if original is not None:
                _prepare_replacement(target, original, temporary_path, snapshot.fileno())
            elif sys.platform == "linux":
                _check_create_label(target, snapshot.fileno())
            elif sys.platform == "darwin":
                # Check _DELETE_OK before placing any snapshot data under the staging name.
                libc = ctypes.CDLL(None, use_errno=True)
                if libc.access(os.fsencode(temporary_path), 1 << 12) != 0:
                    error = ctypes.get_errno()
                    raise OSError(error, os.strerror(error), temporary_path)
            json.dump(data, snapshot)

        if original is None:
            # Publish only if the path is still unused. A racing creator may have different access controls.
            if sys.platform == "darwin":
                # RENAME_EXCL publishes without a second link or an overwrite.
                if libc.renamex_np(os.fsencode(temporary_path), os.fsencode(target), 4) != 0:
                    error = ctypes.get_errno()
                    raise OSError(error, os.strerror(error), target)
                created = False
            else:
                os.link(temporary_path, target)
            return
        current = target.stat()
        if not os.path.samestat(original, current) or original.st_ctime_ns != current.st_ctime_ns:
            raise OSError(f"Snapshot destination changed during save: {target}")
        temporary_path.replace(target)
    finally:
        try:
            if directory is not None:
                directory.cleanup()
            elif created:
                temporary_path.unlink(missing_ok=True)
        except OSError as error:
            logger.warning("Could not remove snapshot staging path {path}: {error}", path=temporary_path, error=error)
