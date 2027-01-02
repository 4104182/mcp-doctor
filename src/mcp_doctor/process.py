"""Child-process lifecycle management and cross-platform orphan cleanup for MCP probes."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import threading
from collections import deque
from ctypes import wintypes
from typing import IO, Any

from mcp_doctor.limits import _ProbeResourceState


def _close_stream(stream: IO[bytes] | None) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except (OSError, ValueError):
        pass


if os.name == "nt":
    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]


def _win32_assign_job(proc: subprocess.Popen[bytes]) -> int | None:
    """Create and assign a Win32 Job Object so descendants can be terminated atomically."""
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        proc_handle = int(getattr(proc, "_handle", 0))
        if proc_handle and kernel32.AssignProcessToJobObject(job, proc_handle):
            return int(job)
        kernel32.CloseHandle(job)
    except (AttributeError, OSError, ValueError):
        pass
    return None


def _win32_close_job(job_handle: int | None, *, terminate: bool = False) -> None:
    if os.name != "nt" or not job_handle:
        return
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        if terminate:
            kernel32.TerminateJobObject(job_handle, 1)
        kernel32.CloseHandle(job_handle)
    except (AttributeError, OSError):
        pass


def _win32_kill_process_tree(root_pid: int) -> None:
    """Walk Windows Toolhelp32 process snapshot and terminate descendants bottom-up."""
    if os.name != "nt" or root_pid <= 0:
        return
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    children_map: dict[int, list[int]] = {}
    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    invalid_handle = ctypes.c_void_p(-1).value
    if snap and snap != invalid_handle:
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                children_map.setdefault(int(entry.th32ParentProcessID), []).append(
                    int(entry.th32ProcessID)
                )
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)

    order: list[int] = []
    seen: set[int] = set()
    q: deque[int] = deque([root_pid])
    while q:
        pid = q.popleft()
        if pid in seen:
            continue
        seen.add(pid)
        order.append(pid)
        for child_pid in children_map.get(pid, ()):
            if child_pid not in seen:
                q.append(child_pid)

    for pid in reversed(order):
        handle = kernel32.OpenProcess(0x0001, False, pid)
        if handle:
            try:
                kernel32.TerminateProcess(handle, 1)
            finally:
                kernel32.CloseHandle(handle)


def _kill_process_tree(proc: subprocess.Popen[bytes], *, force: bool = False) -> None:
    """Terminate the spawned server and any descendant processes across Windows and POSIX."""
    job_handle = getattr(proc, "_mcp_doctor_job", None)
    if os.name == "nt":
        _win32_kill_process_tree(proc.pid)
        _win32_close_job(job_handle, terminate=True)
        if hasattr(proc, "_mcp_doctor_job"):
            proc._mcp_doctor_job = None  # type: ignore[attr-defined]
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
        return

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        if proc.poll() is None:
            try:
                proc.kill() if force else proc.terminate()
            except OSError:
                pass
    try:
        proc.wait(timeout=0.25 if not force else 0.5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass


def _cleanup_process(
    proc: subprocess.Popen[bytes],
    stdout_thread: threading.Thread,
    stderr_thread: threading.Thread,
    state: _ProbeResourceState,
    *,
    grace_seconds: float = 0.25,
    force: bool = False,
) -> None:
    state.stop_event.set()
    try:
        _close_stream(proc.stdin)
        if proc.poll() is None:
            if not force and grace_seconds > 0:
                try:
                    proc.wait(timeout=grace_seconds)
                except subprocess.TimeoutExpired:
                    _kill_process_tree(proc, force=False)
            else:
                _kill_process_tree(proc, force=force)
        else:
            try:
                proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
    finally:
        job_handle = getattr(proc, "_mcp_doctor_job", None)
        if job_handle is not None:
            _win32_close_job(job_handle, terminate=False)
            proc._mcp_doctor_job = None  # type: ignore[attr-defined]
        _close_stream(proc.stdin)
        _close_stream(proc.stdout)
        _close_stream(proc.stderr)
        stdout_thread.join(timeout=0.5)
        stderr_thread.join(timeout=0.5)


def _spawn_stdio_process(cmd: list[str], env: dict[str, str]) -> subprocess.Popen[bytes]:
    kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": False,
        "env": env,
        "bufsize": 0,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    job = _win32_assign_job(proc)
    if job is not None:
        proc._mcp_doctor_job = job  # type: ignore[attr-defined]
    return proc
