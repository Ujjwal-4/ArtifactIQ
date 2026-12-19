"""Read offline EVTX files or explicitly selected live Windows channels."""
import ctypes as ct
import os
from contextlib import contextmanager
from ctypes import wintypes as wt

from .fsimage import Cancelled


LOGIN_QUERY = "*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4648)]]"


def export_events(channel, destination, query="*", *, offline=False):
    """Export a channel or an offline EVTX with the caller's Windows permissions."""
    api = ct.WinDLL("wevtapi", use_last_error=True)
    export = api.EvtExportLog
    export.argtypes = (wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD)
    export.restype = wt.BOOL
    # EvtExportLogFilePath (2) or EvtExportLogChannelPath (1), never overwrite.
    if not export(None, str(channel), query, str(destination.resolve()), 2 if offline else 1):
        raise ct.WinError(ct.get_last_error())


@contextmanager
def native_events(path, cancel, *, live=False, xpath="*", reverse=False):
    """Count via log metadata and render batches using Windows Event Log."""
    api = ct.WinDLL("wevtapi", use_last_error=True)
    handle, dword = wt.HANDLE, wt.DWORD
    def bind(name, result, *args):
        fn = getattr(api, name)
        fn.restype, fn.argtypes = result, args
        return fn

    close = bind("EvtClose", wt.BOOL, handle)
    open_log = bind("EvtOpenLog", handle, handle, wt.LPCWSTR, dword)
    info = bind("EvtGetLogInfo", wt.BOOL, handle, dword, dword, ct.c_void_p, ct.POINTER(dword))
    query = bind("EvtQuery", handle, handle, wt.LPCWSTR, wt.LPCWSTR, dword)
    advance = bind("EvtNext", wt.BOOL, handle, dword, ct.POINTER(handle), dword, dword, ct.POINTER(dword))
    render = bind("EvtRender", wt.BOOL, handle, handle, dword, dword, ct.c_void_p,
                  ct.POINTER(dword), ct.POINTER(dword))
    log = open_log(None, str(path), 1 if live else 2)
    if not log:
        raise ct.WinError(ct.get_last_error())
    try:
        variant = (ct.c_uint64 * 2)()
        used = dword()
        if not info(log, 5, ct.sizeof(variant), variant, ct.byref(used)):  # EvtLogNumberOfLogRecords
            raise ct.WinError(ct.get_last_error())
        count = variant[0]
    finally:
        close(log)

    def records():
        batch = (handle * 64)()
        returned, props = dword(), dword()
        buf = ct.create_unicode_buffer(8192)
        while True:
            if cancel():
                raise Cancelled()
            if not advance(result, len(batch), batch, 5000, 0, ct.byref(returned)):
                error = ct.get_last_error()
                if error == 259:  # ERROR_NO_MORE_ITEMS
                    return
                raise ct.WinError(error)
            try:
                for i in range(returned.value):
                    while not render(None, batch[i], 1, ct.sizeof(buf), buf, ct.byref(used), ct.byref(props)):
                        error = ct.get_last_error()
                        if error != 122 or used.value <= ct.sizeof(buf):  # ERROR_INSUFFICIENT_BUFFER
                            raise ct.WinError(error)
                        buf = ct.create_unicode_buffer(used.value // ct.sizeof(ct.c_wchar) + 1)
                    yield buf.value
            finally:
                for i in range(returned.value):
                    close(batch[i])

    flags = (1 if live else 2) | (0x200 if reverse else 0x100)
    result = query(None, str(path), xpath, flags)
    if not result:
        raise ct.WinError(ct.get_last_error())
    stream = records()
    try:
        yield count, stream
    finally:
        stream.close()
        close(result)


@contextmanager
def portable_events(path, cancel):
    import Evtx.Evtx as Evtx
    with Evtx.Evtx(str(path)) as log:
        # Walk record headers only. Record IDs can have gaps or wrap.
        count = 0
        for _ in log.records():
            if cancel():
                raise Cancelled()
            count += 1
        yield count, (record.xml() for record in log.records())


def readers():
    return (native_events, portable_events) if os.name == "nt" else (portable_events,)
