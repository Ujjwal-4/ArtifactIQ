"""Isolated offline Volatility helper. Only page numbers and process metadata leave this worker."""
import json
import mmap
from pathlib import Path
import struct
import sys
from collections import defaultdict


def resident_pages(image, dtb, wanted):
    """Walk present lower-half Windows x64 tables, including large pages."""
    budget = 65536

    def walk(address, level, base):
        nonlocal budget
        if not address or address + 4096 > len(image):
            return
        budget -= 1
        if budget < 0:
            raise ValueError("Page table walk limit reached")
        for index, entry in enumerate(struct.unpack_from("<512Q", image, address)):
            if level == 4 and index >= 256:
                break
            if not entry & 1:
                continue
            shift = 12 + 9 * (level - 1)
            virtual = base + (index << shift)
            physical = entry & 0xFFFFFFFFFF000
            if level == 1:
                if physical >> 12 in wanted:
                    yield physical >> 12, virtual
            elif level in (2, 3) and entry & 128:
                first = (physical >> shift) << (shift - 12)
                for frame in wanted:
                    if first <= frame < first + (1 << (shift - 12)):
                        yield frame, virtual + ((frame - first) << 12)
            else:
                yield from walk(physical, level - 1, virtual)

    yield from walk(dtb & 0xFFFFFFFFFF000, 4, 0)


def resolve(path, symbols_dir, frames):
    from volatility3 import framework, symbols
    from volatility3.framework import automagic, constants, contexts, plugins
    import volatility3.plugins
    constants.OFFLINE = True
    constants.CACHE_PATH = str(Path.cwd())
    if symbols_dir:
        symbols.__path__.insert(0, symbols_dir)
    framework.import_files(volatility3.plugins, True)
    from volatility3.plugins.windows import pslist
    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = path.as_uri()
    auto = automagic.choose_automagic(automagic.available(ctx), pslist.PsList)
    plugin = plugins.construct_plugin(ctx, auto, pslist.PsList, "plugins", None, None)
    kernel = plugin.config["kernel"]
    layer = ctx.layers[ctx.modules[kernel].layer_name]
    from volatility3.framework.layers.physical import FileLayer
    if layer.metadata.get("architecture") != "Intel64" or not isinstance(
            ctx.layers[layer.config["memory_layer"]], FileLayer):
        raise ValueError("Expected a flat x64 capture")
    pages = defaultdict(list)
    checked = failed = 0
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
        for proc in pslist.PsList.list_processes(context=ctx, kernel_module_name=kernel):
            try:
                pid = int(proc.UniqueProcessId)
                name = proc.ImageFileName.cast("string", max_length=16, errors="replace")
                address_space = None
                for frame, virtual in resident_pages(image, int(proc.Pcb.DirectoryTableBase), frames):
                    if len(pages[frame]) >= 9:
                        continue
                    if address_space is None:
                        address_space = ctx.layers[proc.add_process_layer()]
                    if next(address_space.mapping(virtual, 1))[2] != frame * 4096:
                        failed += 1
                        continue
                    try:
                        path_name = str(proc.get_peb().ProcessParameters.ImagePathName.get_string())[:1024]
                    except Exception:
                        path_name = ""
                    pages[frame].append(dict(pid=pid, name=name, virtual=virtual, path=path_name,
                                             object_address=int(proc.vol.offset)))
                checked += 1
            except Exception:
                failed += 1
    return dict(pages=pages, checked=checked, failed=failed)


if __name__ == "__main__":
    result = resolve(Path(sys.argv[1]), sys.argv[2], set(json.loads(Path("frames.json").read_text())))
    print(json.dumps(result))
