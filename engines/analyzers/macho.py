"""
Mach-O-Programme (macOS): Architektur, Load Commands, Dylibs, Rpaths,
Code-Signatur und ausführbarer Stack. Der Parser ist defensiv und liest nur
Kopfdaten; nichts wird geladen oder ausgeführt.
"""
import re
import struct
from pathlib import Path

from .base import finding

MH_MAGIC = 0xfeedface
MH_CIGAM = 0xcefaedfe
MH_MAGIC_64 = 0xfeedfacf
MH_CIGAM_64 = 0xcffaedfe
FAT_MAGIC = 0xcafebabe
FAT_CIGAM = 0xbebafeca
FAT_MAGIC_64 = 0xcafebabf
FAT_CIGAM_64 = 0xbfbafeca

LC_SEGMENT = 0x1
LC_LOAD_DYLIB = 0xc
LC_ID_DYLIB = 0xd
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1d
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_RPATH = 0x8000001c
LC_REEXPORT_DYLIB = 0x8000001f
LC_LOAD_UPWARD_DYLIB = 0x80000023
DYLIB_CMDS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB}
MH_ALLOW_STACK_EXECUTION = 0x20000

ARCH = {
    7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000c: "arm64",
    18: "ppc", 0x01000012: "ppc64",
}
FILETYPE = {
    1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload",
    6: "dylib", 7: "dylinker", 8: "bundle", 9: "dylib_stub", 10: "dsym", 11: "kext_bundle",
}
URL_RE = re.compile(rb"https?://[\x21-\x7e]{4,300}", re.I)


def _name(raw):
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")[:500]


def _arch_name(cputype, subtype):
    base = ARCH.get(cputype & 0xffffffff, f"cpu-{cputype & 0xffffffff:x}")
    sub = subtype & 0x00ffffff
    return f"{base}/{sub}" if sub else base


def _parse_thin(data, offset=0):
    """Liest einen Thin-Slice. → dict; wirft ValueError bei kaputtem Kopf."""
    if offset + 4 > len(data):
        raise ValueError("Kopf abgeschnitten")
    magic_le = struct.unpack_from("<I", data, offset)[0]
    magic_be = struct.unpack_from(">I", data, offset)[0]
    if magic_le in (MH_MAGIC, MH_MAGIC_64):
        endian = "<"
        magic = magic_le
    elif magic_be in (MH_MAGIC, MH_MAGIC_64):
        endian = ">"
        magic = magic_be
    else:
        raise ValueError(f"kein Mach-O-Magic (0x{magic_le:08x})")
    is64 = magic == MH_MAGIC_64
    hdr = 32 if is64 else 28
    if offset + hdr > len(data):
        raise ValueError("Header abgeschnitten")
    fmt = endian + ("IiiIIIII" if is64 else "IiiIIII")
    vals = struct.unpack_from(fmt, data, offset)
    _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = vals[:7]
    d = {
        "arch": _arch_name(cputype, cpusubtype),
        "cputype": cputype & 0xffffffff, "filetype": FILETYPE.get(filetype, f"type-{filetype}"),
        "flags": flags, "signed": False, "exec_stack": bool(flags & MH_ALLOW_STACK_EXECUTION),
        "dylibs": [], "rpaths": [], "segments": [], "load_commands": 0, "error": None,
    }
    pos = offset + hdr
    end = min(len(data), pos + max(0, min(sizeofcmds, 8 << 20)))
    for _ in range(min(max(0, ncmds), 4096)):
        if pos + 8 > end:
            d["error"] = "Load Commands abgeschnitten"
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            d["error"] = f"ungültige cmdsize {cmdsize}"
            break
        d["load_commands"] += 1
        if cmd == LC_CODE_SIGNATURE:
            d["signed"] = True
        elif cmd == LC_RPATH:
            if cmdsize >= 12:
                off = struct.unpack_from(endian + "I", data, pos + 8)[0]
                if 0 < off < cmdsize:
                    d["rpaths"].append(_name(data[pos + off:pos + cmdsize]))
        elif cmd in DYLIB_CMDS:
            if cmdsize >= 12:
                off = struct.unpack_from(endian + "I", data, pos + 8)[0]
                if 0 < off < cmdsize:
                    d["dylibs"].append(_name(data[pos + off:pos + cmdsize]))
        elif cmd in (LC_SEGMENT, LC_SEGMENT_64):
            if cmdsize >= 24:
                d["segments"].append(_name(data[pos + 8:pos + 24]))
        pos += cmdsize
    d["dylibs"] = d["dylibs"][:100]
    d["rpaths"] = d["rpaths"][:50]
    d["segments"] = d["segments"][:50]
    return d


def _parse_fat(data):
    """Liest Fat-Header und jeden Slice-Kopf. → (slices, error)"""
    if len(data) < 8:
        raise ValueError("Fat-Header abgeschnitten")
    magic = struct.unpack_from(">I", data, 0)[0]
    is64 = magic == FAT_MAGIC_64
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        raise ValueError("kein Fat-Magic")
    n = min(struct.unpack_from(">I", data, 4)[0], 16)
    pos = 8
    slices = []
    for _ in range(n):
        if is64:
            if pos + 32 > len(data):
                break
            cputype, subtype, off, size, align, _res = struct.unpack_from(">IIQQII", data, pos)
            pos += 32
        else:
            if pos + 20 > len(data):
                break
            cputype, subtype, off, size, align = struct.unpack_from(">IIIII", data, pos)
            pos += 20
        try:
            sl = _parse_thin(data, off) if off + 32 <= len(data) else {"arch": _arch_name(cputype, subtype),
                                                                       "error": "Slice außerhalb des gelesenen Bereichs"}
        except ValueError as e:
            sl = {"arch": _arch_name(cputype, subtype), "error": str(e)}
        sl["offset"] = off
        sl["size"] = size
        slices.append(sl)
    return slices, None


def _dylib_risk(path):
    low = path.lower()
    if low.startswith(("/tmp/", "/private/tmp/", "/var/tmp/", "/users/shared/")):
        return "CRIT"
    if ".." in low and low.startswith(("@rpath", "@loader_path", "@executable_path")):
        return "CRIT"
    if low.startswith(("/usr/lib/", "/system/", "/library/", "@rpath/", "@loader_path/", "@executable_path/")):
        return None
    return "WARN"


class MachOAnalyzer:
    name = "macho"

    def applies(self, ctx):
        return ctx.subtype in ("macho", "macho_fat")

    def run(self, ctx):
        path = Path(ctx.path)
        d = {"arch": "", "filetype": "", "flags": 0, "dylibs": [], "rpaths": [],
             "segments": [], "signed": False, "exec_stack": False, "fat": False,
             "fat_slices": [], "urls": [], "error": None}
        findings = []
        try:
            size = path.stat().st_size
            with open(path, "rb") as f:
                data = f.read(min(size, 32 << 20))
            if len(data) < 8:
                raise ValueError("Datei zu kurz")
            magic = struct.unpack_from(">I", data, 0)[0]
            if magic in (FAT_MAGIC, FAT_MAGIC_64):
                slices, _ = _parse_fat(data)
                d["fat"] = True
                d["fat_slices"] = [{k: s.get(k) for k in ("arch", "offset", "size", "signed", "error")}
                                   for s in slices]
                thin = [s for s in slices if not s.get("error")]
                d["arch"] = ", ".join(s.get("arch", "?") for s in thin or slices)[:200]
                d["filetype"] = ", ".join(sorted({s.get("filetype", "") for s in thin if s.get("filetype")}))
                d["signed"] = bool(thin) and all(s.get("signed") for s in thin)
                d["exec_stack"] = any(s.get("exec_stack") for s in thin)
                for s in thin:
                    d["dylibs"] += s.get("dylibs") or []
                    d["rpaths"] += s.get("rpaths") or []
                    d["segments"] += s.get("segments") or []
                errors = [s.get("error") for s in slices if s.get("error")]
                if errors:
                    d["error"] = "; ".join(str(e) for e in errors)[:300]
            else:
                thin = _parse_thin(data, 0)
                for k in ("arch", "filetype", "flags", "dylibs", "rpaths", "segments",
                          "signed", "exec_stack", "error"):
                    d[k] = thin[k]
            d["dylibs"] = sorted(set(d["dylibs"]))[:100]
            d["rpaths"] = sorted(set(d["rpaths"]))[:50]
            d["segments"] = sorted(set(d["segments"]))[:50]
            urls = []
            for m in URL_RE.findall(data[:2 << 20]):
                u = m.decode("utf-8", "replace").rstrip(".,;:)]}")
                if u not in urls:
                    urls.append(u)
                if len(urls) >= 20:
                    break
            d["urls"] = urls
        except Exception as e:
            d["error"] = f"{type(e).__name__}: {e}"[:300]
            findings.append(finding("macho_parse_error", "Mach-O nicht lesbar: " + str(e)[:160], "INFO"))
            return {"data": d, "findings": findings}

        if d.get("fat"):
            findings.append(finding("macho_fat", f"Universal-Binary mit {len(d['fat_slices'])} Slice(s)", "INFO"))
        if not d["signed"]:
            findings.append(finding("macho_unsigned", "Keine Code-Signatur (LC_CODE_SIGNATURE) gefunden", "WARN"))
        if d["exec_stack"]:
            findings.append(finding("macho_exec_stack", "MH_ALLOW_STACK_EXECUTION ist gesetzt: Stack ist ausführbar", "WARN"))
        crit = [p for p in d["dylibs"] if _dylib_risk(p) == "CRIT"]
        warn = [p for p in d["dylibs"] if _dylib_risk(p) == "WARN"]
        if crit:
            findings.append(finding("macho_suspicious_dylib",
                                    "Dylib aus verdächtigem Pfad: " + ", ".join(crit[:4])[:170], "CRIT"))
        if warn:
            findings.append(finding("macho_suspicious_dylib",
                                    "Ungewöhnlicher Dylib-Pfad: " + ", ".join(warn[:4])[:170], "WARN"))
        if d["urls"]:
            findings.append(finding("macho_url", f"{len(d['urls'])} URL(s), z. B. {d['urls'][0][:150]}", "INFO"))
        if d["error"] and not any(f["code"] == "macho_parse_error" for f in findings):
            findings.append(finding("macho_parse_error", "Teilweise gelesen: " + d["error"][:170], "INFO"))
        return {"data": d, "findings": findings}
