"""Bounded read-only metadata extraction. No packet contents or process memory exported."""
import struct
import zlib
from collections import Counter

MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
         b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


def read_at(stream, offset, length, size):
    if offset < 0 or length < 0 or offset + length > size or length > 65536:
        raise ValueError("range outside image or read limit")
    stream.seek(offset)
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("short read")
    return data


def capture(stream, size):
    header = read_at(stream, 0, 24, size)
    order = MAGIC[header[:4]]
    major, minor, _, _, snap, link = struct.unpack_from(order + "HHiiII", header, 4)
    if (major, minor) != (2, 4) or not snap:
        raise ValueError("unsupported PCAP header")
    counts = Counter()
    pos, packets, octets = 24, 0, 0
    start = end = None
    status = "complete"
    while pos < size:
        if packets >= 50000 or pos >= 64 * 1024**2:
            status = "scan limit"
            break
        if size - pos < 16:
            status = "short packet header"
            break
        sec, _, cap, original = struct.unpack(order + "IIII", read_at(stream, pos, 16, size))
        if cap > min(snap, original, size - pos - 16):
            status = "invalid or incomplete packet"
            break
        data = read_at(stream, pos + 16, min(64, cap), size)
        proto = "other"
        if link == 1 and len(data) >= 14:
            tag, ip = data[12:14], 14
            if tag in (b"\x81\x00", b"\x88\xa8") and len(data) >= 18:
                tag, ip = data[16:18], 18
            if tag == b"\x08\x00" and len(data) >= ip+20 and data[ip] >> 4 == 4:
                proto = "IPv4 / " + {1: "ICMP", 6: "TCP", 17: "UDP"}.get(data[ip+9], "other")
            elif tag == b"\x86\xdd" and len(data) >= ip+40 and data[ip] >> 4 == 6:
                proto = "IPv6"
            elif tag == b"\x08\x06":
                proto = "ARP"
        counts[proto] += 1
        start = min(start, sec) if start is not None else sec
        end = max(end, sec) if end is not None else sec
        pos += 16 + cap
        packets += 1
        octets += cap
    return dict(format="PCAP", packets=packets, captured_bytes=octets, link_type=link,
                protocols=dict(counts), first_epoch_s=start, last_epoch_s=end, coverage=status)


def minidump(stream, size):
    head = read_at(stream, 0, 32, size)
    version, n, offset, _, ts, flags = struct.unpack_from("<IIIIIQ", head, 4)
    if version & 65535 != 0xa793 or n > 1024 or offset + n*12 > size:
        raise ValueError("invalid or oversized minidump directory")
    entries = read_at(stream, offset, n*12, size)
    kinds = {3: "threads", 4: "modules", 5: "memory ranges", 6: "exception",
             7: "system info", 9: "memory64", 12: "handles", 14: "unloaded modules",
             16: "memory info", 17: "thread info"}
    inventory = []
    for typ, length, ptr in struct.iter_unpack("<III", entries):
        if ptr + length > size:
            raise ValueError("stream outside dump")
        item = dict(kind=kinds.get(typ, str(typ)), bytes=length, offset=ptr)
        if typ in (3, 4, 5) and length >= 4:
            count = int.from_bytes(read_at(stream, ptr, 4, size), "little")
            if count * {3: 48, 4: 108, 5: 16}[typ] + 4 > length:
                raise ValueError("stream count exceeds declared length")
            item["entries"] = count
        inventory.append(item)
    return dict(format="Windows minidump", created_epoch_s=ts, flags=hex(flags),
                streams=inventory, coverage="stream directory only")


def volume(stream, size):
    sector = read_at(stream, 0, 512, size)
    if sector[510:] != b"\x55\xaa":
        raise ValueError("missing boot signature")
    if sector[54:62] in (b"FAT12   ", b"FAT16   "):
        bps, spc, reserved, fats, roots = struct.unpack_from("<HBHBH", sector, 11)
        fatlen = int.from_bytes(sector[22:24], "little")
        if (bps not in (512, 1024, 2048, 4096) or not roots or not reserved or
                fats not in (1, 2) or not fatlen or not spc or spc & (spc-1)):
            raise ValueError("invalid FAT geometry")
        offset = (reserved + fats * fatlen) * bps
        data = read_at(stream, offset, min(roots, 2048)*32, size)
        deleted = []
        scanned = 0
        for i in range(0, len(data), 32):
            if data[i] == 0:
                break
            scanned += 1
            if data[i] != 0xe5 or data[i+11] & 0x18:
                continue
            cluster, length = struct.unpack_from("<HI", data, i+26)
            deleted.append(dict(offset=offset+i, first_cluster=cluster, declared_bytes=length))
        return dict(format=sector[54:62].decode().strip(), root_entries_checked=scanned,
                    deleted_candidates=len(deleted), candidates=deleted[:100],
                    coverage="fixed root directory only, up to 2048 entries, no content recovery")
    if sector[3:11] in (b"NTFS    ", b"EXFAT   "):
        return dict(format=sector[3:11].decode().strip(), coverage="boot signature only")
    partitions = []
    for i in range(446, 510, 16):
        kind = sector[i+4]
        if kind:
            lba, count = struct.unpack_from("<II", sector, i+8)
            partitions.append(dict(type=hex(kind), first_lba=lba, sectors=count))
    if not partitions:
        raise ValueError("no partition entries")
    if any(p["type"] == "0xee" for p in partitions):
        for unit in (512, 4096):
            if size < 2*unit:
                continue
            h = bytearray(read_at(stream, unit, unit, size))
            if h[:8] != b"EFI PART":
                continue
            length, crc = struct.unpack_from("<II", h, 12)
            if not 92 <= length <= unit:
                raise ValueError("invalid GPT header length")
            h[16:20] = bytes(4)
            if zlib.crc32(h[:length]) != crc:
                raise ValueError("GPT header CRC mismatch")
            table, count, stride, expected = struct.unpack_from("<QIII", h, 72)
            if not count or stride < 128 or stride % 128 or count * stride > 65536:
                raise ValueError("unsupported GPT entry layout")
            entries = read_at(stream, table*unit, count*stride, size)
            if zlib.crc32(entries) != expected:
                raise ValueError("GPT partition CRC mismatch")
            parts = []
            for j in range(0, len(entries), stride):
                if entries[j:j+16] == bytes(16):
                    continue
                first, last = struct.unpack_from("<QQ", entries, j+32)
                parts.append(dict(first_lba=first, last_lba=last,
                                  within_image=first <= last < size//unit))
            return dict(format="GPT", sector_bytes=unit, partitions=parts,
                        coverage="primary partition metadata, both CRCs valid")
        raise ValueError("protective MBR without readable primary GPT")
    return dict(format="MBR", partitions=partitions, coverage="four primary slots only")


class ArtifactAnalyzer:
    name = "artifact_inventory"

    def applies(self, ctx):
        return ctx.head[:4] in MAGIC or ctx.head[:4] == b"MDMP" or (
            ctx.p.suffix.lower() in (".img", ".dd", ".raw", ".ima", ".vfd")
            and ctx.head[510:512] == b"\x55\xaa")

    def run(self, ctx):
        magic = ctx.head[:4]
        parse = capture if magic in MAGIC else minidump if magic == b"MDMP" else volume
        try:
            with open(ctx.path, "rb") as stream:
                data = parse(stream, ctx.size)
        except (ValueError, struct.error, OSError) as exc:
            data = {"format": parse.__name__, "coverage": "incomplete", "reason": str(exc)}
        return {"data": data, "findings": []}
