#!/usr/bin/env python3
"""Hash EFI/UniXNU/Payloads/kernel.macho inside a boot v0 image's ramdisk FAT.

Used as a CI gate: the image that ships must carry the kernel this run patched.
"""
import hashlib
import os
import re
import struct
import sys
import tempfile
from pathlib import Path


def scripts_dir():
    here = Path(__file__).resolve()
    candidates = [os.environ.get("UNIXNU_SCRIPTS"), Path.cwd() / "UniXNU" / "scripts"]
    candidates += [parent / "UniXNU" / "scripts" for parent in here.parents]
    for candidate in candidates:
        if candidate and (Path(candidate) / "unixnu" / "ramdisk.py").is_file():
            return str(candidate)
    raise SystemExit("cannot find UniXNU/scripts; set UNIXNU_SCRIPTS")


MAGIC_BOOT = b"ANDROID!"
MAGIC_PACKED = b"UNXNFAT1"


def header(data):
    magic, ksize, kaddr, rsize, raddr, ssize, saddr, tags, page, hver = \
        struct.unpack_from("<8s9I", data, 0)
    if magic != MAGIC_BOOT:
        raise SystemExit(f"not a boot image: {magic!r}")
    if hver != 0 or ssize:
        raise SystemExit(f"only boot v0 without a second stage is supported (hver={hver})")
    koff = page
    roff = koff + (ksize + page - 1) // page * page
    return data[roff:roff + rsize], page


def fat_file(image, want):
    bps, spc, reserved, nfats = struct.unpack_from("<HBHB", image, 11)
    fatsz = struct.unpack_from("<I", image, 36)[0]
    root_cluster = struct.unpack_from("<I", image, 44)[0]
    cluster_bytes = bps * spc
    fat_off = reserved * bps
    data_off = fat_off + nfats * fatsz * bps
    view = memoryview(image)

    def next_cluster(cluster):
        return struct.unpack_from("<I", image, fat_off + cluster * 4)[0] & 0x0FFFFFFF

    def chain(start):
        cluster, guard = start, 0
        while 2 <= cluster < 0x0FFFFFF8:
            yield cluster
            cluster = next_cluster(cluster)
            guard += 1
            if guard > 1 << 22:
                raise SystemExit("cluster chain loops")

    def read_chain(start, size=None):
        out = bytearray()
        for cluster in chain(start):
            begin = data_off + (cluster - 2) * cluster_bytes
            out += view[begin:begin + cluster_bytes]
            if size is not None and len(out) >= size:
                break
        return bytes(out[:size]) if size is not None else bytes(out)

    parts = [p for p in want.split("/") if p]
    directory, cluster = [], root_cluster
    for index, part in enumerate(parts):
        blob = read_chain(cluster)
        entry = None
        lfn = []
        for off in range(0, len(blob), 32):
            raw = blob[off:off + 32]
            if len(raw) < 32 or raw[0] == 0:
                break
            if raw[0] == 0xE5:
                lfn = []
                continue
            if raw[11] == 0x0F:
                chunk = raw[1:11] + raw[14:26] + raw[28:32]
                lfn.append((raw[0] & 0x1F, chunk))
                continue
            long_name = "".join(
                chunk.decode("utf-16-le", "ignore").split("\x00")[0]
                for _, chunk in sorted(lfn, key=lambda item: item[0])
            )
            lfn = []
            name = raw[0:11]
            if name[0] == 0x05:
                name = b"\xe5" + name[1:]
            base = name[:8].decode("latin-1").rstrip()
            ext = name[8:].decode("latin-1").rstrip()
            full = f"{base}.{ext}" if ext else base
            if part.upper() in (full.upper(), long_name.upper()):
                entry = raw
                break
        if entry is None:
            raise SystemExit(f"FAT: {part!r} not found under {'/'.join(parts[:index])}")
        hi, lo, size = struct.unpack_from("<H", entry, 20)[0], struct.unpack_from("<H", entry, 26)[0], \
            struct.unpack_from("<I", entry, 28)[0]
        if entry[11] & 0x10:
            cluster = (hi << 16) | lo
            continue
        return read_chain((hi << 16) | lo, size)
    raise SystemExit(f"{want} is a directory")


def fat_bytes(path):
    """Return the FAT volume of a boot image, a packed ramdisk, or a raw FAT image."""
    data = Path(path).read_bytes()
    if data[:8] == MAGIC_BOOT:
        packed, _ = header(data)
    elif data[:8] == MAGIC_PACKED:
        packed = data
    else:
        return data
    sys.path.insert(0, scripts_dir())
    from unixnu import ramdisk  # noqa: E402
    with tempfile.TemporaryDirectory() as tmp:
        packed_path = Path(tmp) / "ramdisk.packed"
        fat_path = Path(tmp) / "ramdisk.img"
        packed_path.write_bytes(packed)
        ramdisk.decode(packed_path, fat_path)
        return fat_path.read_bytes()


def expected_digest(value):
    """Accept either a file to hash or a 64-character sha256 digest."""
    path = Path(value)
    if path.is_file():
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        print(f"{value}: sha256 {digest}")
        return digest
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        print(f"expected sha256 {value.lower()}")
        return value.lower()
    raise SystemExit(f"expected is neither a file nor a sha256 digest: {value}")


def main(boot, want, expected=None):
    payload = fat_file(fat_bytes(boot), want)
    digest = hashlib.sha256(payload).hexdigest()
    print(f"{boot}: {want} {len(payload)} B sha256 {digest}")
    if expected:
        want_digest = expected_digest(expected)
        if digest != want_digest:
            raise SystemExit(f"MISMATCH: {boot} does not carry the expected kernel")
        print("MATCH")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
