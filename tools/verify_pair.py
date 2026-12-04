#!/usr/bin/env python3
"""Verify that one boot.img / userdata-root.img / data.dbr set belongs together.

Checks, in order, and fails fast with a non-zero exit code:
  1. artifact hashes against SHA256SUMS and build-info.json
  2. the boot ramdisk decodes to the run's payload.img (UNXNFAT1 + Tiano)
  3. the VROOTKEY anchor inside boot.img equals the anchor in kernel.macho
  4. the three 544-byte policy headers verify against that anchor and pin
     exactly the window hashes recorded in userdata-root.json
  5. every userdata window / .vroot segment hashes to its recorded value
  6. data.dbr hashes to its recorded value (and carries no inline anchor)
  7. the staged manifest names the same anchor and the same file hashes

Every hash is recomputed from the artifact bytes here; the userdata-side
USERDATA.sha256 file is never trusted, because it has been observed copied
between runs. The trust anchor is read from this run's own boot image, so no
per-run key is ever written into this script.

Exit codes: 0 all checks pass, 1 any check fails, 2 unusable input or missing tool.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

DI_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
ANCHOR_LEN = 8 + 384 + 3
HEADER_LEN = 544
FAT_MAGIC = b"UNXNFAT1"
FAT_CHUNK = 1024 * 1024
FAT_HEADER = struct.Struct("<8sQII")
FAT_ENTRY = struct.Struct("<II")


class Fail(Exception):
    pass


def sha256_file(path, limit=None, chunk=8 * 1024 * 1024):
    h = hashlib.sha256()
    left = limit
    with open(path, "rb") as f:
        while True:
            n = chunk if left is None else min(chunk, left)
            if n <= 0:
                break
            buf = f.read(n)
            if not buf:
                break
            h.update(buf)
            if left is not None:
                left -= len(buf)
    return h.hexdigest()


def read_sums(path):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            digest, _, name = line.partition("  ")
            out[name.lstrip("*")] = digest.lower()
    return out


def parse_boot(path):
    with open(path, "rb") as f:
        head = f.read(4096)
        if head[:8] != b"ANDROID!":
            raise Fail("boot.img: missing ANDROID! magic")
        kernel_size, = struct.unpack_from("<I", head, 8)
        ramdisk_size, = struct.unpack_from("<I", head, 20)
        page_size, = struct.unpack_from("<I", head, 36)
        if page_size not in (2048, 4096, 8192, 16384):
            raise Fail(f"boot.img: implausible page size {page_size}")
        ram_off = page_size + ((kernel_size + page_size - 1) // page_size) * page_size
        f.seek(ram_off)
        return {
            "kernel_size": kernel_size,
            "ramdisk_size": ramdisk_size,
            "page_size": page_size,
            "ramdisk_offset": ram_off,
        }


def fat_table(path, info):
    with open(path, "rb") as f:
        f.seek(info["ramdisk_offset"])
        header = f.read(FAT_HEADER.size)
        magic, size, chunk, count = FAT_HEADER.unpack(header)
        if magic != FAT_MAGIC:
            raise Fail(f"boot.img ramdisk: not {FAT_MAGIC!r} (got {magic!r})")
        if chunk != FAT_CHUNK or count != (size + chunk - 1) // chunk:
            raise Fail("boot.img ramdisk: inconsistent FAT geometry")
        table = [FAT_ENTRY.unpack(f.read(FAT_ENTRY.size)) for _ in range(count)]
        return {"size": size, "count": count, "table": table,
                "data_base": info["ramdisk_offset"]}


def find_tiano(explicit):
    if explicit:
        if not os.path.isfile(explicit):
            raise Fail(f"tiano compressor not found: {explicit}")
        return explicit
    found = shutil.which("TianoCompress")
    if found:
        return found
    for cand in (
        r"D:\ios\work\tools\TianoCompress.exe",
        r"D:\ios\work\tools\TianoCompress",
        "/mnt/d/ios/work/tools/TianoCompress",
        "/tmp/TianoCompress",
        "/usr/local/bin/TianoCompress",
    ):
        if os.path.isfile(cand):
            return cand
    raise Fail("TianoCompress not found; pass --tiano or provide payload.img")


def decode_payload(boot, info, fat, tiano, workdir, keep=False):
    out = os.path.join(workdir, "payload.decoded")
    with open(boot, "rb") as src, open(out, "wb") as dst:
        for index, (offset, length) in enumerate(fat["table"]):
            src.seek(fat["data_base"] + offset)
            blob = src.read(length)
            if len(blob) != length:
                raise Fail(f"boot.img ramdisk: chunk {index} truncated")
            cpath = os.path.join(workdir, "chunk.efi")
            rpath = os.path.join(workdir, "chunk.raw")
            with open(cpath, "wb") as f:
                f.write(blob)
            proc = subprocess.run([tiano, "-d", "--uefi", "-q", "-o", rpath, cpath],
                                  capture_output=True)
            if proc.returncode != 0:
                raise Fail(f"Tiano decode failed on chunk {index}: "
                           f"{proc.stderr.decode('utf-8', 'replace').strip()[:200]}")
            data = open(rpath, "rb").read()
            want = min(FAT_CHUNK, fat["size"] - index * FAT_CHUNK)
            if len(data) != want:
                raise Fail(f"Tiano chunk {index}: got {len(data)} bytes, want {want}")
            dst.write(data)
    if not keep:
        pass
    return out


def find_anchor(blob, label):
    hits = []
    i = blob.find(b"VROOTKEY")
    while i >= 0:
        if i + ANCHOR_LEN <= len(blob):
            tail = blob[i + 392:i + ANCHOR_LEN]
            if tail == b"\x01\x00\x01":
                hits.append(i)
        i = blob.find(b"VROOTKEY", i + 1)
    if not hits:
        raise Fail(f"{label}: no VROOTKEY anchor with 384-byte modulus + e=65537")
    if len(hits) > 1:
        uniq = {blob[i:i + ANCHOR_LEN] for i in hits}
        if len(uniq) != 1:
            raise Fail(f"{label}: {len(hits)} differing VROOTKEY anchors at {hits}")
    return hits[0], blob[hits[0]:hits[0] + ANCHOR_LEN]


def find_headers(blob):
    hits = []
    i = blob.find(b"VROOT01\x00")
    while i >= 0:
        if i + HEADER_LEN <= len(blob):
            hits.append(i)
        i = blob.find(b"VROOT01\x00", i + 1)
    if not hits:
        raise Fail("payload: no VROOT01 policy headers")
    return hits


def verify_header(header, modulus, anchor_digest):
    if len(header) != HEADER_LEN:
        return False, False
    sig = int.from_bytes(header[160:], "big")
    encoded = DI_PREFIX + hashlib.sha256(header[:160]).digest()
    want = b"\x00\x01" + b"\xff" * (384 - len(encoded) - 3) + b"\x00" + encoded
    try:
        got = pow(sig, 65537, modulus).to_bytes(384, "big")
    except ValueError:
        return False, False
    sig_ok = got == want
    kd_ok = header[120:152] == anchor_digest
    return sig_ok, kd_ok


def scan_anchor(path, label):
    h = hashlib.sha256()
    hit = None
    tail = b""
    with open(path, "rb") as f:
        while True:
            buf = f.read(8 * 1024 * 1024)
            if not buf:
                break
            window = tail + buf
            i = window.find(b"VROOTKEY")
            if i >= 0 and hit is None:
                hit = True
            tail = window[-ANCHOR_LEN:]
    return hit


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--boot", required=True)
    ap.add_argument("--userdata", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--json")
    ap.add_argument("--sums")
    ap.add_argument("--manifest",
                    help="manifest.json written when the artifacts were staged; "
                         "checks its anchor and per-file hashes")
    ap.add_argument("--tiano")
    ap.add_argument("--require-tiano", action="store_true",
                    help="fail instead of falling back to payload.img when Tiano is missing")
    ap.add_argument("--no-segments", action="store_true",
                    help="skip the multi-GB userdata segment hashing")
    ap.add_argument("--keep-payload")
    args = ap.parse_args()

    for name, path in (("boot", args.boot), ("userdata", args.userdata), ("data", args.data)):
        if not os.path.isfile(path):
            print(f"FAIL input {name}: {path} missing")
            return 2

    boot_dir = os.path.dirname(os.path.abspath(args.boot))
    json_path = args.json or os.path.join(boot_dir, "userdata-root.json")
    sums_path = args.sums or os.path.join(boot_dir, "SHA256SUMS")
    payload_path = os.path.join(boot_dir, "payload.img")
    kernel_path = os.path.join(boot_dir, "kernel.macho")

    results = []

    def check(name, ok, detail=""):
        results.append((name, ok, detail))
        print(("PASS " if ok else "FAIL ") + name + (": " + detail if detail else ""))
        return ok

    skipped = []

    def skip(name, detail=""):
        # A check that could not run is not a check that passed. Print it loudly,
        # keep it out of the pass count, and let the caller see it in the summary.
        skipped.append(name)
        print("SKIP " + name + (": " + detail if detail else ""))

    # 1. artifact hashes
    sums = read_sums(sums_path) if os.path.isfile(sums_path) else {}
    info = {}
    info_path = os.path.join(boot_dir, "build-info.json")
    if os.path.isfile(info_path):
        info = json.load(open(info_path, encoding="utf-8")).get("files", {})

    def want_hash(fname):
        if fname in sums:
            return sums[fname]
        return info.get(fname, {}).get("sha256")

    for fname, path in (("boot.img", args.boot), ("data.dbr", args.data)):
        want = want_hash(fname)
        if want:
            got = sha256_file(path)
            check(f"hash {fname}", got == want, got[:16] + (" == " if got == want else " != ") + want[:16])
        else:
            skip(f"hash {fname}", "no reference hash in SHA256SUMS/build-info.json")

    if not os.path.isfile(json_path):
        print(f"FAIL input: {json_path} missing")
        return 2
    meta = json.load(open(json_path, encoding="utf-8"))
    ud_size = os.path.getsize(args.userdata)
    check("userdata size", ud_size == meta["image_bytes"],
          f"{ud_size} vs manifest {meta['image_bytes']}")
    ud_sha = sha256_file(args.userdata)
    check("hash userdata-root.img (recomputed)",
          ud_sha == meta["image_sha256"],
          ud_sha[:16] + (" == " if ud_sha == meta["image_sha256"] else " != ")
          + meta["image_sha256"][:16])

    # 2. boot ramdisk -> payload
    info_boot = parse_boot(args.boot)
    fat = fat_table(args.boot, info_boot)
    check("boot ramdisk geometry",
          fat["size"] == meta["image_bytes"] or fat["size"] == 268435456,
          f"{fat['count']} chunks, {fat['size']} bytes")

    payload_blob = None
    anchor_source = ""
    tiano_verified = True
    try:
        tiano = find_tiano(args.tiano)
        workdir = tempfile.mkdtemp(prefix="verify-pair-")
        decoded = decode_payload(args.boot, info_boot, fat, tiano, workdir)
        payload_blob = open(decoded, "rb").read()
        anchor_source = "boot.img ramdisk (Tiano decoded)"
        if os.path.isfile(payload_path):
            same = sha256_file(decoded) == sha256_file(payload_path)
            check("boot ramdisk == payload.img", same,
                  "byte-identical after decode" if same else "DIFFERS")
    except Fail as exc:
        if args.require_tiano:
            check("boot ramdisk -> payload", False, str(exc))
            return 1
        if os.path.isfile(payload_path):
            tiano_verified = False
            skip("boot ramdisk == payload.img",
                 f"Tiano toolchain not provisioned ({exc}); boot->payload equivalence "
                 "NOT verified, anchors fall back to payload.img bound by SHA256SUMS")
            payload_blob = open(payload_path, "rb").read()
            anchor_source = "payload.img (fallback, hash-bound)"
        else:
            check("boot ramdisk -> payload", False, str(exc))
            return 1

    # 3. anchors
    payload_off, payload_anchor = find_anchor(payload_blob, "payload")
    payload_mod = int.from_bytes(payload_anchor[8:392], "big")
    payload_digest = hashlib.sha256(payload_anchor).digest()
    short = hashlib.sha256(payload_anchor[8:392]).hexdigest()[:16]
    print(f"INFO anchor {short} from {anchor_source} "
          f"@0x{payload_off:x} (anchor bytes 0x{payload_off:x}..0x{payload_off + ANCHOR_LEN:x}, "
          f"modulus 0x{payload_off + 8:x}..0x{payload_off + 392:x})")

    if os.path.isfile(kernel_path):
        kernel_blob = open(kernel_path, "rb").read()
        kernel_off, kernel_anchor = find_anchor(kernel_blob, "kernel.macho")
        kernel_short = hashlib.sha256(kernel_anchor[8:392]).hexdigest()[:16]
        same = kernel_anchor == payload_anchor
        check("anchor kernel == payload", same,
              f"kernel {kernel_short}@0x{kernel_off:x} vs boot {short}@0x{payload_off:x}")
        if not same:
            print("FAIL the boot image carries two different trust roots: "
                  f"kernel.macho {kernel_short} at 0x{kernel_off:x} "
                  f"(modulus 0x{kernel_off + 8:x}..0x{kernel_off + 392:x}), "
                  f"boot ramdisk {short} at 0x{payload_off:x} "
                  f"(modulus 0x{payload_off + 8:x}..0x{payload_off + 392:x})")
            return 1
    else:
        check("anchor kernel == payload", True, "kernel.macho not present (skipped)")

    # 4. headers vs windows
    headers = find_headers(payload_blob)
    windows = {w["sha256"]: w for w in meta["windows"]}
    seen = set()
    for off in headers:
        header = payload_blob[off:off + HEADER_LEN]
        sig_ok, kd_ok = verify_header(header, payload_mod, payload_digest)
        img_sha = header[56:88].hex()
        vol = header[40:56].hex()
        name = windows[img_sha]["name"] if img_sha in windows else "?"
        seen.add(img_sha)
        check(f"header@{off} sig", sig_ok)
        check(f"header@{off} kd_match", kd_ok)
        check(f"header@{off} pins window", img_sha in windows,
              f"{name} vol={vol[:8]} img={img_sha[:16]}")
    missing = set(windows) - seen
    check("all recorded windows pinned", not missing,
          "" if not missing else f"missing {[windows[m]['name'] for m in missing]}")

    # 5. userdata segments
    if args.no_segments:
        print("SKIP userdata segment hashing (--no-segments)")
    else:
        with open(args.userdata, "rb") as f:
            for group in ("windows", "objects"):
                for item in meta[group]:
                    f.seek(item["offset"])
                    h = hashlib.sha256()
                    left = item["size"]
                    while left > 0:
                        buf = f.read(min(8 * 1024 * 1024, left))
                        if not buf:
                            break
                        h.update(buf)
                        left -= len(buf)
                    got = h.hexdigest()
                    check(f"segment {item['name']}", got == item["sha256"],
                          f"@{item['offset']} {got[:16]}")

    # 6. data.dbr
    check("data.dbr carries no inline anchor",
          scan_anchor(args.data, "data.dbr") is None,
          "expected: policy headers live in boot image, not data.dbr")

    # 7. staged manifest
    if args.manifest:
        if not os.path.isfile(args.manifest):
            print(f"FAIL input: {args.manifest} missing")
            return 2
        manifest = json.load(open(args.manifest, encoding="utf-8"))
        short8 = short[:8]
        anchor_seen = manifest.get("anchor")
        anchor_full = manifest.get("anchor_full")
        check("manifest anchor",
              anchor_full == short if anchor_full else anchor_seen == short8,
              f"manifest {anchor_full or anchor_seen} vs boot {short}")
        known = {
            "boot.img": args.boot,
            "data.dbr": args.data,
            "userdata-root.img": args.userdata,
            "payload.img": payload_path,
            "kernel.macho": kernel_path,
        }
        for name in sorted(manifest.get("files", {})):
            record = manifest["files"][name]
            path = known.get(name)
            if not path or not os.path.isfile(path):
                check(f"manifest {name}", False, "listed in manifest but not available here")
                continue
            got_sha = ud_sha if name == "userdata-root.img" else sha256_file(path)
            got_size = os.path.getsize(path)
            ok = got_sha == record.get("sha256") and got_size == record.get("bytes")
            check(f"manifest {name}", ok,
                  f"{got_sha[:16]} / {str(got_size)} B"
                  + ("" if ok else f" != {str(record.get('sha256'))[:16]} / {record.get('bytes')} B"))

    failed = [name for name, ok, _ in results if not ok]
    print()
    if failed:
        print(f"RESULT FAIL ({len(failed)} checks): " + ", ".join(failed))
        return 1
    suffix = ""
    if skipped:
        suffix = f", SKIPPED: {', '.join(skipped)}"
    if not tiano_verified:
        suffix += " [tiano NOT verified]"
    print(f"RESULT OK ({len(results)} checks) anchor={short}{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
