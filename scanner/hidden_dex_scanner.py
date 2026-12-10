#!/usr/bin/env python3
"""Companion CLI scanner for authorized APK/ZIP static analysis."""
import argparse, hashlib, io, json, re, struct, zipfile
from pathlib import Path
from datetime import datetime

MAGIC = b"dex\n"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def valid_dex(data, off):
    if len(data) - off < 112 or data[off:off+4] != MAGIC or data[off+7] != 0:
        return None
    size, hsize, endian = struct.unpack_from("<III", data, off+32)
    if hsize != 112 or endian != 0x12345678 or size < 112 or size > len(data)-off:
        return None
    return {"version": data[off+4:off+7].decode("ascii", "replace"), "size": size}

def scan_blob(blob, source, outdir, records, depth=0):
    if depth > 4:
        return
    pos = 0
    while True:
        pos = blob.find(MAGIC, pos)
        if pos < 0:
            break
        info = valid_dex(blob, pos)
        if info:
            dex = blob[pos:pos+info["size"]]
            digest = sha(dex)
            if digest not in {r["sha256"] for r in records}:
                name = f"dex_{len(records)+1:03d}.dex"
                (outdir/name).write_bytes(dex)
                records.append({
                    "file": name, "source": source, "offset": pos,
                    "version": info["version"], "size": info["size"],
                    "sha256": digest
                })
        pos += 1
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for item in z.infolist():
                if item.is_dir() or item.file_size > 80*1024*1024:
                    continue
                try:
                    content = z.read(item)
                except Exception:
                    continue
                scan_blob(content, source + "!/" + item.filename,
                          outdir, records, depth+1) if content.startswith(b"PK") else \
                    scan_blob(content, source + "!/" + item.filename,
                              outdir, records, depth) if MAGIC in content else None
    except zipfile.BadZipFile:
        pass

def main():
    p = argparse.ArgumentParser()
    p.add_argument("input", help="Authorized APK or ZIP")
    p.add_argument("-o", "--output", default="PRITAM_DEX_OUTPUT")
    a = p.parse_args()
    src = Path(a.input)
    if not src.is_file():
        p.error("Input file does not exist")
    out = Path(a.output)
    out.mkdir(parents=True, exist_ok=True)
    dexdir = out/"dex_files"
    dexdir.mkdir(exist_ok=True)
    records = []
    raw = src.read_bytes()
    scan_blob(raw, src.name, dexdir, records)
    report = {
        "tool":"PRITAM DEX DUMPER", "version":"1.0",
        "timestamp":datetime.now().isoformat(),
        "input":str(src), "input_sha256":sha(raw),
        "dex_count":len(records), "dex_files":records,
        "note":"Static standard DEX discovery only. No decryption or runtime extraction."
    }
    (out/"report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"DEX files found: {len(records)}")
    print(f"Output: {out.resolve()}")

if __name__ == "__main__":
    main()
