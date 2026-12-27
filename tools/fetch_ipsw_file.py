#!/usr/bin/env python3
"""Extract one member from a remote ZIP/IPSW using HTTP Range requests.

Apple restore images are large (often >10 GB) and ZIP64 encoded. This script
reads only the central directory and the requested member, so it works without
downloading the whole IPSW.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct
import sys
import urllib.request
import zlib


def http_range(url: str, start: int, end: int) -> bytes:
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})
    with urllib.request.urlopen(req, timeout=120) as response:
        data = response.read()
    expected = end - start + 1
    if len(data) != expected:
        raise RuntimeError(f"short range response: got {len(data)}, expected {expected}")
    return data


def total_size(url: str) -> int:
    req = urllib.request.Request(url, headers={"Range": "bytes=0-0"})
    with urllib.request.urlopen(req, timeout=60) as response:
        content_range = response.headers.get("Content-Range", "")
        response.read()
    if "/" not in content_range:
        raise RuntimeError(f"server did not return Content-Range: {content_range!r}")
    return int(content_range.rsplit("/", 1)[1])


def central_directory(url: str, size: int) -> dict[str, tuple[int, int, int, int, int]]:
    tail_start = max(0, size - 65536)
    tail = http_range(url, tail_start, size - 1)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise RuntimeError("ZIP end-of-central-directory record not found")

    locator = tail.rfind(b"PK\x06\x07", 0, eocd)
    if locator >= 0:
        zip64_offset = struct.unpack_from("<Q", tail, locator + 8)[0]
        record = http_range(url, zip64_offset, zip64_offset + 55)
        if record[:4] != b"PK\x06\x06":
            raise RuntimeError("invalid ZIP64 end-of-central-directory record")
        entries = struct.unpack_from("<Q", record, 32)[0]
        cd_size = struct.unpack_from("<Q", record, 40)[0]
        cd_offset = struct.unpack_from("<Q", record, 48)[0]
    else:
        entries = struct.unpack_from("<H", tail, eocd + 10)[0]
        cd_size = struct.unpack_from("<I", tail, eocd + 12)[0]
        cd_offset = struct.unpack_from("<I", tail, eocd + 16)[0]

    raw_cd = http_range(url, cd_offset, cd_offset + cd_size - 1)
    result: dict[str, tuple[int, int, int, int, int]] = {}
    cursor = 0
    for _ in range(entries):
        if raw_cd[cursor : cursor + 4] != b"PK\x01\x02":
            raise RuntimeError("invalid central directory entry")
        (
            _ver_made,
            _ver_need,
            _flags,
            method,
            _mtime,
            _mdate,
            _crc,
            compressed_size,
            uncompressed_size,
            name_len,
            extra_len,
            comment_len,
            _disk,
            _internal_attr,
            _external_attr,
            local_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", raw_cd, cursor + 4)

        name = raw_cd[cursor + 46 : cursor + 46 + name_len].decode(
            "utf-8", errors="replace"
        )
        extra = raw_cd[
            cursor + 46 + name_len : cursor + 46 + name_len + extra_len
        ]
        if (
            compressed_size == 0xFFFFFFFF
            or uncompressed_size == 0xFFFFFFFF
            or local_offset == 0xFFFFFFFF
        ):
            pos = 0
            while pos + 4 <= len(extra):
                header_id, header_size = struct.unpack_from("<HH", extra, pos)
                if header_id == 0x0001:
                    payload = extra[pos + 4 : pos + 4 + header_size]
                    offset = 0
                    if uncompressed_size == 0xFFFFFFFF:
                        uncompressed_size = struct.unpack_from("<Q", payload, offset)[0]
                        offset += 8
                    if compressed_size == 0xFFFFFFFF:
                        compressed_size = struct.unpack_from("<Q", payload, offset)[0]
                        offset += 8
                    if local_offset == 0xFFFFFFFF:
                        local_offset = struct.unpack_from("<Q", payload, offset)[0]
                        offset += 8
                    break
                pos += 4 + header_size

        result[name] = (
            method,
            compressed_size,
            uncompressed_size,
            local_offset,
            _crc,
        )
        cursor += 46 + name_len + extra_len + comment_len

    return result


def extract_member(
    url: str,
    entry: tuple[int, int, int, int, int],
) -> bytes:
    method, compressed_size, uncompressed_size, local_offset, _crc = entry
    local_header = http_range(url, local_offset, local_offset + 29)
    if local_header[:4] != b"PK\x03\x04":
        raise RuntimeError("invalid local file header")
    name_len, extra_len = struct.unpack_from("<HH", local_header, 26)
    data_start = local_offset + 30 + name_len + extra_len
    compressed = http_range(url, data_start, data_start + compressed_size - 1)
    if method == 0:
        data = compressed
    elif method == 8:
        data = zlib.decompress(compressed, -15)
    else:
        raise RuntimeError(f"unsupported ZIP compression method {method}")
    if len(data) != uncompressed_size:
        raise RuntimeError(
            f"size mismatch: got {len(data)}, expected {uncompressed_size}"
        )
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="remote IPSW/ZIP URL")
    parser.add_argument("--member", required=True, help="ZIP member path")
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()

    size = total_size(args.url)
    entries = central_directory(args.url, size)
    if args.member not in entries:
        raise SystemExit(f"member not found: {args.member}")
    data = extract_member(args.url, entries[args.member])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    print(f"wrote {args.out} ({len(data)} bytes) sha256={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
