"""Deterministic ZIP64-capable ZIP_STORED stream with exact Content-Length & HTTP Range resume.

Uses UTF-8 flag (0x0800) + Data Descriptor flag (0x0008) so exact archive byte size is
known BEFORE reading any file bytes — giving Android/iOS browsers real % progress bars,
ETA, and byte-range resume without double disk space or temp files.
"""

from __future__ import annotations

import datetime
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, List, Optional, Sequence, Tuple

FLAG_UTF8 = 0x0800
FLAG_DATA_DESC = 0x0008
FLAGS = FLAG_UTF8 | FLAG_DATA_DESC
ZIP64_LIMIT = 0xFFFFFFFF
COUNT64_LIMIT = 0xFFFF
READ_CHUNK = 1024 * 1024  # 1 MiB streaming buffer


def _dos_datetime(mtime: float) -> Tuple[int, int]:
    try:
        dt = datetime.datetime.fromtimestamp(mtime)
    except (OSError, OverflowError, ValueError):
        dt = datetime.datetime(2020, 1, 1, 0, 0, 0)
    year = max(1980, min(2107, dt.year))
    dos_time = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    dos_date = ((year - 1980) << 9) | (dt.month << 5) | dt.day
    return dos_time, dos_date


@dataclass
class _EntryLayout:
    path: Path
    arcname_bytes: bytes
    size: int
    dos_time: int
    dos_date: int
    local_offset: int
    local_header_len: int
    data_offset: int
    desc_offset: int
    desc_len: int
    need_size_zip64: bool
    need_cd_offset_zip64: bool
    cd_extra: bytes
    cd_header_len: int


def _build_local_header(e: _EntryLayout) -> bytes:
    if e.need_size_zip64:
        extra = struct.pack("<HHQQ", 0x0001, 16, 0, 0)
        ver = 45
        csize = ZIP64_LIMIT
        usize = ZIP64_LIMIT
    else:
        extra = b""
        ver = 20
        csize = 0
        usize = 0
    return (
        struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04",
            ver,
            FLAGS,
            0,  # ZIP_STORED
            e.dos_time,
            e.dos_date,
            0,  # CRC-32 written in data descriptor
            csize,
            usize,
            len(e.arcname_bytes),
            len(extra),
        )
        + e.arcname_bytes
        + extra
    )


def _build_data_descriptor(e: _EntryLayout, crc: int) -> bytes:
    crc &= 0xFFFFFFFF
    if e.need_size_zip64:
        return struct.pack("<4sIQQ", b"PK\x07\x08", crc, e.size, e.size)
    return struct.pack("<4sIII", b"PK\x07\x08", crc, e.size, e.size)


def _build_cd_header(e: _EntryLayout, crc: int) -> bytes:
    crc &= 0xFFFFFFFF
    need_z64 = e.need_size_zip64 or e.need_cd_offset_zip64
    ver_needed = 45 if need_z64 else 20
    csize = ZIP64_LIMIT if e.need_size_zip64 else e.size
    usize = ZIP64_LIMIT if e.need_size_zip64 else e.size
    off = ZIP64_LIMIT if e.need_cd_offset_zip64 else e.local_offset
    return (
        struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02",
            ver_needed,
            ver_needed,
            FLAGS,
            0,  # ZIP_STORED
            e.dos_time,
            e.dos_date,
            crc,
            csize,
            usize,
            len(e.arcname_bytes),
            len(e.cd_extra),
            0,  # comment length
            0,  # disk start
            0,  # internal attrs
            0,  # external attrs
            off,
        )
        + e.arcname_bytes
        + e.cd_extra
    )


def _file_crc32(path: Path, size: int) -> int:
    crc = 0
    rem = size
    try:
        with path.open("rb") as f:
            while rem > 0:
                blk = f.read(min(READ_CHUNK, rem))
                if not blk:
                    break
                crc = zlib.crc32(blk, crc)
                rem -= len(blk)
    except OSError:
        return 0
    return crc & 0xFFFFFFFF


class ZipStoredStream:
    """Virtual exact-length ZIP_STORED archive built from (Path, arcname) pairs."""

    def __init__(self, items: Sequence[Tuple[Path, str]]) -> None:
        self.entries: List[_EntryLayout] = []
        offset = 0
        for path, arcname in items:
            try:
                st = path.stat()
                if not path.is_file():
                    continue
                size = max(0, int(st.st_size))
                mtime = float(st.st_mtime)
            except OSError:
                continue
            arc_bytes = arcname.replace("\\", "/").lstrip("/").encode("utf-8", errors="replace")
            if not arc_bytes:
                continue
            dos_time, dos_date = _dos_datetime(mtime)
            need_sz = size >= ZIP64_LIMIT
            need_off = offset >= ZIP64_LIMIT
            lfh_extra_len = 20 if need_sz else 0
            lfh_len = 30 + len(arc_bytes) + lfh_extra_len
            desc_len = 24 if need_sz else 16
            cd_payload = b""
            if need_sz:
                cd_payload += struct.pack("<QQ", size, size)
            if need_off:
                cd_payload += struct.pack("<Q", offset)
            cd_extra = (struct.pack("<HH", 0x0001, len(cd_payload)) + cd_payload) if cd_payload else b""
            cd_len = 46 + len(arc_bytes) + len(cd_extra)
            e = _EntryLayout(
                path=path,
                arcname_bytes=arc_bytes,
                size=size,
                dos_time=dos_time,
                dos_date=dos_date,
                local_offset=offset,
                local_header_len=lfh_len,
                data_offset=offset + lfh_len,
                desc_offset=offset + lfh_len + size,
                desc_len=desc_len,
                need_size_zip64=need_sz,
                need_cd_offset_zip64=need_off,
                cd_extra=cd_extra,
                cd_header_len=cd_len,
            )
            self.entries.append(e)
            offset += lfh_len + size + desc_len

        self.cd_offset = offset
        self.cd_size = sum(e.cd_header_len for e in self.entries)
        self.need_eocd64 = (
            len(self.entries) >= COUNT64_LIMIT
            or self.cd_size >= ZIP64_LIMIT
            or self.cd_offset >= ZIP64_LIMIT
        )
        self.eocd_offset = self.cd_offset + self.cd_size
        self.tail_size = (56 + 20 + 22) if self.need_eocd64 else 22
        self.total_size = self.eocd_offset + self.tail_size

    def _build_tail(self) -> bytes:
        n = len(self.entries)
        out = bytearray()
        if self.need_eocd64:
            out.extend(
                struct.pack(
                    "<4sQHHIIQQQQ",
                    b"PK\x06\x06",
                    44,
                    45,
                    45,
                    0,
                    0,
                    n,
                    n,
                    self.cd_size,
                    self.cd_offset,
                )
            )
            out.extend(struct.pack("<4sIQI", b"PK\x06\x07", 0, self.eocd_offset, 1))
        out.extend(
            struct.pack(
                "<4sHHHHIIH",
                b"PK\x05\x06",
                0,
                0,
                min(n, COUNT64_LIMIT),
                min(n, COUNT64_LIMIT),
                min(self.cd_size, ZIP64_LIMIT),
                min(self.cd_offset, ZIP64_LIMIT),
                0,
            )
        )
        return bytes(out)

    @staticmethod
    def _slice_bytes(buf: bytes, buf_start: int, req_start: int, req_end_excl: int) -> bytes:
        buf_end = buf_start + len(buf)
        lo = max(buf_start, req_start)
        hi = min(buf_end, req_end_excl)
        if lo >= hi:
            return b""
        return buf[lo - buf_start : hi - buf_start]

    def iter_range(
        self,
        start: int = 0,
        end: Optional[int] = None,
        on_progress: Optional[Callable[[int, Optional[str], bool], None]] = None,
    ) -> Iterator[bytes]:
        """Yield exact ZIP bytes covering [start, end] inclusive.

        `on_progress(bytes_delta, completed_arcname_or_None, is_final_end)` is invoked
        as file payload bytes are streamed.
        """
        if self.total_size <= 0:
            return
        req_start = max(0, int(start))
        req_end = self.total_size - 1 if end is None else min(self.total_size - 1, int(end))
        if req_start > req_end:
            return
        req_end_excl = req_end + 1
        need_cd = req_end_excl > self.cd_offset
        crcs: List[int] = [0] * len(self.entries)

        for idx, e in enumerate(self.entries):
            entry_end = e.desc_offset + e.desc_len
            if entry_end <= req_start:
                if need_cd:
                    crcs[idx] = _file_crc32(e.path, e.size)
                continue
            if e.local_offset >= req_end_excl:
                if need_cd:
                    crcs[idx] = _file_crc32(e.path, e.size)
                continue

            # 1. Local File Header
            lfh = _build_local_header(e)
            part = self._slice_bytes(lfh, e.local_offset, req_start, req_end_excl)
            if part:
                yield part

            # 2. File data (+ CRC-32 calculation when descriptor or CD needs it)
            need_crc = need_cd or (e.desc_offset < req_end_excl and e.desc_offset + e.desc_len > req_start)
            crc = 0
            data_end = e.data_offset + e.size
            if e.size > 0:
                bytes_read = 0
                try:
                    with e.path.open("rb") as f:
                        if not need_crc and req_start > e.data_offset:
                            skip = min(e.size, req_start - e.data_offset)
                            f.seek(skip)
                            bytes_read = skip
                        while bytes_read < e.size:
                            cur_pos = e.data_offset + bytes_read
                            if not need_crc and cur_pos >= req_end_excl:
                                break
                            to_read = min(READ_CHUNK, e.size - bytes_read)
                            blk = f.read(to_read)
                            if not blk:
                                blk = b"\x00" * to_read  # preserve declared Content-Length if file shrank
                            if need_crc:
                                crc = zlib.crc32(blk, crc)
                            out_slice = self._slice_bytes(blk, cur_pos, req_start, req_end_excl)
                            if out_slice:
                                yield out_slice
                                if on_progress:
                                    on_progress(len(out_slice), None, False)
                            bytes_read += len(blk)
                except OSError:
                    rem = e.size - bytes_read
                    while rem > 0:
                        cur_pos = e.data_offset + bytes_read
                        to_zero = min(READ_CHUNK, rem)
                        blk = b"\x00" * to_zero
                        if need_crc:
                            crc = zlib.crc32(blk, crc)
                        out_slice = self._slice_bytes(blk, cur_pos, req_start, req_end_excl)
                        if out_slice:
                            yield out_slice
                        bytes_read += to_zero
                        rem -= to_zero
            crcs[idx] = crc & 0xFFFFFFFF

            if on_progress and req_start <= e.data_offset and req_end_excl >= data_end:
                on_progress(0, e.arcname_bytes.decode("utf-8", errors="replace"), False)

            # 3. Data Descriptor
            desc = _build_data_descriptor(e, crcs[idx])
            part = self._slice_bytes(desc, e.desc_offset, req_start, req_end_excl)
            if part:
                yield part

        # 4. Central Directory + EOCD
        if need_cd:
            cd_pos = self.cd_offset
            for idx, e in enumerate(self.entries):
                cdh = _build_cd_header(e, crcs[idx])
                part = self._slice_bytes(cdh, cd_pos, req_start, req_end_excl)
                if part:
                    yield part
                cd_pos += len(cdh)
            tail = self._build_tail()
            part = self._slice_bytes(tail, self.eocd_offset, req_start, req_end_excl)
            if part:
                yield part

        if on_progress and req_start == 0 and req_end == self.total_size - 1:
            on_progress(0, None, True)
