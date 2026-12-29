"""Pure-Python QR Code encoder (ISO/IEC 18004, Byte mode, Error Correction M, V1–V10).

Zero external dependencies — renders crisp SVG strings (and optionally bool matrices).
Supports payloads up to 213 UTF-8 bytes at EC Level M (plenty for LAN URLs + PINs).
"""

from __future__ import annotations

from typing import List, Tuple

# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> List[int]:
    g = [1]
    for i in range(degree):
        ng = [0] * (len(g) + 1)
        root = _GF_EXP[i]
        for j, coef in enumerate(g):
            ng[j] ^= coef
            ng[j + 1] ^= _gf_mul(coef, root)
        g = ng
    return g


def _rs_remainder(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_generator_poly(ec_len)
    res = [0] * ec_len
    for b in data:
        factor = b ^ res[0]
        res = res[1:] + [0]
        if factor != 0:
            for i in range(ec_len):
                res[i] ^= _gf_mul(gen[i + 1], factor)
    return res


# Version table for EC Level M (ISO/IEC 18004 Table 7 & Table 9):
# version: (total_data_cw, ec_cw_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw, alignment_centers)
_VERSION_SPEC_M = {
    1:  (16,  10, 1, 16, 0, 0,  []),
    2:  (28,  16, 1, 28, 0, 0,  [6, 18]),
    3:  (44,  26, 1, 44, 0, 0,  [6, 22]),
    4:  (64,  18, 2, 32, 0, 0,  [6, 26]),
    5:  (86,  24, 2, 43, 0, 0,  [6, 30]),
    6:  (108, 16, 4, 27, 0, 0,  [6, 34]),
    7:  (124, 18, 4, 31, 0, 0,  [6, 22, 38]),
    8:  (154, 22, 2, 38, 2, 39, [6, 24, 42]),
    9:  (182, 22, 3, 36, 2, 37, [6, 26, 46]),
    10: (216, 26, 4, 43, 1, 44, [6, 28, 50]),
}

# EC Level M indicator in format info is 0b00
_EC_LEVEL_M_BITS = 0b00


def _pick_version(byte_len: int) -> int:
    for v in range(1, 11):
        total_cw = _VERSION_SPEC_M[v][0]
        count_bits = 8 if v <= 9 else 16
        # 4 mode bits + count_bits + 8*byte_len <= total_cw*8
        if 4 + count_bits + 8 * byte_len <= total_cw * 8:
            return v
    raise ValueError(f"QR payload too long ({byte_len} bytes; max 213)")


def _encode_codewords(payload: bytes, version: int) -> List[int]:
    total_cw, ec_cw, g1_blk, g1_data, g2_blk, g2_data, _ = _VERSION_SPEC_M[version]
    count_bits = 8 if version <= 9 else 16

    bits: List[int] = []

    def push(val: int, nbits: int) -> None:
        for i in range(nbits - 1, -1, -1):
            bits.append((val >> i) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(payload), count_bits)
    for b in payload:
        push(b, 8)

    cap_bits = total_cw * 8
    term_len = min(4, cap_bits - len(bits))
    push(0, term_len)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw = []
    for i in range(0, len(bits), 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        data_cw.append(byte)

    pad_bytes = (0xEC, 0x11)
    pidx = 0
    while len(data_cw) < total_cw:
        data_cw.append(pad_bytes[pidx & 1])
        pidx += 1

    # Split into blocks and compute RS ECC
    blocks_data: List[List[int]] = []
    blocks_ec: List[List[int]] = []
    pos = 0
    for _ in range(g1_blk):
        blk = data_cw[pos:pos + g1_data]
        pos += g1_data
        blocks_data.append(blk)
        blocks_ec.append(_rs_remainder(blk, ec_cw))
    for _ in range(g2_blk):
        blk = data_cw[pos:pos + g2_data]
        pos += g2_data
        blocks_data.append(blk)
        blocks_ec.append(_rs_remainder(blk, ec_cw))

    # Interleave data codewords, then EC codewords
    out: List[int] = []
    max_data = max(len(b) for b in blocks_data)
    for i in range(max_data):
        for b in blocks_data:
            if i < len(b):
                out.append(b[i])
    for i in range(ec_cw):
        for e in blocks_ec:
            out.append(e[i])
    return out


def _bch_format_info(ec_bits: int, mask_id: int) -> int:
    data = (ec_bits << 3) | mask_id
    d = data << 10
    poly = 0x537
    for i in range(14, 9, -1):
        if (d >> i) & 1:
            d ^= poly << (i - 10)
    return ((data << 10) | d) ^ 0x5412


def _bch_version_info(version: int) -> int:
    d = version << 12
    poly = 0x1F25
    for i in range(17, 11, -1):
        if (d >> i) & 1:
            d ^= poly << (i - 12)
    return (version << 12) | d


def _build_base_matrix(version: int) -> Tuple[List[List[int]], List[List[bool]]]:
    size = 17 + 4 * version
    mat = [[0] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = val
            func[r][c] = True

    def place_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_func(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_func(r, c, 1)
                else:
                    set_func(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        val = 1 if i % 2 == 0 else 0
        set_func(6, i, val)
        set_func(i, 6, val)

    # Alignment patterns
    centers = _VERSION_SPEC_M[version][6]
    for cy in centers:
        for cx in centers:
            if func[cy][cx]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    d = max(abs(dr), abs(dc))
                    set_func(cy + dr, cx + dc, 1 if d in (0, 2) else 0)

    # Reserve format info areas
    for i in range(9):
        if i != 6:
            set_func(8, i, 0)
            set_func(i, 8, 0)
    for i in range(8):
        set_func(8, size - 1 - i, 0)
    for i in range(7):
        set_func(size - 1 - i, 8, 0)
    # Dark module (always black)
    set_func(4 * version + 9, 8, 1)

    # Version info for V >= 7
    if version >= 7:
        vinfo = _bch_version_info(version)
        for i in range(18):
            bit = (vinfo >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    return mat, func


def _mask_bit(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _place_format_info(mat: List[List[int]], size: int, mask_id: int) -> None:
    fmt = _bch_format_info(_EC_LEVEL_M_BITS, mask_id)
    # Bit 14 (MSB) to 0 (LSB)
    bits = [(fmt >> i) & 1 for i in range(15)]

    # Top-left around finder (LSB=0 at (0,8) up to MSB=14 at (8,0) per ISO/IEC 18004 Fig 25)
    # Using standard placement mapping bit k = (fmt >> k) & 1
    # Horizontal top-left: cols 0..5, 7 -> bits 14..8; col 8 -> bit 7
    tl_coords_a = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    for i, (r, c) in enumerate(tl_coords_a):
        mat[r][c] = bits[14 - i]

    # Secondary copy: bottom-left vertical (bits 14..8) and top-right horizontal (bits 7..0)
    sec_coords = [
        (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
        (size - 5, 8), (size - 6, 8), (size - 7, 8),
        (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
        (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
    ]
    for i, (r, c) in enumerate(sec_coords):
        mat[r][c] = bits[14 - i]


def _penalty_score(mat: List[List[int]]) -> int:
    n = len(mat)
    score = 0

    # Rule 1: runs of 5+ same color in rows and cols
    for r in range(n):
        run = 1
        for c in range(1, n):
            if mat[r][c] == mat[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run = 1
        if run >= 5:
            score += run - 2

    for c in range(n):
        run = 1
        for r in range(1, n):
            if mat[r][c] == mat[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run = 1
        if run >= 5:
            score += run - 2

    # Rule 2: 2x2 blocks of same color
    for r in range(n - 1):
        for c in range(n - 1):
            v = mat[r][c]
            if mat[r][c + 1] == v and mat[r + 1][c] == v and mat[r + 1][c + 1] == v:
                score += 3

    # Rule 3: finder-like pattern 1011101 with 0000 on either side
    p1 = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
    p2 = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
    for r in range(n):
        row = tuple(mat[r])
        for c in range(n - 10):
            seg = row[c:c + 11]
            if seg == p1 or seg == p2:
                score += 40
    for c in range(n):
        col = tuple(mat[r][c] for r in range(n))
        for r in range(n - 10):
            seg = col[r:r + 11]
            if seg == p1 or seg == p2:
                score += 40

    # Rule 4: dark module ratio
    dark = sum(sum(row) for row in mat)
    total = n * n
    pct = dark * 100 // total
    prev5 = (pct // 5) * 5
    next5 = prev5 + 5
    score += min(abs(prev5 - 50) // 5, abs(next5 - 50) // 5) * 10
    return score


def encode_qr_matrix(text: str) -> List[List[int]]:
    payload = text.encode("utf-8")
    version = _pick_version(len(payload))
    codewords = _encode_codewords(payload, version)
    bitstream: List[int] = []
    for cw in codewords:
        for i in range(7, -1, -1):
            bitstream.append((cw >> i) & 1)

    base, func = _build_base_matrix(version)
    size = len(base)

    # Zig-zag place data bits
    data_mat = [row[:] for row in base]
    bi = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[r][c]:
                    if bi < len(bitstream):
                        data_mat[r][c] = bitstream[bi]
                        bi += 1
                    else:
                        data_mat[r][c] = 0
        col -= 2
        upward = not upward

    best_mat = None
    best_score = 10 ** 9
    for mask_id in range(8):
        cand = [row[:] for row in data_mat]
        for r in range(size):
            for c in range(size):
                if not func[r][c] and _mask_bit(mask_id, r, c):
                    cand[r][c] ^= 1
        _place_format_info(cand, size, mask_id)
        sc = _penalty_score(cand)
        if sc < best_score:
            best_score = sc
            best_mat = cand

    assert best_mat is not None
    return best_mat


def qr_svg(text: str, box_size: int = 8, border: int = 4, dark: str = "#111827", light: str = "#FFFFFF") -> str:
    mat = encode_qr_matrix(text)
    n = len(mat)
    dim = (n + 2 * border) * box_size
    rects = [f'<rect width="{dim}" height="{dim}" fill="{light}"/>']
    for r in range(n):
        row = mat[r]
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                w = (c - start) * box_size
                x = (start + border) * box_size
                y = (r + border) * box_size
                rects.append(f'<rect x="{x}" y="{y}" width="{w}" height="{box_size}"/>')
            else:
                c += 1
    body = "".join(rects[1:])
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
        f'width="{dim}" height="{dim}" shape-rendering="crispEdges">'
        f'{rects[0]}<g fill="{dark}">{body}</g></svg>'
    )
