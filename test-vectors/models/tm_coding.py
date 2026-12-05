#!/usr/bin/env python3
"""Independent conformance model for CCSDS 131.0-B-6 TM channel coding (TV-023).

Written strictly from CCSDS 131.0-B-6 (§4.3, §5.3, Annex F, Annex G) and
docs/standards/tm-coding.md without inspecting any Rust/C implementation.

Implements:
- Reed-Solomon (255, 223) [E=16] and (255, 239) [E=8] over GF(2^8) with
  F(x) = x^8 + x^7 + x^2 + x + 1, Berlekamp dual basis (T_al / T_al^-1),
  symbol interleaving I in {1, 2, 3, 4, 5, 8}, and virtual fill 0 <= q < k.
- Basic rate-1/2, K=7 convolutional code (G1 = 171_8, G2 = 133_8 with G2
  output inversion) and hard-decision Viterbi decoding for terminated streams.

Usage:
  python3 -I test-vectors/models/tm_coding.py --write [dir]
  python3 -I test-vectors/models/tm_coding.py --check <files...>
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any

# ---------------------------------------------------------------------------
# GF(2^8) arithmetic — CCSDS 131.0-B-6 §5.3.3
# F(x) = x^8 + x^7 + x^2 + x + 1 = 0x187
# ---------------------------------------------------------------------------

GF_POLY = 0x187


def _gf_mul_slow(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= GF_POLY & 0xFF
        b >>= 1
    return p


GF_EXP = [0] * 512
GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    GF_EXP[_i] = _x
    GF_EXP[_i + 255] = _x
    GF_LOG[_x] = _i
    _x = _gf_mul_slow(_x, 2)


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return GF_EXP[GF_LOG[a] + GF_LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(2^8) division by zero")
    if a == 0:
        return 0
    return GF_EXP[(GF_LOG[a] - GF_LOG[b]) % 255]


def gf_pow(a: int, exp: int) -> int:
    if exp == 0:
        return 1
    if a == 0:
        return 0
    return GF_EXP[(GF_LOG[a] * exp) % 255]


# ---------------------------------------------------------------------------
# Berlekamp dual-basis transforms — CCSDS 131.0-B-6 §5.3.9.3 & Annex F
# [z0..z7] = [u7..u0] * T_AL
# [u7..u0] = [z0..z7] * T_AL_INV
# ---------------------------------------------------------------------------

T_AL = (0x8D, 0xEF, 0xEC, 0x86, 0xFA, 0x99, 0xAF, 0x7B)
T_AL_INV = (0xC5, 0x42, 0x2E, 0xFD, 0xF0, 0x79, 0xAC, 0xCC)


def _mat_mul_byte(v: int, rows: tuple[int, ...]) -> int:
    out = 0
    for i in range(8):
        if (v >> (7 - i)) & 1:
            out ^= rows[i]
    return out


CONV_TO_DUAL = tuple(_mat_mul_byte(v, T_AL) for v in range(256))
DUAL_TO_CONV = tuple(_mat_mul_byte(v, T_AL_INV) for v in range(256))

# ---------------------------------------------------------------------------
# Reed-Solomon (255, 255 - 2E) — CCSDS 131.0-B-6 §5.3 & Annex G
# ---------------------------------------------------------------------------

VALID_E = (16, 8)
VALID_I = (1, 2, 3, 4, 5, 8)


def rs_gen_poly(e: int) -> list[int]:
    """Return g(x) = prod_{j=128-E}^{127+E} (x - alpha^(11*j)) as [G_0, ..., G_{2E}]."""
    g = [1]
    for j in range(128 - e, 128 + e):
        root = GF_EXP[(11 * j) % 255]
        ng = [0] * (len(g) + 1)
        for i, c in enumerate(g):
            ng[i] ^= gf_mul(c, root)
            ng[i + 1] ^= c
        g = ng
    return g


RS_GEN = {16: rs_gen_poly(16), 8: rs_gen_poly(8)}


def _rs_encode_codeword_dual(info_dual: list[int], e: int) -> list[int]:
    """Return 2E dual-basis check symbols for a single codeword's info symbols."""
    g = RS_GEN[e]
    two_e = 2 * e
    rem = [0] * two_e
    for b in info_dual:
        s = DUAL_TO_CONV[b]
        fb = s ^ rem[two_e - 1]
        for i in range(two_e - 1, 0, -1):
            rem[i] = rem[i - 1] ^ gf_mul(fb, g[i])
        rem[0] = gf_mul(fb, g[0])
    # Check symbols are transmitted highest degree (x^{2E-1}) first.
    return [CONV_TO_DUAL[rem[i]] for i in range(two_e - 1, -1, -1)]


def _poly_eval(coeffs_low_to_high: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs_low_to_high):
        acc = gf_mul(acc, x) ^ c
    return acc


def _rs_syndromes(cw_conv: list[int], e: int) -> list[int]:
    """Evaluate r(x) = sum_{p=0}^{254} cw[254-p] x^p at alpha^(11*(128-E+i))."""
    b0 = 128 - e
    two_e = 2 * e
    # cw_conv is highest degree (x^254) first; Horner evaluation is natural.
    synd = []
    for i in range(two_e):
        root = GF_EXP[(11 * (b0 + i)) % 255]
        val = 0
        for sym in cw_conv:
            val = gf_mul(val, root) ^ sym
        synd.append(val)
    return synd


def _berlekamp_massey(synd: list[int]) -> list[int]:
    """Return error locator polynomial Lambda(x) = [1, L_1, ..., L_L]."""
    two_e = len(synd)
    c = [1]
    b = [1]
    l_reg = 0
    m = 1
    b_disc = 1
    for n in range(two_e):
        d = synd[n]
        for i in range(1, l_reg + 1):
            d ^= gf_mul(c[i], synd[n - i])
        if d == 0:
            m += 1
        else:
            t = list(c)
            coef = gf_div(d, b_disc)
            if len(c) < len(b) + m:
                c.extend([0] * (len(b) + m - len(c)))
            for i, bi in enumerate(b):
                c[i + m] ^= gf_mul(coef, bi)
            if 2 * l_reg <= n:
                l_reg = n + 1 - l_reg
                b = t
                b_disc = d
                m = 1
            else:
                m += 1
    # Trim trailing zeros while keeping at least degree 0.
    while len(c) > 1 and c[-1] == 0:
        c.pop()
    return c


def _rs_decode_codeword_dual(
    rx_dual: list[int], e: int, q: int
) -> tuple[list[int], int] | None:
    """Decode one codeword of length (255 - q) in dual basis.

    Returns (corrected_info_dual, num_corrected_symbols) or None if uncorrectable.
    """
    k = 255 - 2 * e
    two_e = 2 * e
    b0 = 128 - e
    assert len(rx_dual) == 255 - q

    cw = [0] * q + [DUAL_TO_CONV[b] for b in rx_dual]
    synd = _rs_syndromes(cw, e)
    if all(s == 0 for s in synd):
        return (list(rx_dual[: k - q]), 0)

    lam = _berlekamp_massey(synd)
    deg = len(lam) - 1
    if deg == 0 or deg > e:
        return None

    # Chien search over all 255 positions p in 0..254 (codeword index = 254 - p).
    # X_k = alpha^(11 * p), X_k^{-1} = alpha^(-11 * p mod 255).
    err_degs: list[int] = []
    for p in range(255):
        x_inv = GF_EXP[(-11 * p) % 255]
        if _poly_eval(lam, x_inv) == 0:
            err_degs.append(p)

    if len(err_degs) != deg:
        return None

    # Reject if any error location falls inside the virtual fill [0, q) (SYNC-032).
    for p in err_degs:
        idx = 254 - p
        if idx < q:
            return None

    # Error evaluator polynomial Omega(x) = (S(x) * Lambda(x)) mod x^{2E}.
    omega = [0] * two_e
    for i in range(two_e):
        s_i = synd[i]
        if s_i == 0:
            continue
        for j, l_j in enumerate(lam):
            if i + j < two_e:
                omega[i + j] ^= gf_mul(s_i, l_j)

    # Formal derivative Lambda'(x) in GF(2^8).
    lam_prime = [lam[i] if (i % 2 == 1) else 0 for i in range(1, len(lam))]
    # Wait: term i (odd) in Lambda(x) becomes lam[i] * x^{i-1}.
    lam_deriv = [0] * max(1, len(lam) - 1)
    for i in range(1, len(lam), 2):
        lam_deriv[i - 1] = lam[i]
    del lam_prime

    # Forney's formula: Y_k = X_k^(1 - b0) * Omega(X_k^-1) / Lambda'(X_k^-1)
    for p in err_degs:
        x_inv = GF_EXP[(-11 * p) % 255]
        num = _poly_eval(omega, x_inv)
        den = _poly_eval(lam_deriv, x_inv)
        if den == 0:
            return None
        scale = GF_EXP[(11 * p * (1 - b0)) % 255]
        mag = gf_mul(scale, gf_div(num, den))
        if mag == 0:
            return None
        cw[254 - p] ^= mag

    # Verify all syndromes are zero after correction.
    if any(s != 0 for s in _rs_syndromes(cw, e)):
        return None

    corrected_info = [CONV_TO_DUAL[sym] for sym in cw[q:k]]
    return (corrected_info, deg)


def rs_encode_block(
    data: bytes, e: int, interleave: int, virtual_fill: int, out_len: int | None = None
) -> dict[str, Any]:
    assert e in VALID_E
    assert interleave in VALID_I
    k = 255 - 2 * e
    assert 0 <= virtual_fill < k

    info_len = (k - virtual_fill) * interleave
    codeblock_len = (255 - virtual_fill) * interleave

    if len(data) != info_len:
        return {"ok": False, "error": "LengthMismatch"}
    if out_len is not None and out_len < codeblock_len:
        return {"ok": False, "error": "BufferTooSmall", "needed": codeblock_len}

    out = bytearray(codeblock_len)
    out[:info_len] = data
    two_e = 2 * e
    for m in range(interleave):
        info_m = [data[j * interleave + m] for j in range(k - virtual_fill)]
        check_m = _rs_encode_codeword_dual(info_m, e)
        for j in range(two_e):
            out[info_len + j * interleave + m] = check_m[j]

    return {"ok": True, "output_hex": out.hex().upper()}


def rs_decode_block(
    data: bytes, e: int, interleave: int, virtual_fill: int, out_len: int | None = None
) -> dict[str, Any]:
    assert e in VALID_E
    assert interleave in VALID_I
    k = 255 - 2 * e
    assert 0 <= virtual_fill < k

    info_len = (k - virtual_fill) * interleave
    codeblock_len = (255 - virtual_fill) * interleave

    if len(data) != codeblock_len:
        return {"ok": False, "error": "LengthMismatch"}
    if out_len is not None and out_len < info_len:
        return {"ok": False, "error": "BufferTooSmall", "needed": info_len}

    out = bytearray(info_len)
    total_corrected = 0
    for m in range(interleave):
        rx_m = [data[j * interleave + m] for j in range(255 - virtual_fill)]
        res = _rs_decode_codeword_dual(rx_m, e, virtual_fill)
        if res is None:
            return {"ok": False, "error": "Malformed"}
        info_m, corr_m = res
        total_corrected += corr_m
        for j in range(k - virtual_fill):
            out[j * interleave + m] = info_m[j]

    return {
        "ok": True,
        "output_hex": out.hex().upper(),
        "corrected_symbols": total_corrected,
    }


# ---------------------------------------------------------------------------
# Basic Convolutional Code (r=1/2, K=7) — CCSDS 131.0-B-6 §4.3 & Fig. 4-1
# G1 = 171_8 (1111001_2), G2 = 133_8 (1011011_2) with G2 inversion
# ---------------------------------------------------------------------------

CONV_G1 = 0o171
CONV_G2 = 0o133


def _parity7(v: int) -> int:
    return bin(v).count("1") & 1


# Precompute state transitions: (state, inp_bit) -> (next_state, sym_pair_2bits)
_CONV_NEXT = [[(0, 0), (0, 0)] for _ in range(64)]
for _s in range(64):
    for _b in (0, 1):
        _reg = (_b << 6) | _s
        _c1 = _parity7(_reg & CONV_G1)
        _c2 = _parity7(_reg & CONV_G2) ^ 1
        _ns = (_reg >> 1) & 0x3F
        _CONV_NEXT[_s][_b] = (_ns, (_c1 << 1) | _c2)


def _conv_encode_raw_bytes(data: bytes) -> bytes:
    state = 0
    out = bytearray(2 * len(data))
    out_idx = 0
    for byte in data:
        # High nibble (bits 7..4) -> first output octet
        acc = 0
        for shift in (7, 6, 5, 4):
            b = (byte >> shift) & 1
            state, sym = _CONV_NEXT[state][b]
            acc = (acc << 2) | sym
        out[out_idx] = acc
        out_idx += 1
        # Low nibble (bits 3..0) -> second output octet
        acc = 0
        for shift in (3, 2, 1, 0):
            b = (byte >> shift) & 1
            state, sym = _CONV_NEXT[state][b]
            acc = (acc << 2) | sym
        out[out_idx] = acc
        out_idx += 1
    return bytes(out)


def conv_encode(data: bytes, out_len: int | None = None) -> dict[str, Any]:
    needed = 2 * len(data)
    if out_len is not None and out_len < needed:
        return {"ok": False, "error": "BufferTooSmall", "needed": needed}
    return {"ok": True, "output_hex": _conv_encode_raw_bytes(data).hex().upper()}


def conv_encode_terminated(data: bytes, out_len: int | None = None) -> dict[str, Any]:
    needed = 2 * (len(data) + 1)
    if out_len is not None and out_len < needed:
        return {"ok": False, "error": "BufferTooSmall", "needed": needed}
    encoded = _conv_encode_raw_bytes(data + b"\x00")
    return {"ok": True, "output_hex": encoded.hex().upper()}


def _hamming2(a: int, b: int) -> int:
    x = a ^ b
    return (x & 1) + ((x >> 1) & 1)


def conv_decode_terminated(
    symbols: bytes, out_len: int | None = None
) -> dict[str, Any]:
    if len(symbols) < 2:
        return {"ok": False, "error": "Incomplete"}
    if len(symbols) % 2 != 0:
        return {"ok": False, "error": "LengthMismatch"}

    needed = len(symbols) // 2 - 1
    if out_len is not None and out_len < needed:
        return {"ok": False, "error": "BufferTooSmall", "needed": needed}

    # Unpack 2-bit symbol pairs MSB first.
    pairs: list[int] = []
    for byte in symbols:
        pairs.append((byte >> 6) & 3)
        pairs.append((byte >> 4) & 3)
        pairs.append((byte >> 2) & 3)
        pairs.append(byte & 3)

    num_steps = len(pairs)
    inf = 10**9
    pm = [inf] * 64
    pm[0] = 0
    # Store predecessor state and input bit for each (step, next_state).
    prev_state: list[list[int]] = []
    prev_bit: list[list[int]] = []

    for rx_pair in pairs:
        new_pm = [inf] * 64
        ps = [0] * 64
        pb = [0] * 64
        for s in range(64):
            cost_s = pm[s]
            if cost_s >= inf:
                continue
            for b in (0, 1):
                ns, exp_pair = _CONV_NEXT[s][b]
                cand = cost_s + _hamming2(rx_pair, exp_pair)
                if cand < new_pm[ns]:
                    new_pm[ns] = cand
                    ps[ns] = s
                    pb[ns] = b
        pm = new_pm
        prev_state.append(ps)
        prev_bit.append(pb)

    # Terminated stream ends in state 0.
    bits = [0] * num_steps
    cur = 0
    for t in range(num_steps - 1, -1, -1):
        bits[t] = prev_bit[t][cur]
        cur = prev_state[t][cur]

    # Discard the trailing 8 flush bits and pack MSB first.
    out = bytearray(needed)
    for i in range(needed):
        val = 0
        base = i * 8
        for bit_idx in range(8):
            val = (val << 1) | bits[base + bit_idx]
        out[i] = val

    return {"ok": True, "output_hex": out.hex().upper()}


# ---------------------------------------------------------------------------
# Case evaluator
# ---------------------------------------------------------------------------


def eval_case(case: dict[str, Any]) -> dict[str, Any]:
    op = case["operation"]
    cfg = case.get("config") or {}
    inp = bytes.fromhex(case.get("input_hex") or "")
    out_len = cfg.get("out_len")

    if op == "rs_encode":
        return rs_encode_block(
            inp,
            e=cfg["e"],
            interleave=cfg["interleave"],
            virtual_fill=cfg["virtual_fill"],
            out_len=out_len,
        )
    if op == "rs_decode":
        return rs_decode_block(
            inp,
            e=cfg["e"],
            interleave=cfg["interleave"],
            virtual_fill=cfg["virtual_fill"],
            out_len=out_len,
        )
    if op == "conv_encode":
        return conv_encode(inp, out_len=out_len)
    if op == "conv_encode_terminated":
        return conv_encode_terminated(inp, out_len=out_len)
    if op == "conv_decode_terminated":
        return conv_decode_terminated(inp, out_len=out_len)
    raise ValueError(f"Unknown operation: {op!r}")


# ---------------------------------------------------------------------------
# Built-in self-test
# ---------------------------------------------------------------------------


def selftest() -> None:
    # 1. T_al and T_al^-1 are exact inverses over all 256 octets.
    for v in range(256):
        assert DUAL_TO_CONV[CONV_TO_DUAL[v]] == v, f"T_al inverse failed at {v}"
        assert CONV_TO_DUAL[DUAL_TO_CONV[v]] == v, f"T_al_inv inverse failed at {v}"
    # Annex F Example 1: dual 0xB9 <-> conventional 0x2A (alpha^213).
    assert DUAL_TO_CONV[0xB9] == 0x2A == GF_EXP[213]

    # 2. GF(2^8) with F(x) = x^8 + x^7 + x^2 + x + 1: alpha=2 primitive (period 255)
    #    and alpha^11 primitive.
    seen = set()
    x = 1
    for _ in range(255):
        seen.add(x)
        x = _gf_mul_slow(x, 2)
    assert x == 1 and len(seen) == 255

    beta = GF_EXP[11]
    seen_b = set()
    xb = 1
    for _ in range(255):
        seen_b.add(xb)
        xb = gf_mul(xb, beta)
    assert xb == 1 and len(seen_b) == 255

    # 3. RS generator polynomials for E=16 and E=8 are self-reciprocal and match Annex G.
    g16 = RS_GEN[16]
    assert len(g16) == 33 and g16 == g16[::-1]
    annex_g16_exps = [
        0, 249, 59, 66, 4, 43, 126, 251, 97, 30, 3, 213, 50, 66, 170, 5, 24
    ]
    for i, exp_idx in enumerate(annex_g16_exps):
        assert g16[i] == GF_EXP[exp_idx], f"E=16 G_{i} mismatch"
        assert g16[32 - i] == GF_EXP[exp_idx], f"E=16 G_{32 - i} mismatch"

    g8 = RS_GEN[8]
    assert len(g8) == 17 and g8 == g8[::-1]
    annex_g8_exps = [0, 30, 230, 49, 235, 129, 81, 76, 173]
    for i, exp_idx in enumerate(annex_g8_exps):
        assert g8[i] == GF_EXP[exp_idx], f"E=8 G_{i} mismatch"
        assert g8[16 - i] == GF_EXP[exp_idx], f"E=8 G_{16 - i} mismatch"

    # 4. Convolutional encoder (G1=171_8, G2=133_8 with G2 inversion) and Viterbi
    #    decoder round-trip cleanly and correct multi-bit channel errors.
    msg = bytes((i * 37 + 13) & 0xFF for i in range(16))
    enc = bytes.fromhex(conv_encode_terminated(msg)["output_hex"])
    assert conv_decode_terminated(enc)["output_hex"] == msg.hex().upper()
    corrupted = bytearray(enc)
    for byte_pos, bit_mask in ((1, 0x80), (9, 0x10), (17, 0x04), (25, 0x01)):
        corrupted[byte_pos] ^= bit_mask
    assert conv_decode_terminated(bytes(corrupted))["output_hex"] == msg.hex().upper()


# ---------------------------------------------------------------------------
# Vector generation helpers
# ---------------------------------------------------------------------------

PROVENANCE_NOTE = (
    "Computed by the independent blind model test-vectors/models/tm_coding.py "
    "from CCSDS 131.0-B-6 (§4.3, §5.3, Annex F, Annex G) and "
    "docs/standards/tm-coding.md (TV-023)."
)


def _pattern(length: int, seed: int = 1) -> bytes:
    """Deterministic non-trivial test data."""
    return bytes(((i * 31 + seed * 17 + (i >> 3)) & 0xFF) for i in range(length))


def _corrupt_symbols(buf: bytes, positions: list[int], delta: int = 0x5A) -> bytes:
    out = bytearray(buf)
    for idx, pos in enumerate(positions):
        mask = ((delta + idx * 19) & 0xFF) or 0x01
        out[pos] ^= mask
    return bytes(out)


def _flip_bits(buf: bytes, bit_positions: list[int]) -> bytes:
    """Flip specific bit positions (0 = MSB of byte 0)."""
    out = bytearray(buf)
    for bp in bit_positions:
        out[bp // 8] ^= 1 << (7 - (bp % 8))
    return bytes(out)


def _make_case(
    case_id: str,
    requirements: list[str],
    description: str,
    operation: str,
    config: dict[str, Any],
    input_bytes: bytes,
) -> dict[str, Any]:
    case = {
        "id": case_id,
        "requirements": requirements,
        "description": description,
        "operation": operation,
        "config": config,
        "input_hex": input_bytes.hex().upper(),
    }
    case["expect"] = eval_case(case)
    return case


def _make_virtual_fill_error_input(
    info_short: bytes, e: int, q: int, vf_err_pos: int
) -> bytes:
    """Build a shortened (255 - q)-byte received codeword whose sole error lies at
    virtual-fill index vf_err_pos (< q).

    Encodes a full 255-symbol codeword with one non-zero symbol at vf_err_pos
    and info_short at [q..k), then strips the leading q symbols. When the
    decoder prepends q zeros, the discrepancy is a single symbol error inside
    the virtual fill region [0, q).
    """
    k = 255 - 2 * e
    assert 0 <= vf_err_pos < q < k
    assert len(info_short) == k - q
    full_info = bytearray(k)
    full_info[vf_err_pos] = 0xA5
    full_info[q:k] = info_short
    full_cb = bytes.fromhex(
        rs_encode_block(bytes(full_info), e=e, interleave=1, virtual_fill=0)[
            "output_hex"
        ]
    )
    return full_cb[q:]


def build_rs_255_223() -> dict[str, Any]:
    e = 16
    cases: list[dict[str, Any]] = []

    # --- I = 1, q = 0 ---
    cfg1 = {"e": e, "interleave": 1, "virtual_fill": 0}
    zeros = bytes(223)
    ones = bytes([0xFF] * 223)
    pat1 = _pattern(223, seed=1)

    cases.append(
        _make_case(
            "rs223-encode-i1-zeros",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,223) I=1 encode all-zero information block",
            "rs_encode",
            cfg1,
            zeros,
        )
    )
    cb_zeros = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs223-decode-i1-zeros-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=1 clean decode of all-zero codeblock",
            "rs_decode",
            cfg1,
            cb_zeros,
        )
    )

    cases.append(
        _make_case(
            "rs223-encode-i1-ones",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,223) I=1 encode all-0xFF information block",
            "rs_encode",
            cfg1,
            ones,
        )
    )
    cb_ones = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs223-decode-i1-ones-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=1 clean decode of all-0xFF codeblock",
            "rs_decode",
            cfg1,
            cb_ones,
        )
    )

    cases.append(
        _make_case(
            "rs223-encode-i1-pattern",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,223) I=1 encode patterned 223-octet information block",
            "rs_encode",
            cfg1,
            pat1,
        )
    )
    cb_pat1 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs223-decode-i1-pattern-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=1 clean decode of patterned codeblock",
            "rs_decode",
            cfg1,
            cb_pat1,
        )
    )

    cases.append(
        _make_case(
            "rs223-decode-i1-1err",
            ["SYNC-029", "SYNC-032"],
            "RS(255,223) I=1 correct 1 symbol error in information region",
            "rs_decode",
            cfg1,
            _corrupt_symbols(cb_pat1, [42]),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 1

    err16_pos = [0, 15, 31, 47, 63, 79, 95, 111, 127, 143, 159, 175, 191, 207, 223, 254]
    cases.append(
        _make_case(
            "rs223-decode-i1-16err",
            ["SYNC-029", "SYNC-032"],
            "RS(255,223) I=1 correct maximum 16 symbol errors across info and check symbols",
            "rs_decode",
            cfg1,
            _corrupt_symbols(cb_pat1, err16_pos),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 16

    err17_pos = err16_pos + [100]
    cases.append(
        _make_case(
            "rs223-decode-i1-17err-malformed",
            ["SYNC-029", "SYNC-032"],
            "RS(255,223) I=1 reject 17 symbol errors (exceeds E=16) with Malformed",
            "rs_decode",
            cfg1,
            _corrupt_symbols(cb_pat1, err17_pos),
        )
    )
    assert cases[-1]["expect"] == {"ok": False, "error": "Malformed"}

    # --- I = 2, q = 0 ---
    cfg2 = {"e": e, "interleave": 2, "virtual_fill": 0}
    pat2 = _pattern(223 * 2, seed=2)
    cases.append(
        _make_case(
            "rs223-encode-i2-pattern",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,223) I=2 interleaved encode (446 -> 510 octets)",
            "rs_encode",
            cfg2,
            pat2,
        )
    )
    cb_pat2 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs223-decode-i2-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=2 clean interleaved decode",
            "rs_decode",
            cfg2,
            cb_pat2,
        )
    )
    cases.append(
        _make_case(
            "rs223-decode-i2-burst32",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=2 correct 32-symbol consecutive burst (16 errors per codeword)",
            "rs_decode",
            cfg2,
            _corrupt_symbols(cb_pat2, list(range(100, 132))),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 32

    cases.append(
        _make_case(
            "rs223-decode-i2-burst33-malformed",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=2 reject 33-symbol consecutive burst (17 errors in codeword 0)",
            "rs_decode",
            cfg2,
            _corrupt_symbols(cb_pat2, list(range(100, 133))),
        )
    )
    assert cases[-1]["expect"] == {"ok": False, "error": "Malformed"}

    # --- I = 5, q = 0 (standard 1115 -> 1275 codeblock) ---
    cfg5 = {"e": e, "interleave": 5, "virtual_fill": 0}
    pat5 = _pattern(223 * 5, seed=5)
    cases.append(
        _make_case(
            "rs223-encode-i5-standard",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,223) I=5 standard codeblock encode (1115 -> 1275 octets)",
            "rs_encode",
            cfg5,
            pat5,
        )
    )
    cb_pat5 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs223-decode-i5-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=5 clean decode of standard 1275-octet codeblock",
            "rs_decode",
            cfg5,
            cb_pat5,
        )
    )
    cases.append(
        _make_case(
            "rs223-decode-i5-burst80",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=5 correct 80-symbol consecutive burst (16 errors per codeword)",
            "rs_decode",
            cfg5,
            _corrupt_symbols(cb_pat5, list(range(200, 280))),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 80

    # --- I = 8, q = 0 ---
    cfg8 = {"e": e, "interleave": 8, "virtual_fill": 0}
    pat8 = _pattern(223 * 8, seed=8)
    cases.append(
        _make_case(
            "rs223-encode-i8-pattern",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,223) I=8 interleaved encode (1784 -> 2040 octets)",
            "rs_encode",
            cfg8,
            pat8,
        )
    )
    cb_pat8 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs223-decode-i8-errors",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=8 correct 16 errors across interleaved codewords",
            "rs_decode",
            cfg8,
            _corrupt_symbols(cb_pat8, [0, 9, 18, 27, 36, 45, 54, 63, 1800, 1801, 1802, 1803, 1804, 1805, 1806, 1807]),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 16

    # --- Shortened codeblock: virtual_fill = 100, I = 1 (123 -> 155 octets) ---
    cfg_vf = {"e": e, "interleave": 1, "virtual_fill": 100}
    pat_vf = _pattern(223 - 100, seed=11)
    cases.append(
        _make_case(
            "rs223-encode-i1-vf100",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,223) I=1 shortened encode with virtual_fill=100 (123 -> 155 octets)",
            "rs_encode",
            cfg_vf,
            pat_vf,
        )
    )
    cb_vf = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs223-decode-i1-vf100-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=1 shortened clean decode with virtual_fill=100",
            "rs_decode",
            cfg_vf,
            cb_vf,
        )
    )
    vf_err16 = [0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 110, 125, 154]
    cases.append(
        _make_case(
            "rs223-decode-i1-vf100-16err",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=1 shortened decode correcting 16 symbol errors with virtual_fill=100",
            "rs_decode",
            cfg_vf,
            _corrupt_symbols(cb_vf, vf_err16),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 16

    vf_corrupt = _make_virtual_fill_error_input(pat_vf, e=e, q=100, vf_err_pos=37)
    cases.append(
        _make_case(
            "rs223-decode-i1-vf100-err-in-vf-malformed",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,223) I=1 reject error whose location falls inside virtual fill [0, 100)",
            "rs_decode",
            cfg_vf,
            vf_corrupt,
        )
    )
    assert cases[-1]["expect"] == {"ok": False, "error": "Malformed"}

    # --- LengthMismatch and BufferTooSmall ---
    cases.append(
        _make_case(
            "rs223-encode-err-length-mismatch",
            ["SYNC-030", "SYNC-032"],
            "RS(255,223) I=1 encode rejects wrong input length (222 != 223) with LengthMismatch",
            "rs_encode",
            cfg1,
            pat1[:-1],
        )
    )
    cases.append(
        _make_case(
            "rs223-encode-err-buffer-too-small",
            ["SYNC-030", "SYNC-032"],
            "RS(255,223) I=1 encode rejects undersized output buffer (254 < 255) with BufferTooSmall",
            "rs_encode",
            {"e": e, "interleave": 1, "virtual_fill": 0, "out_len": 254},
            pat1,
        )
    )
    cases.append(
        _make_case(
            "rs223-decode-err-length-mismatch",
            ["SYNC-032"],
            "RS(255,223) I=1 decode rejects wrong input length (254 != 255) with LengthMismatch",
            "rs_decode",
            cfg1,
            cb_pat1[:-1],
        )
    )
    cases.append(
        _make_case(
            "rs223-decode-err-buffer-too-small",
            ["SYNC-032"],
            "RS(255,223) I=1 decode rejects undersized output buffer (222 < 223) with BufferTooSmall",
            "rs_decode",
            {"e": e, "interleave": 1, "virtual_fill": 0, "out_len": 222},
            cb_pat1,
        )
    )

    return {
        "kind": "codec",
        "standard": "131.0-B-6",
        "provenance": "hand-derived",
        "provenance_note": PROVENANCE_NOTE,
        "cases": cases,
    }


def build_rs_255_239() -> dict[str, Any]:
    e = 8
    cases: list[dict[str, Any]] = []

    # --- I = 1, q = 0 ---
    cfg1 = {"e": e, "interleave": 1, "virtual_fill": 0}
    zeros = bytes(239)
    pat1 = _pattern(239, seed=3)

    cases.append(
        _make_case(
            "rs239-encode-i1-zeros",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,239) I=1 encode all-zero information block",
            "rs_encode",
            cfg1,
            zeros,
        )
    )
    cb_zeros = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs239-decode-i1-zeros-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,239) I=1 clean decode of all-zero codeblock",
            "rs_decode",
            cfg1,
            cb_zeros,
        )
    )

    cases.append(
        _make_case(
            "rs239-encode-i1-pattern",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,239) I=1 encode patterned 239-octet information block",
            "rs_encode",
            cfg1,
            pat1,
        )
    )
    cb_pat1 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs239-decode-i1-pattern-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,239) I=1 clean decode of patterned codeblock",
            "rs_decode",
            cfg1,
            cb_pat1,
        )
    )

    cases.append(
        _make_case(
            "rs239-decode-i1-1err",
            ["SYNC-029", "SYNC-032"],
            "RS(255,239) I=1 correct 1 symbol error",
            "rs_decode",
            cfg1,
            _corrupt_symbols(cb_pat1, [77]),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 1

    err8_pos = [0, 35, 70, 105, 140, 175, 238, 254]
    cases.append(
        _make_case(
            "rs239-decode-i1-8err",
            ["SYNC-029", "SYNC-032"],
            "RS(255,239) I=1 correct maximum 8 symbol errors across info and check symbols",
            "rs_decode",
            cfg1,
            _corrupt_symbols(cb_pat1, err8_pos),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 8

    err9_pos = err8_pos + [120]
    cases.append(
        _make_case(
            "rs239-decode-i1-9err-malformed",
            ["SYNC-029", "SYNC-032"],
            "RS(255,239) I=1 reject 9 symbol errors (exceeds E=8) with Malformed",
            "rs_decode",
            cfg1,
            _corrupt_symbols(cb_pat1, err9_pos),
        )
    )
    assert cases[-1]["expect"] == {"ok": False, "error": "Malformed"}

    # --- I = 2, q = 0 ---
    cfg2 = {"e": e, "interleave": 2, "virtual_fill": 0}
    pat2 = _pattern(239 * 2, seed=4)
    cases.append(
        _make_case(
            "rs239-encode-i2-pattern",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,239) I=2 interleaved encode (478 -> 510 octets)",
            "rs_encode",
            cfg2,
            pat2,
        )
    )
    cb_pat2 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs239-decode-i2-burst16",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,239) I=2 correct 16-symbol consecutive burst (8 errors per codeword)",
            "rs_decode",
            cfg2,
            _corrupt_symbols(cb_pat2, list(range(60, 76))),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 16

    cases.append(
        _make_case(
            "rs239-decode-i2-burst17-malformed",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,239) I=2 reject 17-symbol consecutive burst (9 errors in codeword 0)",
            "rs_decode",
            cfg2,
            _corrupt_symbols(cb_pat2, list(range(60, 77))),
        )
    )
    assert cases[-1]["expect"] == {"ok": False, "error": "Malformed"}

    # --- Shortened: virtual_fill = 50, I = 1 (189 -> 205 octets) ---
    cfg_vf = {"e": e, "interleave": 1, "virtual_fill": 50}
    pat_vf = _pattern(239 - 50, seed=7)
    cases.append(
        _make_case(
            "rs239-encode-i1-vf50",
            ["SYNC-029", "SYNC-030", "SYNC-031"],
            "RS(255,239) I=1 shortened encode with virtual_fill=50 (189 -> 205 octets)",
            "rs_encode",
            cfg_vf,
            pat_vf,
        )
    )
    cb_vf = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "rs239-decode-i1-vf50-clean",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,239) I=1 shortened clean decode with virtual_fill=50",
            "rs_decode",
            cfg_vf,
            cb_vf,
        )
    )
    cases.append(
        _make_case(
            "rs239-decode-i1-vf50-8err",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,239) I=1 shortened decode correcting 8 symbol errors with virtual_fill=50",
            "rs_decode",
            cfg_vf,
            _corrupt_symbols(cb_vf, [0, 25, 50, 75, 100, 125, 188, 204]),
        )
    )
    assert cases[-1]["expect"]["ok"] and cases[-1]["expect"]["corrected_symbols"] == 8

    cases.append(
        _make_case(
            "rs239-decode-i1-vf50-err-in-vf-malformed",
            ["SYNC-029", "SYNC-031", "SYNC-032"],
            "RS(255,239) I=1 reject error whose location falls inside virtual fill [0, 50)",
            "rs_decode",
            cfg_vf,
            _make_virtual_fill_error_input(pat_vf, e=e, q=50, vf_err_pos=19),
        )
    )
    assert cases[-1]["expect"] == {"ok": False, "error": "Malformed"}

    # --- LengthMismatch and BufferTooSmall ---
    cases.append(
        _make_case(
            "rs239-encode-err-length-mismatch",
            ["SYNC-030", "SYNC-032"],
            "RS(255,239) I=1 encode rejects wrong input length (240 != 239) with LengthMismatch",
            "rs_encode",
            cfg1,
            pat1 + b"\x00",
        )
    )
    cases.append(
        _make_case(
            "rs239-encode-err-buffer-too-small",
            ["SYNC-030", "SYNC-032"],
            "RS(255,239) I=1 encode rejects undersized output buffer (254 < 255) with BufferTooSmall",
            "rs_encode",
            {"e": e, "interleave": 1, "virtual_fill": 0, "out_len": 254},
            pat1,
        )
    )
    cases.append(
        _make_case(
            "rs239-decode-err-length-mismatch",
            ["SYNC-032"],
            "RS(255,239) I=1 decode rejects wrong input length (256 != 255) with LengthMismatch",
            "rs_decode",
            cfg1,
            cb_pat1 + b"\x00",
        )
    )
    cases.append(
        _make_case(
            "rs239-decode-err-buffer-too-small",
            ["SYNC-032"],
            "RS(255,239) I=1 decode rejects undersized output buffer (238 < 239) with BufferTooSmall",
            "rs_decode",
            {"e": e, "interleave": 1, "virtual_fill": 0, "out_len": 238},
            cb_pat1,
        )
    )

    return {
        "kind": "codec",
        "standard": "131.0-B-6",
        "provenance": "hand-derived",
        "provenance_note": PROVENANCE_NOTE,
        "cases": cases,
    }


def build_conv_r12_k7() -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    # --- Empty input ---
    cases.append(
        _make_case(
            "conv-encode-empty",
            ["SYNC-033"],
            "Convolutional r=1/2 K=7 raw encode of empty input",
            "conv_encode",
            {},
            b"",
        )
    )
    cases.append(
        _make_case(
            "conv-encode-term-empty",
            ["SYNC-033"],
            "Convolutional r=1/2 K=7 terminated encode of empty input (1 flush octet -> 2 symbol octets)",
            "conv_encode_terminated",
            {},
            b"",
        )
    )
    sym_empty = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "conv-decode-term-empty",
            ["SYNC-034"],
            "Convolutional r=1/2 K=7 Viterbi decode of empty terminated stream",
            "conv_decode_terminated",
            {},
            sym_empty,
        )
    )

    # --- 1-byte inputs: 0x00, 0xFF, 0xA5 ---
    for tag, val in (("00", b"\x00"), ("ff", b"\xFF"), ("a5", b"\xA5")):
        cases.append(
            _make_case(
                f"conv-encode-1b-{tag}",
                ["SYNC-033"],
                f"Convolutional r=1/2 K=7 raw encode of single octet 0x{tag.upper()}",
                "conv_encode",
                {},
                val,
            )
        )
        cases.append(
            _make_case(
                f"conv-encode-term-1b-{tag}",
                ["SYNC-033"],
                f"Convolutional r=1/2 K=7 terminated encode of single octet 0x{tag.upper()}",
                "conv_encode_terminated",
                {},
                val,
            )
        )
        sym = bytes.fromhex(cases[-1]["expect"]["output_hex"])
        cases.append(
            _make_case(
                f"conv-decode-term-1b-{tag}-clean",
                ["SYNC-034"],
                f"Convolutional r=1/2 K=7 clean Viterbi decode of 0x{tag.upper()}",
                "conv_decode_terminated",
                {},
                sym,
            )
        )

    # --- 8-byte payload ---
    msg8 = bytes.fromhex("0123456789ABCDEF")
    cases.append(
        _make_case(
            "conv-encode-8b",
            ["SYNC-033"],
            "Convolutional r=1/2 K=7 raw encode of 8-octet payload",
            "conv_encode",
            {},
            msg8,
        )
    )
    cases.append(
        _make_case(
            "conv-encode-term-8b",
            ["SYNC-033"],
            "Convolutional r=1/2 K=7 terminated encode of 8-octet payload",
            "conv_encode_terminated",
            {},
            msg8,
        )
    )
    sym8 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "conv-decode-term-8b-clean",
            ["SYNC-034"],
            "Convolutional r=1/2 K=7 clean Viterbi decode of 8-octet payload",
            "conv_decode_terminated",
            {},
            sym8,
        )
    )
    # 1-bit, 2-bit, 3-bit, 4-bit spaced channel error correction on 8-byte payload
    # sym8 has 18 octets = 144 channel symbol bits.
    for count, bit_pos in (
        (1, [20]),
        (2, [16, 80]),
        (3, [12, 56, 104]),
        (4, [8, 40, 76, 112]),
    ):
        cases.append(
            _make_case(
                f"conv-decode-term-8b-{count}bit-err",
                ["SYNC-034"],
                f"Convolutional r=1/2 K=7 Viterbi decode correcting {count} spaced channel bit error(s) on 8-octet payload",
                "conv_decode_terminated",
                {},
                _flip_bits(sym8, bit_pos),
            )
        )
        assert cases[-1]["expect"] == {"ok": True, "output_hex": msg8.hex().upper()}

    # --- 32-byte payload ---
    msg32 = _pattern(32, seed=9)
    cases.append(
        _make_case(
            "conv-encode-32b",
            ["SYNC-033"],
            "Convolutional r=1/2 K=7 raw encode of 32-octet payload",
            "conv_encode",
            {},
            msg32,
        )
    )
    cases.append(
        _make_case(
            "conv-encode-term-32b",
            ["SYNC-033"],
            "Convolutional r=1/2 K=7 terminated encode of 32-octet payload",
            "conv_encode_terminated",
            {},
            msg32,
        )
    )
    sym32 = bytes.fromhex(cases[-1]["expect"]["output_hex"])
    cases.append(
        _make_case(
            "conv-decode-term-32b-clean",
            ["SYNC-034"],
            "Convolutional r=1/2 K=7 clean Viterbi decode of 32-octet payload",
            "conv_decode_terminated",
            {},
            sym32,
        )
    )
    # sym32 has 66 octets = 528 channel symbol bits; flip 4 well-spaced bits.
    cases.append(
        _make_case(
            "conv-decode-term-32b-4bit-err",
            ["SYNC-034"],
            "Convolutional r=1/2 K=7 Viterbi decode correcting 4 spaced channel bit errors on 32-octet payload",
            "conv_decode_terminated",
            {},
            _flip_bits(sym32, [24, 152, 296, 440]),
        )
    )
    assert cases[-1]["expect"] == {"ok": True, "output_hex": msg32.hex().upper()}

    # --- Error cases ---
    cases.append(
        _make_case(
            "conv-encode-err-buffer-too-small",
            ["SYNC-033"],
            "Convolutional raw encode rejects undersized output buffer (15 < 16) with BufferTooSmall",
            "conv_encode",
            {"out_len": 15},
            msg8,
        )
    )
    cases.append(
        _make_case(
            "conv-encode-term-err-buffer-too-small",
            ["SYNC-033"],
            "Convolutional terminated encode rejects undersized output buffer (17 < 18) with BufferTooSmall",
            "conv_encode_terminated",
            {"out_len": 17},
            msg8,
        )
    )
    cases.append(
        _make_case(
            "conv-decode-term-err-incomplete-0",
            ["SYNC-034"],
            "Convolutional Viterbi decode rejects 0-octet symbol input with Incomplete",
            "conv_decode_terminated",
            {},
            b"",
        )
    )
    cases.append(
        _make_case(
            "conv-decode-term-err-incomplete-1",
            ["SYNC-034"],
            "Convolutional Viterbi decode rejects 1-octet symbol input with Incomplete",
            "conv_decode_terminated",
            {},
            b"\x55",
        )
    )
    cases.append(
        _make_case(
            "conv-decode-term-err-length-mismatch-odd",
            ["SYNC-034"],
            "Convolutional Viterbi decode rejects odd-length (>=3) symbol input with LengthMismatch",
            "conv_decode_terminated",
            {},
            b"\x55\x55\x55",
        )
    )
    cases.append(
        _make_case(
            "conv-decode-term-err-buffer-too-small",
            ["SYNC-034"],
            "Convolutional Viterbi decode rejects undersized output buffer (7 < 8) with BufferTooSmall",
            "conv_decode_terminated",
            {"out_len": 7},
            sym8,
        )
    )

    return {
        "kind": "codec",
        "standard": "131.0-B-6",
        "provenance": "hand-derived",
        "provenance_note": PROVENANCE_NOTE,
        "cases": cases,
    }


def _render_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, indent=2) + "\n"


def _generated_files() -> dict[str, dict[str, Any]]:
    return {
        "rs_255_223.json": build_rs_255_223(),
        "rs_255_239.json": build_rs_255_239(),
        "conv_r12_k7.json": build_conv_r12_k7(),
    }


def cmd_write(out_dir: pathlib.Path) -> int:
    selftest()
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, doc in _generated_files().items():
        path = out_dir / name
        path.write_text(_render_json(doc), encoding="utf-8")
        print(f"wrote {path} ({len(doc['cases'])} cases)")
    return 0


def cmd_check(files: list[pathlib.Path]) -> int:
    selftest()
    expected_files = _generated_files()
    ok = True
    for path in files:
        text = path.read_text(encoding="utf-8")
        doc = json.loads(text)
        live_count = 0
        for case in doc.get("cases", []):
            if case.get("superseded") is not None:
                continue
            live_count += 1
            actual = eval_case(case)
            if actual != case["expect"]:
                print(
                    f"MISMATCH in {path} case {case['id']}:\n"
                    f"  expected: {case['expect']}\n"
                    f"  actual:   {actual}",
                    file=sys.stderr,
                )
                ok = False
        if path.name in expected_files:
            expected_text = _render_json(expected_files[path.name])
            if text != expected_text:
                print(
                    f"MISMATCH in {path}: file content differs from --write output",
                    file=sys.stderr,
                )
                ok = False
        if ok:
            print(f"ok {path} ({live_count} live cases verified)")
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "--write":
        out_dir = (
            pathlib.Path(argv[2])
            if len(argv) >= 3
            else pathlib.Path("test-vectors/tm-coding")
        )
        return cmd_write(out_dir)
    if len(argv) >= 3 and argv[1] == "--check":
        return cmd_check([pathlib.Path(p) for p in argv[2:]])
    print(
        "Usage:\n"
        "  python3 -I test-vectors/models/tm_coding.py --write [dir]\n"
        "  python3 -I test-vectors/models/tm_coding.py --check <files...>",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
