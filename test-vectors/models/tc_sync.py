"""Independent model of TC synchronization and channel coding (BCH(63,56), CLTU, and the TC
255-bit pseudo-randomizer) for the vector files under test-vectors/tc-sync/
(SYNC-021...SYNC-028, TV-023).

Sources: CCSDS 231.0-B-4: section 3 (BCH(63,56) modified code: codeword structure, generator
polynomial, encoding, fill octets, decoding modes), section 5 (CLTU format: Start Sequence,
Encoded Data, Tail Sequence, reception procedure), section 6 (TC 255-bit pseudo-randomizer:
polynomial, all-ones seed, first 40 bits), and Table 8-2 (managed parameters and Start Sequence
error tolerance). Requirements, operations, and error kinds come from docs/standards/tc-sync.md
(SYNC-021 to SYNC-028) and docs/07-test-vectors.md.

This program was written blind (TV-023): by an agent that had not read any implementation
(crates/, include/, fuzz/, exerciser/, refapp/), from the Blue Book and docs/ only. For the
file layout and house style, the author also read test-vectors/models/sync.py and
test-vectors/schema/codec.schema.json, nothing else. It must stay independent of the Rust code:
never port code from it, and never change the model to agree with it. When a model and an
implementation disagree, the Blue Book decides.

The model holds parameters and code, never Blue Book text.

Usage, from the repository root:

    python3 -I test-vectors/models/tc_sync.py --check test-vectors/tc-sync/*.json
    python3 -I test-vectors/models/tc_sync.py --write [dir]   # regenerate every file

--check replays every live case through the model, compares expected outputs, and compares each
file with what the generator writes; it exits 1 on any difference. --write regenerates the
files, and is for files that are not released yet (TV-021).
"""
import json
import os
import sys

# --------------------------------------------------------------------------------------------
# Bits and hex helpers
# --------------------------------------------------------------------------------------------


def bits_of(data):
    """The octets as a list of bits, most significant bit of each octet first."""
    return [(b >> (7 - i)) & 1 for b in data for i in range(8)]


def bytes_of(bits):
    """The bits as octets; the number of bits must be a multiple of 8."""
    assert len(bits) % 8 == 0
    out = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for b in bits[i:i + 8]:
            v = (v << 1) | b
        out.append(v)
    return bytes(out)


def bits_from_text(text):
    return [int(c) for c in text if c in "01"]


def hexs(data):
    return bytes(data).hex().upper()


def flip_bit(data, pos):
    """Returns a copy of `data` with bit `pos` (0 = MSB of octet 0) inverted."""
    out = bytearray(data)
    out[pos // 8] ^= 1 << (7 - (pos % 8))
    return bytes(out)


def flip_bits(data, positions):
    out = bytes(data)
    for p in positions:
        out = flip_bit(out, p)
    return out


def popcount(x):
    return bin(x).count("1")


def hamming_bytes(a, b):
    assert len(a) == len(b)
    return sum(popcount(x ^ y) for x, y in zip(a, b))


def lcg_bytes(n, seed):
    """n deterministic octets (a 32-bit linear congruential generator, high byte)."""
    x = seed & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        out.append(x >> 24)
    return bytes(out)


# --------------------------------------------------------------------------------------------
# Constants (CCSDS 231.0-B-4 sections 3, 5, 6)
# --------------------------------------------------------------------------------------------

# Generator polynomial g(x) = x^7 + x^6 + x^2 + 1 = (x + 1)(x^6 + x + 1) (231.0 3.3.2).
BCH_POLY = 0b11000101  # 0xC5

# Tail sequence syndrome: x^6 + x + 1 (231.0 5.2.4.1).
TAIL_SYNDROME = 0x43

# CLTU Start Sequence (231.0 5.2.2.2) and Tail Sequence (231.0 5.2.4.1).
START_SEQ_BITS = bits_from_text("1110 1011 1001 0000")
START_SEQ = bytes_of(START_SEQ_BITS)
assert START_SEQ == bytes([0xEB, 0x90])

TAIL_SEQ = bytes([0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0xC5, 0x79])

# Fill octet (231.0 3.4.2): alternating 01010101.
FILL_OCTET = 0x55

# TC pseudo-randomizer (231.0 6.2): h(x) = x^8 + x^6 + x^4 + x^3 + x^2 + x + 1, seed all ones.
TC_RAND_EXPS = (8, 6, 4, 3, 2, 1)
TC_RAND_SEED = bits_from_text("11111111")
TC_RAND_PERIOD = 255
TC_RAND_NOTE_40 = bits_from_text("1111 1111 0011 1001 1001 1110 0101 1010 0110 1000")
assert bytes_of(TC_RAND_NOTE_40).hex().upper() == "FF399E5A68"


# --------------------------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------------------------


class Refused(Exception):
    """An input rejected by an operation."""

    def __init__(self, kind, needed=None):
        Exception.__init__(self, kind)
        self.kind = kind
        self.needed = needed


# --------------------------------------------------------------------------------------------
# TC 255-bit pseudo-randomizer (231.0-B-4 section 6, SYNC-025)
# --------------------------------------------------------------------------------------------


def tc_seq_recurrence(n):
    """First n bits via linear recurrence:
    c(0..7) = 1, c(k) = c(k-2) ^ c(k-4) ^ c(k-5) ^ c(k-6) ^ c(k-7) ^ c(k-8)."""
    m = TC_RAND_EXPS[0]
    s = list(reversed(TC_RAND_SEED))
    while len(s) < n:
        k = len(s)
        v = s[k - m]
        for e in TC_RAND_EXPS[1:]:
            v ^= s[k - m + e]
        s.append(v)
    return s[:n]


def tc_seq_register(n):
    """First n bits via an 8-stage Fibonacci shift register with taps from h(x)."""
    m = TC_RAND_EXPS[0]
    reg = list(TC_RAND_SEED)
    out = []
    for _ in range(n):
        out.append(reg[m - 1])
        fb = reg[m - 1]
        for e in TC_RAND_EXPS[1:]:
            fb ^= reg[m - e - 1]
        reg = [fb] + reg[:m - 1]
    return out


_TC_PERIOD_BITS = None


def tc_period_bits():
    global _TC_PERIOD_BITS
    if _TC_PERIOD_BITS is None:
        _TC_PERIOD_BITS = tc_seq_register(TC_RAND_PERIOD)
    return _TC_PERIOD_BITS


def randomize_tc(data):
    """XORs `data` bit-for-bit (MSB first) with the 255-bit TC pseudo-random sequence."""
    seq = tc_period_bits()
    bits = bits_of(data)
    return bytes_of([b ^ seq[i % TC_RAND_PERIOD] for i, b in enumerate(bits)])


# --------------------------------------------------------------------------------------------
# BCH(63,56) modified code (231.0-B-4 section 3, SYNC-021, SYNC-022)
# --------------------------------------------------------------------------------------------


def bch_remainder_poly(bits63):
    """Computes the degree-<7 remainder of the 63-bit polynomial (bits63[0]*x^62 + ... + bits63[62])
    modulo g(x) = x^7 + x^6 + x^2 + 1 using bit-by-bit polynomial long division."""
    assert len(bits63) == 63
    reg = 0
    for b in bits63:
        reg = (reg << 1) | b
        if reg & 0x80:
            reg ^= BCH_POLY
    return reg & 0x7F


def bch_remainder_int(val63):
    """Second independent formulation: integer polynomial division over GF(2) for a 63-bit
    integer whose MSB (bit 62) is I_0 and LSB (bit 0) is P_6."""
    rem = val63
    for shift in range(55, -1, -1):
        if (rem >> (shift + 7)) & 1:
            rem ^= BCH_POLY << shift
    return rem & 0x7F


def bch_encode(info):
    """Encodes 7 information octets (56 bits) into an 8-octet BCH(63,56) codeword (SYNC-021)."""
    if len(info) != 7:
        raise Refused("LengthMismatch")
    info_bits = bits_of(info)
    # Remainder of I(x) * x^7 mod g(x).
    parity = bch_remainder_poly(info_bits + [0] * 7)
    # Complement the 7 parity bits and place in bits 7..1 of octet 7; Filler Bit F0 (bit 0) = 0.
    comp_parity = (~parity) & 0x7F
    octet7 = (comp_parity << 1) & 0xFE
    return bytes(info) + bytes([octet7])


def bch_syndrome(codeword):
    """Computes the 7-bit syndrome of an 8-octet received codeword, ignoring Filler Bit F0."""
    assert len(codeword) == 8
    # Uncomplement the 7 parity bits (bits 7..1 of octet 7); bit 0 (F0) is ignored.
    info_bits = bits_of(codeword[:7])
    rx_parity = (codeword[7] >> 1) & 0x7F
    uncomp_parity = rx_parity ^ 0x7F
    parity_bits = [(uncomp_parity >> (6 - i)) & 1 for i in range(7)]
    return bch_remainder_poly(info_bits + parity_bits)


# Precompute single-bit error syndrome table: syndrome -> bit position in 0..62.
_SINGLE_BIT_SYNDROMES = {}
for _pos in range(63):
    _err_bits = [0] * 63
    _err_bits[_pos] = 1
    _syn = bch_remainder_poly(_err_bits)
    _SINGLE_BIT_SYNDROMES[_syn] = _pos


def bch_decode(codeword, mode):
    """Decodes an 8-octet BCH(63,56) codeword in 'error_detecting' (TED) or
    'error_correcting' (SEC) mode (SYNC-022). Returns (info_bytes, corrected_errors)."""
    if len(codeword) != 8:
        raise Refused("LengthMismatch")
    if mode not in ("error_detecting", "error_correcting"):
        raise Refused("InvalidConfig")
    syn = bch_syndrome(codeword)
    if syn == 0:
        return bytes(codeword[:7]), 0
    if mode == "error_detecting":
        raise Refused("Malformed")
    # SEC mode: correct only if syndrome matches a single-bit error position (0..62).
    if syn in _SINGLE_BIT_SYNDROMES:
        pos = _SINGLE_BIT_SYNDROMES[syn]
        corrected = flip_bit(codeword, pos)
        return bytes(corrected[:7]), 1
    raise Refused("Malformed")


# --------------------------------------------------------------------------------------------
# CLTU encode and decode (231.0-B-4 section 5, SYNC-023..SYNC-028)
# --------------------------------------------------------------------------------------------


def cltu_encode(data, randomize=False, out_len=None):
    """Encodes data into a BCH CLTU: Start Sequence + ceil(len/7) BCH codewords + Tail Sequence."""
    if len(data) == 0:
        raise Refused("LengthMismatch")
    n_cw = (len(data) + 6) // 7
    needed = 2 + 8 * n_cw + 8
    if out_len is not None and out_len < needed:
        raise Refused("BufferTooSmall", needed=needed)
    pad_len = 7 * n_cw - len(data)
    padded = bytes(data) + bytes([FILL_OCTET] * pad_len)
    if randomize:
        padded = randomize_tc(padded)
    out = bytearray(START_SEQ)
    for i in range(n_cw):
        out.extend(bch_encode(padded[7 * i:7 * (i + 1)]))
    out.extend(TAIL_SEQ)
    assert len(out) == needed
    return bytes(out)


def cltu_decode(cltu, mode="error_correcting", start_errors=0, randomize=False, out_len=None):
    """Decodes a BCH CLTU (SYNC-027)."""
    if mode not in ("error_detecting", "error_correcting"):
        raise Refused("InvalidConfig")
    if start_errors not in (0, 1):
        raise Refused("InvalidConfig")
    if mode == "error_detecting" and start_errors == 1:
        raise Refused("InvalidConfig")
    if len(cltu) < 10:
        raise Refused("Incomplete")
    s_err = hamming_bytes(cltu[:2], START_SEQ)
    if s_err > start_errors:
        raise Refused("Malformed")
    pos = 2
    decoded = bytearray()
    codewords = 0
    corrected_errors = 0
    terminated_by_rejection = False
    while pos + 8 <= len(cltu):
        cw = cltu[pos:pos + 8]
        try:
            info, errs = bch_decode(cw, mode)
        except Refused:
            terminated_by_rejection = True
            pos += 8
            break
        decoded.extend(info)
        codewords += 1
        corrected_errors += errs
        pos += 8
    if codewords == 0:
        raise Refused("Malformed")
    needed = len(decoded)
    if out_len is not None and out_len < needed:
        raise Refused("BufferTooSmall", needed=needed)
    out_bytes = bytes(decoded)
    if randomize:
        out_bytes = randomize_tc(out_bytes)
    return {
        "output_hex": hexs(out_bytes),
        "codewords": codewords,
        "start_errors": s_err,
        "corrected_errors": corrected_errors,
        "consumed": pos,
        "terminated_by_rejection": terminated_by_rejection,
    }


# --------------------------------------------------------------------------------------------
# Self-check
# --------------------------------------------------------------------------------------------


def selftest():
    # 1. TC 255-bit pseudo-randomizer: first 40 bits == FF399E5A68 and period == 255.
    assert tc_seq_recurrence(40) == TC_RAND_NOTE_40
    assert tc_seq_register(40) == TC_RAND_NOTE_40
    assert bytes_of(tc_seq_recurrence(40)).hex().upper() == "FF399E5A68"
    assert randomize_tc(bytes(5)).hex().upper() == "FF399E5A68"
    n_check = 3 * TC_RAND_PERIOD + 11
    assert tc_seq_recurrence(n_check) == tc_seq_register(n_check)

    # Exact period of 255: shift register returns to all-ones seed on step 255 and not before.
    m = TC_RAND_EXPS[0]
    reg = list(TC_RAND_SEED)
    for step in range(1, TC_RAND_PERIOD + 1):
        fb = reg[m - 1]
        for e in TC_RAND_EXPS[1:]:
            fb ^= reg[m - e - 1]
        reg = [fb] + reg[:m - 1]
        if reg == TC_RAND_SEED:
            assert step == TC_RAND_PERIOD, step
            break
    else:
        raise AssertionError("TC randomizer did not return to seed within 255 steps")
    seq3 = tc_seq_recurrence(3 * TC_RAND_PERIOD)
    assert seq3[:255] == seq3[255:510] == seq3[510:765]
    for d in range(1, TC_RAND_PERIOD):
        if TC_RAND_PERIOD % d == 0:
            assert seq3[:TC_RAND_PERIOD - d] != seq3[d:TC_RAND_PERIOD], d
    for n in (0, 1, 7, 31, 32, 33, 64, 255, 256):
        sample = lcg_bytes(n, 231 + n)
        assert randomize_tc(randomize_tc(sample)) == sample

    # 2. BCH(63,56): two independent remainder formulations agree.
    for i in range(20):
        info = lcg_bytes(7, 500 + i)
        bits63 = bits_of(info) + [0] * 7
        val63 = int.from_bytes(info, "big") << 7
        assert bch_remainder_poly(bits63) == bch_remainder_int(val63)

    # 3. 63 distinct non-zero odd-weight single-bit syndromes, none equal to TAIL_SYNDROME (0x43).
    assert len(_SINGLE_BIT_SYNDROMES) == 63
    syns = [None] * 63
    for syn, pos in _SINGLE_BIT_SYNDROMES.items():
        assert syn != 0
        assert syn != TAIL_SYNDROME
        assert popcount(syn) % 2 == 1
        syns[pos] = syn
    assert all(s is not None for s in syns)

    # All single-bit errors: rejected in TED, corrected in SEC.
    base_info = bytes.fromhex("01020304050607")
    base_cw = bch_encode(base_info)
    assert bch_decode(base_cw, "error_detecting") == (base_info, 0)
    assert bch_decode(base_cw, "error_correcting") == (base_info, 0)
    # Filler bit F0=1 ignored on decode.
    base_cw_f1 = flip_bit(base_cw, 63)
    assert bch_decode(base_cw_f1, "error_detecting") == (base_info, 0)
    assert bch_decode(base_cw_f1, "error_correcting") == (base_info, 0)
    for pos in range(63):
        corrupted = flip_bit(base_cw, pos)
        try:
            bch_decode(corrupted, "error_detecting")
            raise AssertionError("TED accepted single-bit error at %d" % pos)
        except Refused as e:
            assert e.kind == "Malformed"
        assert bch_decode(corrupted, "error_correcting") == (base_info, 1)

    # 4. All double-bit errors (1953 pairs) rejected in both TED and SEC.
    for i in range(63):
        for j in range(i + 1, 63):
            syn2 = syns[i] ^ syns[j]
            assert syn2 != 0
            assert popcount(syn2) % 2 == 0
            assert syn2 not in _SINGLE_BIT_SYNDROMES
    # Verify full decode on a comprehensive set of double-bit errors across the codeword.
    for i in range(0, 63, 3):
        for j in range(i + 1, 63, 5):
            corrupted = flip_bits(base_cw, (i, j))
            for mode in ("error_detecting", "error_correcting"):
                try:
                    bch_decode(corrupted, mode)
                    raise AssertionError("%s accepted 2-bit error (%d, %d)" % (mode, i, j))
                except Refused as e:
                    assert e.kind == "Malformed"

    # 5. All triple-bit errors (39711 triples) rejected in TED mode (non-zero odd-weight syndrome).
    for i in range(63):
        si = syns[i]
        for j in range(i + 1, 63):
            sij = si ^ syns[j]
            for k in range(j + 1, 63):
                assert (sij ^ syns[k]) != 0

    # 6. Tail Sequence C5C5C5C5C5C5C579 rejected in both TED and SEC, even with any 1-bit flip.
    assert bch_syndrome(TAIL_SEQ) == TAIL_SYNDROME
    for mode in ("error_detecting", "error_correcting"):
        try:
            bch_decode(TAIL_SEQ, mode)
            raise AssertionError("%s accepted Tail Sequence" % mode)
        except Refused as e:
            assert e.kind == "Malformed"
    for pos in range(64):
        flipped_tail = flip_bit(TAIL_SEQ, pos)
        for mode in ("error_detecting", "error_correcting"):
            try:
                bch_decode(flipped_tail, mode)
                raise AssertionError("%s accepted Tail Sequence with bit %d flipped" % (mode, pos))
            except Refused as e:
                assert e.kind == "Malformed"

    # 7. CLTU round-trip sanity check.
    for n in (1, 5, 7, 8, 14, 15):
        payload = lcg_bytes(n, 900 + n)
        for rand in (False, True):
            cltu = cltu_encode(payload, randomize=rand)
            res = cltu_decode(cltu, mode="error_correcting", start_errors=0, randomize=rand)
            expected_padded = payload + bytes([FILL_OCTET] * ((-n) % 7))
            assert res["output_hex"] == hexs(expected_padded)
            assert res["consumed"] == len(cltu)
            assert res["terminated_by_rejection"] is True
            assert res["start_errors"] == 0
            assert res["corrected_errors"] == 0


# --------------------------------------------------------------------------------------------
# Codec case runner and builders
# --------------------------------------------------------------------------------------------


class Codec:
    def __init__(self, cid, reqs, desc, op, cfg, inp):
        self.cid = cid
        self.reqs = reqs
        self.desc = desc
        self.op = op
        self.cfg = cfg
        self.inp = inp


def run_codec(op, cfg, inp):
    cfg = cfg or {}
    try:
        if op == "bch_encode":
            out = bch_encode(inp)
            return {"ok": True, "output_hex": hexs(out)}
        if op == "bch_decode":
            info, errs = bch_decode(inp, cfg["mode"])
            return {"ok": True, "output_hex": hexs(info), "corrected_errors": errs}
        if op == "randomize_tc":
            return {"ok": True, "output_hex": hexs(randomize_tc(inp))}
        if op == "cltu_encode":
            out = cltu_encode(inp, randomize=cfg.get("randomize", False), out_len=cfg.get("out_len"))
            return {"ok": True, "output_hex": hexs(out)}
        if op == "cltu_decode":
            res = cltu_decode(
                inp,
                mode=cfg["mode"],
                start_errors=cfg.get("start_errors", 0),
                randomize=cfg.get("randomize", False),
                out_len=cfg.get("out_len"),
            )
            out = {"ok": True}
            out.update(res)
            return out
    except Refused as e:
        d = {"ok": False, "error": e.kind}
        if e.needed is not None:
            d["needed"] = e.needed
        return d
    raise ValueError("unknown operation: " + op)


def build_codec(c):
    d = {
        "id": c.cid,
        "description": c.desc,
        "requirements": c.reqs,
        "operation": c.op,
    }
    if c.cfg is not None:
        d["config"] = c.cfg
    if c.inp is not None:
        d["input_hex"] = hexs(c.inp)
    d["expect"] = run_codec(c.op, c.cfg, c.inp)
    return d


# --------------------------------------------------------------------------------------------
# Vector case definitions
# --------------------------------------------------------------------------------------------


def bch_cases():
    out = []
    # Encode cases (SYNC-021)
    encode_samples = [
        ("zeros", bytes(7), "All-zero 7-octet info block: zero remainder complemented to 0x7F, F0=0 gives octet 7 = 0xFE."),
        ("ones", b"\xFF" * 7, "All-ones 7-octet info block."),
        ("fill", bytes([FILL_OCTET] * 7), "Seven 0x55 fill octets."),
        ("c5", bytes([0xC5] * 7), "Seven 0xC5 octets (each byte equals g(x)): zero remainder gives octet 7 = 0xFE, distinct from Tail Sequence 0x79."),
        ("single-msb", bytes.fromhex("80000000000000"), "Single 1-bit at info bit 0 (MSB of octet 0)."),
        ("single-lsb", bytes.fromhex("00000000000001"), "Single 1-bit at info bit 55 (LSB of octet 6)."),
        ("sample-1", bytes.fromhex("01020304050607"), "Sequential 7-octet info block 01..07."),
        ("sample-2", bytes.fromhex("2001000800AABB"), "TC Transfer Frame header-like 7-octet info block."),
        ("sample-3", bytes.fromhex("DEADBEEFCAFE42"), "Mixed high-entropy 7-octet info block."),
    ]
    for name, info, desc in encode_samples:
        out.append(Codec(
            "tc-bch-encode-" + name, ["SYNC-021"], desc, "bch_encode", None, info
        ))

    # Zero-error decode in both TED and SEC modes (SYNC-022)
    for name, info in [
        ("zeros", bytes(7)),
        ("ones", b"\xFF" * 7),
        ("sample-1", bytes.fromhex("01020304050607")),
        ("sample-2", bytes.fromhex("2001000800AABB")),
    ]:
        cw = bch_encode(info)
        for mode, tag in (("error_detecting", "ted"), ("error_correcting", "sec")):
            out.append(Codec(
                "tc-bch-decode-%s-clean-%s" % (tag, name),
                ["SYNC-022"],
                "Clean codeword (%s) decoded in %s mode with 0 errors." % (name, mode),
                "bch_decode", {"mode": mode}, cw,
            ))

    # Filler bit F0 = 1 ignored on decode (SYNC-022)
    sample_info = bytes.fromhex("01020304050607")
    sample_cw = bch_encode(sample_info)
    sample_cw_f1 = flip_bit(sample_cw, 63)
    for mode, tag in (("error_detecting", "ted"), ("error_correcting", "sec")):
        out.append(Codec(
            "tc-bch-decode-%s-filler-one" % tag,
            ["SYNC-022"],
            "Valid codeword with Filler Bit F0=1 is accepted unchanged in %s mode (231.0 3.5)." % mode,
            "bch_decode", {"mode": mode}, sample_cw_f1,
        ))
    out.append(Codec(
        "tc-bch-decode-sec-filler-one-and-single-err",
        ["SYNC-022"],
        "Codeword with Filler Bit F0=1 and single-bit error at info bit 12 is corrected in SEC mode.",
        "bch_decode", {"mode": "error_correcting"}, flip_bit(sample_cw_f1, 12),
    ))

    # Single-bit flips across ALL 63 bit positions in SEC mode (0..55 info, 56..62 parity)
    for pos in range(63):
        kind = "info" if pos < 56 else "parity"
        out.append(Codec(
            "tc-bch-decode-sec-flip-%02d" % pos,
            ["SYNC-022"],
            "Single-bit flip at %s bit %d corrected in SEC mode." % (kind, pos),
            "bch_decode", {"mode": "error_correcting"}, flip_bit(sample_cw, pos),
        ))

    # Single-bit flips in TED mode (rejected)
    for pos in (0, 7, 28, 55, 56, 59, 62):
        kind = "info" if pos < 56 else "parity"
        out.append(Codec(
            "tc-bch-decode-ted-flip-%02d" % pos,
            ["SYNC-022"],
            "Single-bit flip at %s bit %d rejected in TED mode." % (kind, pos),
            "bch_decode", {"mode": "error_detecting"}, flip_bit(sample_cw, pos),
        ))

    # Double-bit flips rejected in both TED and SEC modes
    for i, j in ((0, 1), (0, 55), (0, 62), (10, 40), (55, 56), (56, 62)):
        corrupted = flip_bits(sample_cw, (i, j))
        for mode, tag in (("error_detecting", "ted"), ("error_correcting", "sec")):
            out.append(Codec(
                "tc-bch-decode-%s-double-%02d-%02d" % (tag, i, j),
                ["SYNC-022"],
                "Double-bit flip at bits (%d, %d) rejected in %s mode." % (i, j, mode),
                "bch_decode", {"mode": mode}, corrupted,
            ))

    # Triple-bit flips rejected in TED mode
    for i, j, k in ((0, 1, 2), (0, 27, 55), (0, 55, 62), (12, 34, 58), (56, 59, 62)):
        out.append(Codec(
            "tc-bch-decode-ted-triple-%02d-%02d-%02d" % (i, j, k),
            ["SYNC-022"],
            "Triple-bit flip at bits (%d, %d, %d) rejected in TED mode." % (i, j, k),
            "bch_decode", {"mode": "error_detecting"}, flip_bits(sample_cw, (i, j, k)),
        ))

    # Triple-bit error with syndrome 0x43 (uncorrectable in SEC mode):
    # Bits 56 (x^6), 61 (x^1), 62 (x^0) give syndrome 0b1000011 = 0x43.
    cw_syn43 = flip_bits(sample_cw, (56, 61, 62))
    assert bch_syndrome(cw_syn43) == TAIL_SYNDROME
    out.append(Codec(
        "tc-bch-decode-sec-syndrome-43",
        ["SYNC-022"],
        "Uncorrectable syndrome 0x43 (parity bits 56, 61, 62 flipped) rejected in SEC mode.",
        "bch_decode", {"mode": "error_correcting"}, cw_syn43,
    ))

    # Tail Sequence rejection in TED and SEC (SYNC-022, SYNC-023)
    for mode, tag in (("error_detecting", "ted"), ("error_correcting", "sec")):
        out.append(Codec(
            "tc-bch-decode-%s-tail-seq" % tag,
            ["SYNC-022", "SYNC-023"],
            "CLTU Tail Sequence C5C5C5C5C5C5C579 (syndrome 0x43) rejected in %s mode." % mode,
            "bch_decode", {"mode": mode}, TAIL_SEQ,
        ))
        out.append(Codec(
            "tc-bch-decode-%s-tail-seq-f0-zero" % tag,
            ["SYNC-022", "SYNC-023"],
            "CLTU Tail Sequence with F0=0 (C5C5C5C5C5C5C578) rejected in %s mode." % mode,
            "bch_decode", {"mode": mode}, flip_bit(TAIL_SEQ, 63),
        ))

    # 1-bit-flipped Tail Sequence rejected in SEC mode (SYNC-023)
    for pos in (0, 23, 55, 56, 62):
        out.append(Codec(
            "tc-bch-decode-sec-tail-flip-%02d" % pos,
            ["SYNC-022", "SYNC-023"],
            "CLTU Tail Sequence with 1-bit flip at bit %d (even-weight syndrome) rejected in SEC mode." % pos,
            "bch_decode", {"mode": "error_correcting"}, flip_bit(TAIL_SEQ, pos),
        ))

    return out


def randomizer_cases():
    out = []
    reqs = ["SYNC-025"]
    out.append(Codec(
        "tc-rand-empty", reqs,
        "Empty buffer is accepted and remains empty.",
        "randomize_tc", None, b"",
    ))
    out.append(Codec(
        "tc-rand-first-40-bits", reqs,
        "Five zero octets produce the first 40 bits FF399E5A68 of the TC sequence (231.0 6.2).",
        "randomize_tc", None, bytes(5),
    ))
    for n, why in (
        (1, "first 8 bits (0xFF)"),
        (7, "one BCH information block (56 bits)"),
        (31, "248 bits, ending 7 bits before the end of the 255-bit period"),
        (32, "256 bits, wrapping 1 bit into the second 255-bit period"),
        (33, "264 bits, 9 bits past the first 255-bit period"),
        (64, "512 bits, two full periods plus 2 bits"),
        (255, "2040 bits, exactly 8 full 255-bit periods"),
        (256, "2048 bits, 8 full periods plus 1 octet (last octet repeats first octet 0xFF)"),
    ):
        out.append(Codec(
            "tc-rand-zeros-%d" % n, reqs,
            "%d zero octets: %s." % (n, why),
            "randomize_tc", None, bytes(n),
        ))
    out.append(Codec(
        "tc-rand-ones-8", reqs,
        "Eight 0xFF octets produce the bitwise complement of the first 64 sequence bits.",
        "randomize_tc", None, b"\xFF" * 8,
    ))
    data40 = lcg_bytes(40, 231)
    out.append(Codec(
        "tc-rand-data-40", reqs,
        "40 data octets exclusive-ORed with the TC sequence across the 255-bit period boundary.",
        "randomize_tc", None, data40,
    ))
    out.append(Codec(
        "tc-rand-involution-40", reqs,
        "Applying randomize_tc to the output of tc-rand-data-40 restores the original 40 octets.",
        "randomize_tc", None, randomize_tc(data40),
    ))
    data300 = lcg_bytes(300, 2310)
    out.append(Codec(
        "tc-rand-data-300", reqs,
        "300 data octets across more than 9 periods of the 255-bit sequence.",
        "randomize_tc", None, data300,
    ))
    out.append(Codec(
        "tc-rand-involution-300", reqs,
        "Applying randomize_tc to the output of tc-rand-data-300 restores the original 300 octets.",
        "randomize_tc", None, randomize_tc(data300),
    ))
    return out


def cltu_cases():
    out = []

    # ---- CLTU Encode ----
    # Exact 7-byte multiples (unrandomized and randomized)
    for n in (7, 14):
        payload = lcg_bytes(n, 100 + n)
        for rand, tag in ((False, "plain"), (True, "rand")):
            reqs = ["SYNC-021", "SYNC-023", "SYNC-026"] + (["SYNC-025"] if rand else [])
            out.append(Codec(
                "tc-cltu-encode-exact-%d-%s" % (n, tag),
                reqs,
                "CLTU encode of %d octets (exact multiple of 7, %s)." % (n, "randomized" if rand else "unrandomized"),
                "cltu_encode", {"randomize": rand}, payload,
            ))

    # Fill-padded lengths: 1, 5, 8, 15 bytes (both unrandomized and randomized)
    for n in (1, 5, 8, 15):
        payload = lcg_bytes(n, 200 + n)
        for rand, tag in ((False, "plain"), (True, "rand")):
            reqs = ["SYNC-021", "SYNC-023", "SYNC-024", "SYNC-026"] + (["SYNC-025"] if rand else [])
            out.append(Codec(
                "tc-cltu-encode-pad-%d-%s" % (n, tag),
                reqs,
                "CLTU encode of %d octets with 0x55 fill padding (%s)." % (n, "randomized" if rand else "unrandomized"),
                "cltu_encode", {"randomize": rand}, payload,
            ))

    # Output buffer boundary on encode
    p7 = lcg_bytes(7, 301)
    # 2 + 8*1 + 8 = 18 octets
    out.append(Codec(
        "tc-cltu-encode-out-exact",
        ["SYNC-026"],
        "CLTU encode with out_len exactly equal to required 18 octets succeeds.",
        "cltu_encode", {"randomize": False, "out_len": 18}, p7,
    ))
    out.append(Codec(
        "tc-cltu-encode-out-one-short",
        ["SYNC-026"],
        "CLTU encode with out_len = 17 (one octet short) fails with BufferTooSmall(needed=18).",
        "cltu_encode", {"randomize": False, "out_len": 17}, p7,
    ))
    out.append(Codec(
        "tc-cltu-encode-out-zero",
        ["SYNC-026"],
        "CLTU encode with out_len = 0 fails with BufferTooSmall(needed=18).",
        "cltu_encode", {"randomize": False, "out_len": 0}, p7,
    ))
    out.append(Codec(
        "tc-cltu-encode-empty",
        ["SYNC-026"],
        "CLTU encode rejects empty input with LengthMismatch.",
        "cltu_encode", {"randomize": False}, b"",
    ))

    # ---- CLTU Decode ----
    # Clean round-trips: exact 7-byte multiples & fill-padded, plain & randomized, TED & SEC
    for n, label in ((7, "exact-7"), (14, "exact-14"), (1, "pad-1"), (5, "pad-5"), (8, "pad-8"), (15, "pad-15")):
        payload = lcg_bytes(n, 200 + n if n in (1, 5, 8, 15) else 100 + n)
        for rand, rtag in ((False, "plain"), (True, "rand")):
            cltu = cltu_encode(payload, randomize=rand)
            for mode, mtag in (("error_detecting", "ted"), ("error_correcting", "sec")):
                reqs = ["SYNC-022", "SYNC-023", "SYNC-027"]
                if n % 7 != 0:
                    reqs.append("SYNC-024")
                if rand:
                    reqs.append("SYNC-025")
                out.append(Codec(
                    "tc-cltu-decode-%s-%s-%s" % (label, rtag, mtag),
                    reqs,
                    "CLTU decode of %d-octet payload (%s, %s); fill octets preserved."
                    % (n, "randomized" if rand else "unrandomized", mode),
                    "cltu_decode",
                    {"mode": mode, "start_errors": 0, "randomize": rand},
                    cltu,
                ))

    # 1-bit Start Sequence error: accepted in SEC with start_errors=1, rejected in SEC/TED with start_errors=0
    cltu14_plain = cltu_encode(lcg_bytes(14, 401), randomize=False)
    cltu14_start_err1 = flip_bit(cltu14_plain, 3)  # flip bit 3 of Start Sequence
    cltu14_start_err1_lsb = flip_bit(cltu14_plain, 15)  # flip bit 15 of Start Sequence
    cltu14_start_err2 = flip_bits(cltu14_plain, (0, 15))  # 2-bit Start Sequence error

    out.append(Codec(
        "tc-cltu-decode-sec-start-1err-accepted",
        ["SYNC-023", "SYNC-027"],
        "1-bit error in Start Sequence (bit 3) accepted in SEC mode with start_errors=1.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 1, "randomize": False},
        cltu14_start_err1,
    ))
    out.append(Codec(
        "tc-cltu-decode-sec-start-1err-lsb-accepted",
        ["SYNC-023", "SYNC-027"],
        "1-bit error in Start Sequence (bit 15) accepted in SEC mode with start_errors=1.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 1, "randomize": False},
        cltu14_start_err1_lsb,
    ))
    out.append(Codec(
        "tc-cltu-decode-sec-start-1err-rejected-tol0",
        ["SYNC-023", "SYNC-027"],
        "1-bit error in Start Sequence rejected in SEC mode when start_errors=0.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        cltu14_start_err1,
    ))
    out.append(Codec(
        "tc-cltu-decode-ted-start-1err-rejected",
        ["SYNC-023", "SYNC-027"],
        "1-bit error in Start Sequence rejected in TED mode (start_errors=0).",
        "cltu_decode",
        {"mode": "error_detecting", "start_errors": 0, "randomize": False},
        cltu14_start_err1,
    ))
    out.append(Codec(
        "tc-cltu-decode-sec-start-2err-rejected",
        ["SYNC-023", "SYNC-027"],
        "2-bit error in Start Sequence rejected even in SEC mode with start_errors=1.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 1, "randomize": False},
        cltu14_start_err2,
    ))

    # 1-bit codeword errors: corrected in SEC, rejected in TED
    # First codeword starts at octet 2 (bit 16); second codeword starts at octet 10 (bit 80).
    cltu14_cw1_err1 = flip_bit(cltu14_plain, 16 + 5)
    cltu14_both_cw_err1 = flip_bits(cltu14_plain, (16 + 5, 80 + 58))
    cltu14_cw2_err1 = flip_bit(cltu14_plain, 80 + 12)

    out.append(Codec(
        "tc-cltu-decode-sec-cw1-1err-corrected",
        ["SYNC-022", "SYNC-027"],
        "Single-bit error in codeword 1 corrected in SEC mode (corrected_errors=1).",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        cltu14_cw1_err1,
    ))
    out.append(Codec(
        "tc-cltu-decode-sec-two-cws-1err-each",
        ["SYNC-022", "SYNC-027"],
        "Single-bit errors in both codeword 1 (info) and codeword 2 (parity) corrected in SEC mode (corrected_errors=2).",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        cltu14_both_cw_err1,
    ))
    out.append(Codec(
        "tc-cltu-decode-ted-cw1-1err-rejected",
        ["SYNC-022", "SYNC-027"],
        "Single-bit error in codeword 1 rejected in TED mode; zero valid codewords gives Malformed.",
        "cltu_decode",
        {"mode": "error_detecting", "start_errors": 0, "randomize": False},
        cltu14_cw1_err1,
    ))
    out.append(Codec(
        "tc-cltu-decode-ted-cw2-1err-stops-early",
        ["SYNC-022", "SYNC-027"],
        "Single-bit error in codeword 2 terminates decoding in TED mode after 1 valid codeword (consumed=18).",
        "cltu_decode",
        {"mode": "error_detecting", "start_errors": 0, "randomize": False},
        cltu14_cw2_err1,
    ))

    # Randomized CLTU with 1-bit Start Sequence error + 1-bit codeword error in SEC
    cltu14_rand = cltu_encode(lcg_bytes(14, 402), randomize=True)
    cltu14_rand_errs = flip_bits(cltu14_rand, (2, 16 + 19, 80 + 60))
    out.append(Codec(
        "tc-cltu-decode-sec-rand-start-and-cw-errs",
        ["SYNC-022", "SYNC-023", "SYNC-025", "SYNC-027"],
        "Randomized CLTU with 1-bit Start Sequence error and 1-bit error in each codeword decoded and derandomized in SEC mode.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 1, "randomize": True},
        cltu14_rand_errs,
    ))

    # Tail Sequence with 1-bit error still terminates cleanly in SEC and TED
    # Tail starts at octet 18 (bit 144) for a 2-codeword CLTU.
    cltu14_tail_err1 = flip_bit(cltu14_plain, 144 + 17)
    for mode, mtag in (("error_detecting", "ted"), ("error_correcting", "sec")):
        out.append(Codec(
            "tc-cltu-decode-%s-tail-1err" % mtag,
            ["SYNC-023", "SYNC-027"],
            "Tail Sequence with 1-bit flip still terminates CLTU cleanly in %s mode." % mode,
            "cltu_decode",
            {"mode": mode, "start_errors": 0, "randomize": False},
            cltu14_tail_err1,
        ))

    # Trailing bytes after Tail Sequence
    out.append(Codec(
        "tc-cltu-decode-trailing-octets",
        ["SYNC-023", "SYNC-027"],
        "Trailing idle octets after Tail Sequence are not consumed (consumed equals CLTU length 26).",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        cltu14_plain + b"\x55\x55\x55\x55",
    ))

    # End-of-input without Tail Sequence
    cltu14_no_tail = cltu14_plain[:-8]
    out.append(Codec(
        "tc-cltu-decode-no-tail-eof",
        ["SYNC-027"],
        "Input ending cleanly after 2 valid codewords without Tail Sequence sets terminated_by_rejection=false.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        cltu14_no_tail,
    ))
    out.append(Codec(
        "tc-cltu-decode-no-tail-partial-trailing",
        ["SYNC-027"],
        "Input with 2 valid codewords and 5 trailing octets (<8) stops at codeword boundary with terminated_by_rejection=false.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        cltu14_no_tail + b"\x11\x22\x33\x44\x55",
    ))

    # Decode error cases: Incomplete, Malformed, BufferTooSmall
    for n, desc in (
        (0, "Empty input fails with Incomplete."),
        (1, "1-octet input fails with Incomplete."),
        (2, "Start Sequence only (2 octets, <10) fails with Incomplete."),
        (9, "9-octet input (Start Sequence + 7 octets, <10) fails with Incomplete."),
    ):
        inp = (START_SEQ + bytes(7))[:n]
        out.append(Codec(
            "tc-cltu-decode-incomplete-%d" % n,
            ["SYNC-027"],
            desc,
            "cltu_decode",
            {"mode": "error_correcting", "start_errors": 0, "randomize": False},
            inp,
        ))

    out.append(Codec(
        "tc-cltu-decode-bad-start",
        ["SYNC-023", "SYNC-027"],
        "Completely wrong Start Sequence (0000) fails with Malformed.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 1, "randomize": False},
        b"\x00\x00" + cltu14_plain[2:],
    ))
    out.append(Codec(
        "tc-cltu-decode-immediate-tail",
        ["SYNC-023", "SYNC-027"],
        "Start Sequence immediately followed by Tail Sequence (zero valid codewords) fails with Malformed.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        START_SEQ + TAIL_SEQ,
    ))
    out.append(Codec(
        "tc-cltu-decode-sec-cw1-2err-malformed",
        ["SYNC-022", "SYNC-027"],
        "Double-bit error in first codeword rejected in SEC mode; zero valid codewords gives Malformed.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False},
        flip_bits(cltu14_plain, (16 + 1, 16 + 2)),
    ))

    # Output buffer bounds on decode
    out.append(Codec(
        "tc-cltu-decode-out-exact",
        ["SYNC-027"],
        "CLTU decode with out_len exactly equal to decoded length (14 octets) succeeds.",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False, "out_len": 14},
        cltu14_plain,
    ))
    out.append(Codec(
        "tc-cltu-decode-out-one-short",
        ["SYNC-027"],
        "CLTU decode with out_len = 13 (one octet short) fails with BufferTooSmall(needed=14).",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False, "out_len": 13},
        cltu14_plain,
    ))
    out.append(Codec(
        "tc-cltu-decode-out-zero",
        ["SYNC-027"],
        "CLTU decode with out_len = 0 fails with BufferTooSmall(needed=14).",
        "cltu_decode",
        {"mode": "error_correcting", "start_errors": 0, "randomize": False, "out_len": 0},
        cltu14_plain,
    ))

    return out


# --------------------------------------------------------------------------------------------
# File generation and --check
# --------------------------------------------------------------------------------------------

NOTE = (
    "Hand-derived from %s. Model test-vectors/models/tc_sync.py, written blind (TV-023) by a "
    "Gemini agent from CCSDS 231.0-B-4 and docs/ only, without reading any implementation; "
    "for format only it read the existing sync model and the codec vector schema. "
    "The file is written by the model (--write) and never edited by hand."
)

CODEC_FILES = [
    (
        "tc_bch.json",
        bch_cases,
        "231.0-B-4 sections 3.2, 3.3, 3.5, 5.2.4.1 and docs/standards/tc-sync.md SYNC-021..SYNC-023",
    ),
    (
        "tc_randomizer.json",
        randomizer_cases,
        "231.0-B-4 sections 6.2, 6.3 and docs/standards/tc-sync.md SYNC-025",
    ),
    (
        "tc_cltu.json",
        cltu_cases,
        "231.0-B-4 sections 3.4, 5.2, 5.3, 6.3, Table 8-2 and docs/standards/tc-sync.md SYNC-021..SYNC-027",
    ),
]


def all_files():
    files = {}
    for name, fn, source in CODEC_FILES:
        cases = [build_codec(c) for c in fn()]
        files[name] = {
            "kind": "codec",
            "standard": "231.0-B-4",
            "provenance": "hand-derived",
            "provenance_note": NOTE % source,
            "cases": cases,
        }
    return files


def root_dir():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.normpath(os.path.join(here, "..", ".."))


def dump(obj, level=0):
    """Deterministic JSON layout matching test-vectors/models/sync.py."""
    pad = "  " * level
    inner = "  " * (level + 1)
    if isinstance(obj, dict) and "kind" in obj:
        items = ['%s%s: %s' % (inner, json.dumps(k), dump(v, level + 1)) for k, v in obj.items()]
        return "{\n" + ",\n".join(items) + "\n" + pad + "}"
    if isinstance(obj, list) and obj and all(isinstance(x, dict) for x in obj):
        return "[\n" + ",\n".join(inner + dump(x, level + 1) for x in obj) + "\n" + pad + "]"
    return json.dumps(obj, separators=(", ", ": "))


def render(doc):
    return dump(doc) + "\n"


def write_all(outdir=None):
    base = outdir or os.path.join(root_dir(), "test-vectors", "tc-sync")
    os.makedirs(base, exist_ok=True)
    selftest()
    files = all_files()
    for name, doc in files.items():
        with open(os.path.join(base, name), "w") as f:
            f.write(render(doc))
    n = sum(len(d["cases"]) for d in files.values())
    print("wrote %d file(s), %d case(s)" % (len(files), n))
    return 0


def check_file(path, generated):
    problems = []
    with open(path) as f:
        doc = json.load(f)
    seen = set()
    for c in doc["cases"]:
        if c["id"] in seen:
            problems.append("%s: case id twice" % c["id"])
        seen.add(c["id"])
        if c.get("superseded"):
            continue
        inp = bytes.fromhex(c["input_hex"]) if "input_hex" in c else None
        want = run_codec(c["operation"], c.get("config"), inp)
        if want != c["expect"]:
            problems.append(
                "%s: model says %s, file says %s"
                % (c["id"], json.dumps(want), json.dumps(c["expect"]))
            )
    name = os.path.basename(path)
    if name not in generated:
        problems.append("%s: not a file the generator writes" % name)
    elif generated[name] != doc:
        problems.append("%s: differs from what the generator writes (run --write)" % name)
    return problems


def check(paths):
    selftest()
    problems = []
    generated = all_files()
    for p in paths:
        problems.extend(check_file(p, generated))
    for p in problems:
        print("error:", p)
    print("tc_sync model: %d file(s), %d problem(s)" % (len(paths), len(problems)))
    return 1 if problems else 0


def main(argv):
    if len(argv) >= 2 and argv[1] == "--check":
        return check(argv[2:])
    if len(argv) in (2, 3) and argv[1] == "--write":
        return write_all(argv[2] if len(argv) == 3 else None)
    print("usage: tc_sync.py --check FILE... | --write [DIR]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
