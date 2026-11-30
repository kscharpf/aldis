"""Replays TM conformance vectors from test-vectors/tm/ against the YAMCS 5.14.0 black-box
UdpTmFrameLink (DF-9 / OI-32) and verifies acceptance/rejection verdicts via YAMCS's SQL API.

Usage:
  python3 -I refapp/interop/yamcs/crosscheck-frames.py --validate-vectors
  python3 -I refapp/interop/yamcs/crosscheck-frames.py [--host 127.0.0.1] [--tm-port 10015] [--api http://127.0.0.1:8090]
"""

import argparse
import glob
import json
import os
import socket
import sys
import time
import urllib.parse
import urllib.request


def load_tm_vectors(repo_root: str) -> list[dict]:
    """Loads live TM decode/invalid vector cases that carry raw hex octets."""
    pattern = os.path.join(repo_root, "test-vectors", "tm", "*.json")
    cases: list[dict] = []
    for path in sorted(glob.glob(pattern)):
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        for case in doc.get("cases", []):
            if case.get("status") == "superseded":
                continue
            hex_str = case.get("input_hex")
            if not isinstance(hex_str, str):
                continue
            raw = bytes.fromhex(hex_str)
            expect = case.get("expect", {})
            ok = bool(expect.get("ok", False))
            cases.append(
                {
                    "id": case["id"],
                    "file": os.path.basename(path),
                    "raw": raw,
                    "expect_ok": ok,
                    "error": expect.get("error"),
                }
            )
    return cases


def filter_for_yamcs_link(cases: list[dict], frame_len: int, scid: int) -> list[dict]:
    """Selects vectors matching the YAMCS UdpTmFrameLink managed parameters (frame_len, SCID)."""
    selected = []
    for c in cases:
        raw = c["raw"]
        if len(raw) != frame_len:
            continue
        frame_scid = ((raw[0] & 0x3F) << 4) | ((raw[1] >> 4) & 0x0F)
        if c["expect_ok"] and frame_scid != scid:
            continue
        selected.append(c)
    return selected


def yamcs_counts(api_base: str) -> tuple[int, int]:
    url = f"{api_base}/api/links/aldis/aldis-tm"
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {url}")
    with urllib.request.urlopen(url, timeout=10) as resp:
        data = json.load(resp)
    extra = data.get("extra", {})
    return int(extra.get("Valid frames", 0)), int(extra.get("Invalid frames", 0))


def main() -> int:
    parser = argparse.ArgumentParser(description="Cross-check TM vectors against YAMCS.")
    parser.add_argument("--validate-vectors", action="store_true", help="Offline vector check only.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--tm-port", type=int, default=10015)
    parser.add_argument("--api", default="http://127.0.0.1:8090")
    parser.add_argument("--frame-len", type=int, default=223)
    parser.add_argument("--scid", type=lambda s: int(s, 0), default=0x155)
    args = parser.parse_args()

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    all_cases = load_tm_vectors(repo_root)
    if not all_cases:
        print("error: no TM vectors loaded", file=sys.stderr)
        return 1

    if args.validate_vectors:
        valid_n = sum(1 for c in all_cases if c["expect_ok"])
        invalid_n = len(all_cases) - valid_n
        print(
            f"crosscheck-frames: loaded {len(all_cases)} live TM vector(s) "
            f"({valid_n} valid, {invalid_n} invalid); offline validation ok"
        )
        return 0

    selected = filter_for_yamcs_link(all_cases, args.frame_len, args.scid)
    failures = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for case in selected:
            before_ok, before_bad = yamcs_counts(args.api)
            sock.sendto(case["raw"], (args.host, args.tm_port))
            time.sleep(0.25)
            after_ok, after_bad = yamcs_counts(args.api)
            accepted = after_ok > before_ok
            rejected = after_bad > before_bad
            if case["expect_ok"] and not accepted:
                print(f"FAIL {case['id']}: expected YAMCS accept, got ok={after_ok-before_ok} bad={after_bad-before_bad}")
                failures += 1
            elif not case["expect_ok"] and not rejected:
                print(f"FAIL {case['id']}: expected YAMCS reject, got ok={after_ok-before_ok} bad={after_bad-before_bad}")
                failures += 1
    print(f"crosscheck-frames: {len(selected)} case(s) replayed against YAMCS, {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
