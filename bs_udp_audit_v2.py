#!/usr/bin/env python3
"""
bs_udp_audit_v2.py — BombSquad UDP surface auditor.

Single file, stdlib only. Phased, differential, rate-limited, self-halting.

Target baked in: 65.21.16.214:25363/udp
Override by passing another host or --port.

Design contract
---------------
1. Nothing about the wire format is assumed. `discovery` must earn an envelope
   before later phases run; `sweep` brute-forces the type byte and is the
   fallback when discovery comes back empty.
2. Requesting a phase list is authoritative: `--phases sweep` runs sweep only,
   without forcing discovery first.
3. Every case belongs to a semantic group, so divergent replies to equivalent
   inputs can be compared automatically.
4. Coverage is a ledger. A group counts as proven only if it produced signal.
5. Safety: token bucket, packet budget, wall deadline, circuit breaker with a
   liveness canary, socket drain between cases. The budget is auto-raised so
   discovery can never be starved.
6. A partial report is always written, even when nothing answers.

Subcommands
-----------
  selfcheck                      offline verification of this tool's logic
  --dry-run                      plan packet count and ETA, send nothing
  --phases ...                   run a real audit against the baked-in target
  --analyze FILE                 re-run the findings engine on a saved run
  --replay FILE --case-id ID     re-send one recorded case verbatim

Defaults: 4 pps, burst 2, 250 ms window (1 s discovery, 0.6 s sweep), 800 pkts.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import random
import socket
import struct
import sys
import time
import uuid
import zlib
from collections import defaultdict
from statistics import median

VERSION = "2.3.0"
DEFAULT_HOST = "65.21.16.214"
DEFAULT_PORT = 25363
MAX_HEX = 8000

# --------------------------------------------------------------------------
# codec
# --------------------------------------------------------------------------

FRAMINGS = ("type_byte", "type_u16be", "type_u8_len_u16be", "type_u8_len_u32be",
            "len_u16_type", "bare")
COMPRESSIONS = ("none", "zlib", "raw_deflate", "gzip")
CHECKSUMS = ("none", "crc32_le", "crc32_be", "adler32_le")
_WBITS = {"zlib": 15, "raw_deflate": -15, "gzip": 31}
_HEAD = {
    "type_byte": lambda t: bytes([t & 0xFF]),
    "type_u16be": lambda t: struct.pack(">H", t & 0xFFFF),
    "bare": lambda t: b"",
}


def encode_payload(payload: bytes, compression: str) -> bytes:
    if compression == "none":
        return payload
    if compression == "zlib":
        return zlib.compress(payload, 6)
    co = zlib.compressobj(6, zlib.DEFLATED, _WBITS[compression])
    return co.compress(payload) + co.flush()


def decode_payload(blob: bytes, compression: str, limit: int = 1 << 20):
    """Returns (ok, data, capped)."""
    if compression == "none":
        return True, blob, False
    try:
        d = zlib.decompressobj(_WBITS[compression])
        out = d.decompress(blob, limit)
        capped = bool(d.unconsumed_tail)
        if not d.eof and not capped:
            return False, b"", False
        return True, out, capped
    except zlib.error:
        return False, b"", False


def checksum_bytes(body: bytes, kind: str) -> bytes:
    if kind == "none":
        return b""
    if kind == "crc32_le":
        return struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
    if kind == "crc32_be":
        return struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    return struct.pack("<I", zlib.adler32(body) & 0xFFFFFFFF)


def build(msg_type: int, payload: bytes, env: dict) -> bytes:
    framing, compression = env["framing"], env["compression"]
    packed = encode_payload(payload, compression)
    if framing in _HEAD:
        head = _HEAD[framing](msg_type)
    elif framing == "type_u8_len_u16be":
        head = bytes([msg_type & 0xFF]) + struct.pack(">H", len(packed))
    elif framing == "type_u8_len_u32be":
        head = bytes([msg_type & 0xFF]) + struct.pack(">I", len(packed))
    elif framing == "len_u16_type":
        head = struct.pack(">H", len(packed) + 1) + bytes([msg_type & 0xFF])
    else:
        raise ValueError(framing)
    body = head + packed
    return body + checksum_bytes(body, env.get("checksum", "none"))


def split(raw: bytes, framing: str):
    """Returns (type, payload, ok)."""
    try:
        if framing == "bare":
            return None, raw, True
        if framing == "type_byte":
            return raw[0], raw[1:], True
        if framing == "type_u16be":
            return struct.unpack(">H", raw[:2])[0], raw[2:], True
        if framing == "type_u8_len_u16be":
            return raw[0], raw[3:], True
        if framing == "type_u8_len_u32be":
            return raw[0], raw[5:], True
        if framing == "len_u16_type":
            return raw[2], raw[3:], True
    except (IndexError, struct.error):
        return None, b"", False
    return None, raw, False


# --------------------------------------------------------------------------
# msgpack shapes (hand built, no dependency)
# --------------------------------------------------------------------------

def mp_array_header(n): return b"\xdd" + struct.pack(">I", n)
def mp_map_header(n): return b"\xdf" + struct.pack(">I", n)
def mp_str_header(n): return b"\xdb" + struct.pack(">I", n)
def mp_bin_header(n): return b"\xc6" + struct.pack(">I", n)
def mp_nil(): return b"\xc0"
def mp_int64(v): return b"\xd3" + struct.pack(">q", v)
def mp_float64(v): return b"\xcb" + struct.pack(">d", v)
def mp_ext(t, data): return b"\xc9" + bytes([len(data)]) + bytes([t]) + data
def mp_nested(depth): return b"\x91" * depth + mp_nil()


MP_MALFORMED = {
    "mp_empty": b"",
    "mp_truncated_header": b"\xdd\x00\x00",
    "mp_array_huge": mp_array_header(0xFFFFFFFF) + mp_nil(),
    "mp_array_1m": mp_array_header(1_000_000) + mp_nil(),
    "mp_map_huge": mp_map_header(0xFFFFFFFF) + b"\xa1k" + mp_nil(),
    "mp_nested_1k": mp_nested(1_000),
    "mp_nested_50k": mp_nested(50_000),
    "mp_str_len_lie": mp_str_header(0xFFFFFFFF) + b"AB",
    "mp_bin_len_lie": mp_bin_header(0x7FFFFFFF) + b"\x01",
    "mp_ext_unknown": mp_ext(0x7F, b"\xde\xad\xbe\xef"),
    "mp_nan": mp_float64(float("nan")),
    "mp_neg_int64": mp_int64(-(2 ** 63)),
    "mp_trailing_garbage": b"\x92" + mp_nil() + mp_nil() + b"\x00\xff\x00\xff",
    "mp_reserved_byte": b"\xc1",
}


# --------------------------------------------------------------------------
# probes
# --------------------------------------------------------------------------

def case(phase, mtype, payload, klass, group, expect=""):
    return {"phase": phase, "type": mtype, "payload": payload,
            "class": klass, "group": group, "expect": expect}


def p_discovery(version=1):
    base = bytes([version & 0xFF])
    return [case("discovery", 0, base, f"env:{f}/{c}", "envelope",
                 "any typed reply proves this envelope")
            for f in FRAMINGS for c in COMPRESSIONS]


def p_sweep():
    """Brute-force the type byte with no payload. 256 tiny packets."""
    return [case("sweep", t, b"", f"sweep:0x{t:02x}", "sweep_bare")
            for t in range(256)]


def p_checksum():
    v = b"\x01"
    out = [case("checksum", 0, v, f"cs:{k}", "envelope") for k in CHECKSUMS]
    out.append(case("checksum", 0, v, "cs:garbage_appended", "cs_verify",
                    "corrupt tail bytes"))
    return out


def p_handshake():
    v = b"\x01"
    return [
        case("handshake", 0, b"", "empty_payload", "hs_empty"),
        case("handshake", 0, v, "version_only", "hs_base"),
        case("handshake", 0, b"\x00", "version_zero", "hs_version"),
        case("handshake", 0, b"\xff", "version_255", "hs_version"),
        case("handshake", 0, v * 8, "version_repeat", "hs_version"),
        case("handshake", 0, v + b"A" * 64, "name_64", "hs_name"),
        case("handshake", 0, v + b"A" * 1200, "name_oversize", "hs_name"),
        case("handshake", 0, v + b"\x00" * 4096, "pad_4k", "hs_pad"),
        case("handshake", 0, v + b"\x00" * 20000, "pad_20k_ipfrag", "hs_pad"),
        case("handshake", 1, v, "accept_type_as_request", "hs_type"),
        case("handshake", 9, v, "unknown_type_9", "hs_unknown"),
        case("handshake", 0x7F, v, "unknown_type_127", "hs_unknown"),
        case("handshake", 0xFF, v, "unknown_type_255", "hs_unknown"),
    ]


def p_decompress():
    v = b"\x01"
    bomb = b"\x00" * (4 << 20)
    return [
        case("decompress", 0, v + bomb, "zlib_bomb_4m", "dz_bomb",
             "latency delta implies unbounded inflate"),
        case("decompress", 0, v + bomb * 4, "zlib_bomb_16m", "dz_bomb"),
        case("decompress", 0, b"\x78\x9c" * 33 + v, "double_compressed", "dz_enc"),
        case("decompress", 0, b"\x78\x9c\xff\xff", "zlib_bad_adler", "dz_hdr"),
        case("decompress", 0, b"\x78\x9c", "zlib_header_only", "dz_trunc"),
        case("decompress", 0, b"\x78\xbb" + v, "zlib_bad_fcheck", "dz_hdr"),
        case("decompress", 0, b"\x1f\x8b\x08\x00" + b"\x00" * 6, "gzip_header_only", "dz_gzip"),
        case("decompress", 0, b"\x01\x00\x00\xff\xff", "raw_deflate_stored", "dz_raw"),
    ]


def p_bounds():
    v = b"\x01"
    return [
        case("bounds", 0, v + b"\x00" * 100_000, "pad_100k", "bd_len"),
        case("bounds", 0, b"\xff\xff" + v, "u16_len_prefix_max", "bd_prefix"),
        case("bounds", 0, b"\xff\xff\xff\xff" + v, "u32_len_prefix_max", "bd_prefix"),
        case("bounds", 0, b"\x00\x00" + v, "u16_len_prefix_zero", "bd_prefix"),
        case("bounds", 0, mp_array_header(0xFFFFFFFF), "mp_count_max", "bd_count"),
        case("bounds", 0, mp_map_header(0xFFFFFFFF) + b"\xa1k", "mp_map_max", "bd_count"),
        case("bounds", 0, mp_nested(50_000), "mp_depth_50k", "bd_depth"),
        case("bounds", 0, v + mp_str_header(0xFFFFFFFF), "mp_str_lie", "bd_str"),
    ]


def p_state(session_hex=None):
    v = b"\x01"
    out = [
        case("state", 5, b"", "gameplay_type_pre_handshake", "st_bypass"),
        case("state", 6, mp_nil(), "gameplay_payload_pre_handshake", "st_bypass"),
        case("state", 0, v, "dup_connect", "st_replay", "second identical connect"),
        case("state", 3, b"", "disconnect_before_connect", "st_bypass"),
    ]
    if session_hex:
        try:
            out.append(case("state", 0, bytes.fromhex(session_hex),
                            "replayed_session_blob", "st_replay"))
        except ValueError:
            pass
    return out


def p_gameplay():
    out = [case("gameplay", 5, blob, name, "gp_msgpack")
           for name, blob in MP_MALFORMED.items()]
    out += [case("gameplay", t, mp_nil(), f"type_{t}_nil", "gp_types")
            for t in (4, 5, 6, 7)]
    return out


PHASES = {"discovery": p_discovery, "sweep": p_sweep, "checksum": p_checksum,
          "handshake": p_handshake, "decompress": p_decompress,
          "bounds": p_bounds, "state": p_state, "gameplay": p_gameplay}

ORDER = ("discovery", "sweep", "checksum", "handshake", "decompress",
         "bounds", "state", "gameplay")


# --------------------------------------------------------------------------
# transport
# --------------------------------------------------------------------------

class TokenBucket:
    def __init__(self, rate: float, burst: int):
        self.rate = max(rate, 0.1)
        self.cap = float(max(burst, 1))
        self.tokens = self.cap
        self.last = time.monotonic()

    def take(self):
        while True:
            now = time.monotonic()
            self.tokens = min(self.cap, self.tokens + (now - self.last) * self.rate)
            self.last = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return
            time.sleep((1.0 - self.tokens) / self.rate)


class Transport:
    def __init__(self, host, port, rate, burst, window, max_replies, jitter):
        self.addr = (host, port)
        self.bucket = TokenBucket(rate, burst)
        self.window = window
        self.max_replies = max_replies
        self.jitter = jitter
        self.sock = None

    def open(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass

    def drain(self):
        self.sock.setblocking(False)
        try:
            while True:
                self.sock.recvfrom(65535)
        except (BlockingIOError, OSError):
            pass
        finally:
            self.sock.setblocking(True)

    def exchange(self, packet: bytes) -> dict:
        self.bucket.take()
        if self.jitter:
            time.sleep(random.uniform(0.0, self.jitter * 0.25))
        self.drain()
        t0 = time.perf_counter()
        try:
            self.sock.sendto(packet, self.addr)
        except OSError as e:
            return {"sent_hex": packet.hex(), "sent_len": len(packet),
                    "first_ms": None, "replies": [], "timed_out": True,
                    "error": str(e)}
        replies, first_ms = [], None
        stop = t0 + self.window
        while True:
            remain = stop - time.perf_counter()
            if remain <= 0:
                break
            self.sock.settimeout(remain)
            try:
                data, addr = self.sock.recvfrom(65535)
            except (socket.timeout, OSError):
                break
            if first_ms is None:
                first_ms = (time.perf_counter() - t0) * 1000.0
            replies.append({"hex": data.hex(), "len": len(data),
                            "from": f"{addr[0]}:{addr[1]}"})
            if len(replies) >= self.max_replies:
                break
        return {"sent_hex": packet.hex(), "sent_len": len(packet),
                "first_ms": first_ms, "replies": replies,
                "timed_out": not replies}


# --------------------------------------------------------------------------
# classify
# --------------------------------------------------------------------------

REJECT_TYPES = {2, 3, 0xFE, 0xFF}


def classify(rec: dict, env: dict):
    if rec["timed_out"]:
        return "TIMEOUT", {}
    first = rec["replies"][0]
    raw = bytes.fromhex(first["hex"])
    cut = 0 if env.get("checksum", "none") == "none" else 4
    body = raw[:-cut] if cut and len(raw) > cut else raw
    mtype, payload, ok = split(body, env["framing"])
    detail = {"reply_type": mtype, "reply_len": len(raw), "split_ok": ok}
    if not ok:
        return "GARBAGE", detail
    if mtype in REJECT_TYPES:
        return "REJECT", detail
    dec_ok, dec, capped = decode_payload(payload, env["compression"])
    detail.update(payload_decodes=dec_ok, payload_capped=capped)
    if not dec_ok and env["compression"] != "none":
        return "BAD_BODY", detail
    if capped:
        return "LARGE_REPLY", detail
    if len(raw) >= 200:
        return "LARGE_REPLY", detail
    if mtype is not None and mtype == rec["type"]:
        return "ECHO", detail
    if len(raw) <= 4:
        return "SHORT_ERR", detail
    return "TYPED_REPLY", detail


def has_signal(cat: str) -> bool:
    return cat not in ("TIMEOUT", "SILENT")


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------

class Stall(Exception):
    pass


class Runner:
    def __init__(self, cfg, env=None):
        self.cfg = cfg
        self.env = env or {"framing": "type_byte", "compression": "zlib",
                           "checksum": "none"}
        self.tx = Transport(cfg["host"], cfg["port"], cfg["rate"], cfg["burst"],
                            cfg["window"], cfg["max_replies"], cfg["jitter"])
        self.sent = 0
        self.dead_streak = 0
        self.t0 = time.monotonic()
        self.records = []
        self.canary = None

    def guard(self):
        if self.sent >= self.cfg["max_packets"]:
            raise Stall(f"packet budget {self.cfg['max_packets']} exhausted")
        if time.monotonic() - self.t0 > self.cfg["deadline"]:
            raise Stall(f"deadline {self.cfg['deadline']}s reached")

    def canary_alive(self) -> bool:
        if not self.canary:
            return True
        return not self.tx.exchange(self.canary)["timed_out"]

    def circuit(self, cat: str):
        if has_signal(cat):
            self.dead_streak = 0
            return
        self.dead_streak += 1
        if self.dead_streak >= self.cfg["stall_after"]:
            if not self.canary_alive():
                raise Stall(f"{self.dead_streak} dead replies; canary also dead")
            self.dead_streak = 0

    def run_case(self, c: dict) -> dict:
        self.guard()
        env = dict(self.env)
        if c["phase"] == "discovery":
            env = {"framing": c["class"].split(":")[1].split("/")[0],
                   "compression": c["class"].split("/")[1], "checksum": "none"}
        elif c["phase"] == "sweep":
            env = {"framing": self.env["framing"], "compression": "none",
                   "checksum": "none"}
        elif c["phase"] == "checksum" and c["class"].startswith("cs:"):
            env["checksum"] = c["class"].split(":")[1]
        try:
            packet = build(c["type"], c["payload"], env)
        except Exception as e:                      # noqa: BLE001
            return {"id": uuid.uuid4().hex[:10], **c, "envelope": env,
                    "category": "BUILD_ERROR", "detail": {"error": str(e)},
                    "first_ms": None, "sent_len": 0, "replies": [],
                    "sent_hex": "", "sent_truncated": False}
        rec = self.tx.exchange(packet)
        self.sent += 1
        cat, detail = classify({**rec, "type": c["type"]}, env)
        if has_signal(cat) and self.canary is None:
            self.canary = packet
        self.circuit(cat)
        out = {"id": uuid.uuid4().hex[:10], **c, "envelope": env,
               "category": cat, "detail": detail,
               "first_ms": rec["first_ms"], "sent_len": rec["sent_len"],
               "replies": rec["replies"][:2],
               "sent_hex": rec["sent_hex"][:MAX_HEX],
               "sent_truncated": len(rec["sent_hex"]) > MAX_HEX}
        out.pop("payload", None)
        self.records.append(out)
        return out

    def run_discovery(self, tries=2, stop_on_first=True):
        best, score = None, -1
        for c in p_discovery(self.cfg["proto_version"]):
            got = None
            for _ in range(max(tries, 1)):
                r = self.run_case(c)
                if has_signal(r["category"]):
                    got = r
                    break
            if not got:
                continue
            s = 2 if got["category"] in ("TYPED_REPLY", "REJECT", "ECHO") else 1
            print(f"  HIT {c['class']:34s} -> {got['category']}", flush=True)
            if s > score:
                best, score = dict(got["envelope"]), s
            if stop_on_first and s == 2:
                break
        return best


# --------------------------------------------------------------------------
# analyze
# --------------------------------------------------------------------------

SEVERITY = {"PARSER_DIVERGENCE": "medium", "UNBOUNDED_INFLATE": "high",
            "LENGTH_UNCHECKED": "medium", "NO_REPLAY_PROTECTION": "low",
            "STATE_BYPASS": "medium", "DEPTH_RISK": "low",
            "TRUNCATION_SILENT": "low", "ENCODING_ASYMMETRY": "medium",
            "CHECKSUM_UNCHECKED": "low", "STALL": "high"}


def finding(key, title, ids, interp, caveat, conf="low"):
    return {"id": None, "key": key, "severity": SEVERITY[key], "title": title,
            "evidence": ids, "interpretation": interp, "caveat": caveat,
            "confidence": conf}


def analyze(records):
    out, groups = [], defaultdict(list)
    for r in records:
        groups[r["group"]].append(r)

    for g, rs in groups.items():
        live = [r for r in rs if r["category"] != "TIMEOUT"]
        cats = {r["category"] for r in live}
        if len(live) >= 3 and len(cats) > 1:
            out.append(finding(
                "PARSER_DIVERGENCE", f"divergent replies inside '{g}'",
                [r["id"] for r in live],
                f"equivalent inputs produced {sorted(cats)}",
                "divergence may be intended; confirm which branch is correct",
                "medium"))

    for r in records:
        ms = r["first_ms"] or 0
        if r["class"].startswith("zlib_bomb") and r["category"] != "TIMEOUT" and ms > 120:
            out.append(finding("UNBOUNDED_INFLATE",
                               "slow reply to high-ratio zlib", [r["id"]],
                               f"{ms:.0f} ms for a {r['sent_len']} B packet",
                               "single sample; repeat before calling it a DoS"))
        if r["class"] == "mp_depth_50k" and r["category"] == "TIMEOUT":
            out.append(finding("DEPTH_RISK", "50k-deep nesting got no reply",
                               [r["id"]], "deep recursion likely rejected",
                               "depth limit and size limit are indistinguishable"))
        if r["class"] == "u32_len_prefix_max" and r["category"] == "SHORT_ERR":
            out.append(finding("LENGTH_UNCHECKED", "max u32 length prefix tolerated",
                               [r["id"]], "a packet claiming 4 GiB was parsed",
                               "tolerance is not proof of allocation"))
        if r["class"] == "zlib_header_only" and r["category"] == "TIMEOUT":
            out.append(finding("TRUNCATION_SILENT", "truncated zlib dropped silently",
                               [r["id"]], "cut stream produced no rejection",
                               "silent drop is normal for many servers"))
        if r["class"] == "cs:garbage_appended" and r["category"] != "TIMEOUT":
            out.append(finding("CHECKSUM_UNCHECKED", "garbage tail still answered",
                               [r["id"]], "trailing bytes did not break parsing",
                               "checksum may simply not exist on this type"))

    replay = [r for r in groups.get("st_replay", []) if r["class"] == "dup_connect"]
    if len(replay) >= 1 and all(r["category"] != "TIMEOUT" for r in replay):
        out.append(finding("NO_REPLAY_PROTECTION", "repeated connect answered again",
                           [r["id"] for r in replay],
                           "no nonce/sequence guard visible in the handshake",
                           "a second accept may be a legitimately new session"))

    bypass = [r for r in groups.get("st_bypass", [])
              if r["category"] in ("TYPED_REPLY", "LARGE_REPLY", "BAD_BODY")]
    if bypass:
        out.append(finding("STATE_BYPASS", "post-handshake types answered pre-handshake",
                           [r["id"] for r in bypass],
                           "gameplay types are not gated on session state",
                           "replies may be generic errors; inspect payload"))

    lat = [r["first_ms"] for r in records if r["first_ms"]]
    if len(lat) >= 8:
        m = median(lat)
        slow = [r for r in records if r["first_ms"] and r["first_ms"] > m * 6]
        if len(slow) >= 2:
            out.append(finding("ENCODING_ASYMMETRY",
                               f"{len(slow)} replies over 6x the median",
                               [r["id"] for r in slow],
                               f"median {m:.0f} ms, worst {max(r['first_ms'] for r in slow):.0f} ms",
                               "UDP timing is noisy; rerun before concluding"))

    for i, f in enumerate(out, 1):
        f["id"] = f"F{i:03d}"
    return out


def coverage(records):
    led = defaultdict(lambda: {"cases": 0, "signal": 0, "status": "inconclusive"})
    for r in records:
        e = led[r["group"]]
        e["cases"] += 1
        if has_signal(r["category"]):
            e["signal"] += 1
    for e in led.values():
        e["status"] = "proven" if e["signal"] else "inconclusive"
    proven = sum(1 for e in led.values() if e["status"] == "proven")
    total = len(led)
    return {"groups": dict(led), "proven": proven, "total": total,
            "ratio": round(proven / total, 2) if total else 0.0}


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def write_report(path, meta, records):
    doc = {"meta": {**meta,
                    "tool": f"bs_udp_audit_v2/{VERSION}",
                    "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
           "coverage": coverage(records),
           "findings": analyze(records),
           "cases": records}
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
    return doc, p


def render_summary(doc):
    cov = doc["coverage"]
    lines = [f"coverage: {cov['proven']}/{cov['total']} groups proven "
             f"({cov['ratio']:.0%})"]
    if cov["ratio"] < 0.6:
        lines.append("  -> below 0.6, do not call this comprehensive yet")
    for g, e in sorted(cov["groups"].items()):
        lines.append(f"  {g:16s} cases={e['cases']:3d} signal={e['signal']:3d} "
                     f"[{e['status']}]")
    lines.append(f"findings: {len(doc['findings'])}")
    for f in doc["findings"]:
        lines.append(f"  {f['id']} {f['severity']:6s} {f['title']} "
                     f"(conf={f['confidence']})")
        lines.append(f"       caveat: {f['caveat']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# selfcheck
# --------------------------------------------------------------------------

def selfcheck() -> list:
    bad = []
    for f in FRAMINGS:
        for c in COMPRESSIONS:
            raw = build(7, b"hello", {"framing": f, "compression": c,
                                      "checksum": "crc32_le"})
            body = raw[:-4]
            t, payload, ok = split(body, f)
            if not ok:
                bad.append(f"split broke for {f}/{c}")
                continue
            dec_ok, dec, _ = decode_payload(payload, c)
            if c != "none" and (not dec_ok or dec != b"hello"):
                bad.append(f"roundtrip broke for {f}/{c}")
    if len(p_discovery()) != 24:
        bad.append("discovery matrix is not 24")
    if len(p_sweep()) != 256:
        bad.append("sweep is not 256")
    if len(MP_MALFORMED) < 12:
        bad.append("msgpack corpus too small")
    fake = {"timed_out": False, "type": 0,
            "replies": [{"hex": "00", "len": 1}]}
    if classify(fake, {"framing": "type_byte", "compression": "none"})[0] == "TIMEOUT":
        bad.append("classifier mislabels a live reply")
    recs = [{"id": f"r{i}", "group": "g", "category": cat, "class": "x",
             "first_ms": 5, "sent_len": 10, "sent_hex": "00", "replies": [],
             "envelope": {}, "detail": {}, "phase": "p", "type": 0,
             "expect": "", "sent_truncated": False}
            for i, cat in enumerate(("REJECT", "TIMEOUT", "TYPED_REPLY"))]
    if not analyze(recs):
        bad.append("analyzer is blind to divergence")
    if coverage(recs)["ratio"] == 1.0:
        bad.append("coverage over-claims despite a timeout")
    return bad


# --------------------------------------------------------------------------
# cli
# --------------------------------------------------------------------------

def add_run_opts(p):
    p.add_argument("host", nargs="?", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--phases", default=",".join(ORDER))
    p.add_argument("--envelope", default=None,
                   help="framing/compression[/checksum]; skips discovery")
    p.add_argument("--session-hex", default=None)
    p.add_argument("--out", default=None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--rate", type=float, default=4.0)
    p.add_argument("--burst", type=int, default=2)
    p.add_argument("--window", type=float, default=0.25)
    p.add_argument("--window-discovery", type=float, default=1.0)
    p.add_argument("--window-sweep", type=float, default=0.6)
    p.add_argument("--discovery-tries", type=int, default=2)
    p.add_argument("--no-stop-on-first", action="store_true")
    p.add_argument("--jitter", type=float, default=0.25)
    p.add_argument("--max-packets", type=int, default=800)
    p.add_argument("--deadline", type=float, default=600.0)
    p.add_argument("--stall-after", type=int, default=8)
    p.add_argument("--max-replies", type=int, default=3)
    p.add_argument("--proto-version", type=int, default=1)


def build_cases(phase, args):
    return p_state(args.session_hex) if phase == "state" else PHASES[phase]()


def parse_envelope(s):
    parts = s.split("/")
    if len(parts) < 2:
        raise SystemExit("--envelope needs framing/compression[/checksum]")
    if parts[0] not in FRAMINGS or parts[1] not in COMPRESSIONS:
        raise SystemExit("unknown framing or compression")
    cs = parts[2] if len(parts) > 2 else "none"
    if cs not in CHECKSUMS:
        raise SystemExit("unknown checksum")
    return {"framing": parts[0], "compression": parts[1], "checksum": cs}


def cmd_analyze(path):
    doc = json.loads(pathlib.Path(path).read_text())
    doc["findings"] = analyze(doc.get("cases", []))
    doc["coverage"] = coverage(doc.get("cases", []))
    print(render_summary(doc))
    return 0


def cmd_replay(path, case_id, rate):
    doc = json.loads(pathlib.Path(path).read_text())
    meta = doc["meta"]
    match = next((c for c in doc.get("cases", []) if c["id"] == case_id), None)
    if not match:
        print(f"case {case_id} not found", file=sys.stderr)
        return 2
    packet = bytes.fromhex(match["sent_hex"])
    tx = Transport(meta["host"], meta["port"], rate, 2, 0.5, 3, 0.0)
    tx.open()
    try:
        rec = tx.exchange(packet)
    finally:
        tx.close()
    cat, detail = classify({**rec, "type": match["type"]}, match["envelope"])
    print(json.dumps({"case": case_id, "sent_len": len(packet),
                      "category": cat, "detail": detail,
                      "first_ms": rec["first_ms"],
                      "replies": rec["replies"]}, indent=2))
    return 0


def cmd_run(args):
    env = parse_envelope(args.envelope) if args.envelope else None
    phases = [p for p in (x.strip() for x in args.phases.split(",")) if p]
    for p in phases:
        if p not in PHASES:
            raise SystemExit(f"unknown phase: {p}")
    if env:
        phases = [p for p in phases if p != "discovery"]
    out = args.out or f"runs/{int(time.time())}-{args.host.replace('.', '_')}.json"

    if args.dry_run:
        total = sum(len(build_cases(p, args)) for p in phases)
        print(f"target: {args.host}:{args.port}/udp")
        print(f"dry run: {total} packets | phases={phases} | "
              f"envelope={env or 'auto-discovery'}")
        print(f"eta at {args.rate} pps ~ {total / max(args.rate, 0.1):.0f}s "
              f"(cap {args.max_packets} pkts / {args.deadline:.0f}s)")
        return 0

    want_discovery = env is None and "discovery" in phases
    if want_discovery:
        need = len(p_discovery()) * max(args.discovery_tries, 1)
        if args.max_packets < need:
            print(f"note: budget {args.max_packets} below the {need} discovery "
                  f"needs; raising it")
            args.max_packets = need

    runner = Runner(args.__dict__, env)
    meta = {"host": args.host, "port": args.port, "argv": sys.argv[1:]}
    print(f"target: {args.host}:{args.port}/udp")
    runner.tx.open()
    runner.tx.window = args.window_sweep if "sweep" in phases else args.window
    if want_discovery:
        runner.tx.window = args.window_discovery
    failed_discovery = False
    stalled = None
    try:
        if want_discovery:
            print(f"[discovery] probing 24 envelopes "
                  f"(window {args.window_discovery}s, tries {args.discovery_tries}) ...")
            found = runner.run_discovery(args.discovery_tries,
                                         not args.no_stop_on_first)
            if not found:
                failed_discovery = True
                meta["note"] = "discovery produced no reply"
                phases = [p for p in phases if p == "sweep"]
                print("no envelope answered; falling back to sweep only.",
                      file=sys.stderr)
            else:
                runner.env = found
                runner.tx.window = args.window
                meta["envelope"] = found
                print(f"[discovery] envelope proven: {found}")
            phases = [p for p in phases if p != "discovery"]

        for phase in phases:
            cases = build_cases(phase, args)
            print(f"[{phase}] {len(cases)} cases")
            for c in cases:
                runner.run_case(c)
                print(".", end="", flush=True)
            print()
    except Stall as e:
        stalled = str(e)
        meta["stalled"] = stalled
        print(f"\n[stall] {stalled}", file=sys.stderr)
    except KeyboardInterrupt:
        stalled = "interrupted"
        meta["stalled"] = stalled
        print("\n[interrupt]", file=sys.stderr)
    finally:
        runner.tx.close()

    meta["packets_sent"] = runner.sent
    meta["elapsed_s"] = round(time.monotonic() - runner.t0, 1)
    doc, path = write_report(out, meta, runner.records)
    hits = sum(1 for r in runner.records if has_signal(r["category"]))
    print()
    print(render_summary(doc))
    print(f"\nwritten: {path}")
    print(f"re-analyze:  python {os.path.basename(__file__)} --analyze {path}")
    if failed_discovery and hits == 0:
        return 2
    if stalled:
        return 3
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="bs_udp_audit_v2")
    ap.add_argument("--selfcheck", action="store_true")
    ap.add_argument("--analyze", metavar="FILE")
    ap.add_argument("--replay", metavar="FILE")
    ap.add_argument("--case-id")
    ap.add_argument("--replay-rate", type=float, default=1.0)
    args, rest = ap.parse_known_args(argv)

    if args.selfcheck:
        bad = selfcheck()
        for b in bad:
            print(f"FAIL {b}")
        print("OK" if not bad else f"{len(bad)} failure(s)")
        return 0 if not bad else 1
    if args.analyze:
        return cmd_analyze(args.analyze)
    if args.replay:
        if not args.case_id:
            raise SystemExit("--replay needs --case-id")
        return cmd_replay(args.replay, args.case_id, args.replay_rate)

    p = argparse.ArgumentParser(prog="bs_udp_audit_v2")
    add_run_opts(p)
    return cmd_run(p.parse_args(rest))


if __name__ == "__main__":
    sys.exit(main())