#!/usr/bin/env python3
"""
bs_udp_audit_v3.py — BombSquad UDP auditor, protocol-accurate.

Wire format taken from ballistica source (networking.h, network_reader.cc,
bascenev1/_hostprobe.py). No guessing about framing or compression.

Facts this build encodes
------------------------
* Every packet is one type byte + optional body. No length prefix, no
  checksum, no session id at the packet layer.
* Compression is Huffman on types 36/37 ONLY. Everything else is raw.
* Query packets carry a 4-byte random id that must be echoed back; a reply
  with the wrong id is discarded, exactly as the engine does.
* Type 22 (HOST_QUERY) is answered by every host generation. It is the
  entry point, and its response leaks the protocol version.
* Type 40 (HOST_REQUIREMENTS_QUERY) returns paged JSON: asset packages and
  a password flag.

What is still hypothesis
------------------------
* CLIENT_REQUEST (24) body layout. The engine builds it in C++; this build
  sends plausible layouts and judges them by the reply type, so a
  CLIENT_ACCEPT (25) or a typed DENY (26-29) both count as proof.
* Message-layer payloads after a handshake. No session is established here.

Safety: token bucket, packet budget, deadline, circuit breaker with canary,
socket drain. A report is always written.

Usage
-----
  selfcheck                 offline verification
  --dry-run                 plan, send nothing
  --phases ping             liveness + version disclosure (read-only)
  --phases request          handshake probes
  --analyze FILE            re-run findings on a saved run
  --replay FILE --case-id   re-send one recorded packet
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
from collections import defaultdict
from statistics import median

VERSION = "3.0.0"
DEFAULT_HOST = "65.21.16.214"
DEFAULT_PORT = 25363
MAX_HEX = 6000

# ---- protocol constants (networking.h) -----------------------------------
P_SIMPLE_PING = 11
P_SIMPLE_PONG = 12
P_JSON_PING = 13
P_JSON_PONG = 14
P_POKE = 21
P_HOST_QUERY = 22
P_HOST_QUERY_RESPONSE = 23
P_CLIENT_REQUEST = 24
P_CLIENT_ACCEPT = 25
P_CLIENT_DENY = 26
P_CLIENT_DENY_VERSION = 27
P_CLIENT_DENY_IN_PARTY = 28
P_CLIENT_DENY_FULL = 29
P_DISCONNECT_CLIENT_REQ = 32
P_DISCONNECT_CLIENT_ACK = 33
P_DISCONNECT_HOST_REQ = 34
P_DISCONNECT_HOST_ACK = 35
P_CLIENT_GAMEPACKET_COMPRESSED = 36
P_HOST_GAMEPACKET_COMPRESSED = 37
P_HOST_QUERY_V2 = 38
P_HOST_QUERY_RESPONSE_V2 = 39
P_REQUIREMENTS_QUERY = 40
P_REQUIREMENTS_RESPONSE = 41

SP_REQ = bytes([P_CLIENT_REQUEST])
DENY_TYPES = {P_CLIENT_DENY, P_CLIENT_DENY_VERSION,
              P_CLIENT_DENY_IN_PARTY, P_CLIENT_DENY_FULL}
QUERY_TYPES = {P_HOST_QUERY, P_HOST_QUERY_V2, P_REQUIREMENTS_QUERY}

# Protocol version at which the requirements exchange became mandatory.
LANG_STR_WIRE = 39

# ---- probes -------------------------------------------------------------

def case(phase, mtype, body, klass, group, expect="", qid=False):
    return {"phase": phase, "type": mtype, "body": body, "class": klass,
            "group": group, "expect": expect, "qid": qid}


def p_ping():
    return [
        case("ping", P_SIMPLE_PING, b"", "simple_ping", "pg_live",
             "a PONG proves the port speaks the engine protocol"),
        case("ping", P_JSON_PING, b"", "json_ping_empty", "pg_json"),
        case("ping", P_JSON_PING, b"{}", "json_ping_empty_obj", "pg_json"),
        case("ping", P_JSON_PING, b'{"v":1}', "json_ping_v1", "pg_json"),
        case("ping", P_JSON_PING, b'{"b":22939}', "json_ping_build", "pg_json"),
        case("ping", P_JSON_PING, b"x", "json_ping_1byte", "pg_json"),
        case("ping", P_JSON_PING, b"{", "json_ping_truncated", "pg_json"),
        case("ping", P_JSON_PING, b"[" * 400, "json_ping_deep", "pg_json"),
        case("ping", P_POKE, b"", "poke", "pg_misc"),
        case("ping", 200, b"", "unknown_type_200", "pg_unknown"),
        case("ping", 255, b"", "unknown_type_255", "pg_unknown"),
        case("ping", 42, b"", "unassigned_type_42", "pg_unknown"),
    ]


def p_version():
    out = []
    for f in (P_HOST_QUERY, P_HOST_QUERY_V2):
        out.append(case("version", f, b"", f"host_query_{f}", "vq_query",
                        "response 23/39 leaks the protocol version", qid=True))
    out.append(case("version", P_HOST_QUERY, b"\x00" * 4, "host_query_zero_id",
                    "vq_qid"))
    out.append(case("version", P_HOST_QUERY, b"", "host_query_no_qid",
                    "vq_qid", "does a missing query id still get answered?"))
    return out


def p_requirements():
    v1 = b'{"v":1,"b":22939,"p":0}'
    v0 = b'{"v":0,"b":22939,"p":0}'
    return [
        case("requirements", P_REQUIREMENTS_QUERY, v1, "reqs_page0_v1",
             "rq_valid", "fragment lists asset packages and pw flag", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, v0, "reqs_page0_v0",
             "rq_version", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b'{"v":1,"p":1}',
             "reqs_page1_no_build", "rq_fields", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b'{"v":1,"b":0,"p":0}',
             "reqs_build_zero", "rq_fields", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b'{"v":1,"b":22939,"p":63}',
             "reqs_page63", "rq_paging", "page count cap is 64", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b'{"v":1,"b":22939,"p":999}',
             "reqs_page999", "rq_paging", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b'{"v":1,"b":22939,"p":-1}',
             "reqs_page_negative", "rq_paging", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b"", "reqs_empty",
             "rq_malformed", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b"{", "reqs_truncated_json",
             "rq_malformed", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b"[]", "reqs_json_array",
             "rq_malformed", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b'{"v":1,"b":22939,"p":0,'
             b'"x":"' + b"A" * 900 + b'"}', "reqs_pad_900", "rq_size", qid=True),
        case("requirements", P_REQUIREMENTS_QUERY, b'{"v":1,"b":22939,"p":0,'
             b'"x":"' + b"A" * 60000 + b'"}', "reqs_pad_60k", "rq_size", qid=True),
    ]


def p_request():
    """CLIENT_REQUEST layouts. Any accept or typed deny is proof."""
    out = []
    for f in (P_HOST_QUERY, P_HOST_QUERY_V2):
        out.append(case("request", f, b"", f"pre_connect_query_{f}",
                        "rq_prep", "establish host state first", qid=True))
    bodies = {
        "bare": b"",
        "v1": b"\x01",
        "v1_build_le": b"\x01" + struct.pack("<i", 22939),
        "build_le_v1": struct.pack("<i", 22939) + b"\x01",
        "u16_le": struct.pack("<H", 1),
        "u32_le": struct.pack("<I", 1),
        "v1_name": b"\x01anonymous",
        "v1_len_name": b"\x01\x09anonymous",
    }
    for name, body in bodies.items():
        out.append(case("request", P_CLIENT_REQUEST, body, f"request_{name}",
                        "rq_layout"))
    return out


def p_bounds():
    return [
        case("bounds", P_CLIENT_REQUEST, b"\x01" + b"\x00" * 1200,
             "request_pad_1200", "bd_request"),
        case("bounds", P_CLIENT_REQUEST, b"\x01" + b"\x00" * 9000,
             "request_pad_9000", "bd_request",
             "reader buffer is 10000 bytes"),
        case("bounds", P_CLIENT_REQUEST, b"\x01" + b"\x00" * 9999,
             "request_pad_9999", "bd_request", "one byte under the buffer"),
        case("bounds", P_CLIENT_REQUEST, b"\x01" + b"\x00" * 10001,
             "request_pad_10001", "bd_request", "one byte over the buffer"),
        case("bounds", P_REQUIREMENTS_QUERY, b'{"v":1,"b":22939,"p":0,'
             b'"x":"' + b"A" * 9800 + b'"}', "reqs_near_buffer", "bd_query",
             qid=True),
    ]


def p_state():
    return [
        case("state", P_DISCONNECT_CLIENT_REQ, b"", "disconnect_no_session",
             "st_bypass"),
        case("state", P_CLIENT_ACCEPT, b"", "accept_as_client", "st_bypass"),
        case("state", P_CLIENT_GAMEPACKET_COMPRESSED, b"", "gamepacket_empty",
             "st_bypass"),
        case("state", P_CLIENT_GAMEPACKET_COMPRESSED, b"\x00" * 64,
             "gamepacket_zero_64", "st_gamepacket",
             "huffman path, needs a session to matter"),
        case("state", P_CLIENT_GAMEPACKET_COMPRESSED, b"\xff" * 64,
             "gamepacket_ff_64", "st_gamepacket"),
    ]


PHASES = {"ping": p_ping, "version": p_version,
          "requirements": p_requirements, "request": p_request,
          "bounds": p_bounds, "state": p_state}
ORDER = ("ping", "version", "requirements", "request", "bounds", "state")

# ---- transport ----------------------------------------------------------

class TokenBucket:
    def __init__(self, rate, burst):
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

    def exchange(self, packet):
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

# ---- classify -----------------------------------------------------------

def classify(rec, c):
    """Judge a reply. Returns (category, detail). Echo of the query id is
    mandatory for query types, mirroring the engine's own filter."""
    if rec["timed_out"]:
        return "TIMEOUT", {}
    want_qid = c["body"][:4] if c["qid"] else None
    for r in rec["replies"]:
        raw = bytes.fromhex(r["hex"])
        if not raw:
            continue
        rt = raw[0]
        detail = {"reply_type": rt, "reply_len": len(raw)}
        if want_qid is not None:
            if len(raw) < 5 or raw[1:5] != want_qid:
                detail["qid_echo"] = False
                continue
            detail["qid_echo"] = True
        if rt == P_HOST_QUERY_RESPONSE and len(raw) >= 9:
            detail["host_protocol"] = int.from_bytes(raw[5:9], "little")
        if rt == P_HOST_QUERY_RESPONSE_V2:
            detail["v2"] = True
        if rt == P_REQUIREMENTS_RESPONSE:
            try:
                body = json.loads(raw[5:])
                detail["reqs"] = body if isinstance(body, dict) else "not-a-dict"
            except ValueError:
                detail["reqs"] = "bad-json"
        if rt == P_SIMPLE_PONG:
            return "PONG", detail
        if rt == P_JSON_PONG:
            return "JSON_PONG", detail
        if rt == P_CLIENT_ACCEPT:
            return "ACCEPT", detail
        if rt in DENY_TYPES:
            return "DENY", detail
        if rt in (P_HOST_QUERY_RESPONSE, P_HOST_QUERY_RESPONSE_V2,
                  P_REQUIREMENTS_RESPONSE):
            return "QUERY_RESPONSE", detail
        if rt in (P_DISCONNECT_CLIENT_ACK, P_DISCONNECT_HOST_ACK):
            return "ACK", detail
        return "OTHER", detail
    return "FOREIGN", {"replies": len(rec["replies"]),
                       "types": [bytes.fromhex(r["hex"])[:1].hex()
                                 for r in rec["replies"] if r["hex"]]}


def has_signal(cat):
    return cat not in ("TIMEOUT", "FOREIGN")

# ---- runner -------------------------------------------------------------

class Stall(Exception):
    pass


class Runner:
    def __init__(self, cfg):
        self.cfg = cfg
        self.tx = Transport(cfg["host"], cfg["port"], cfg["rate"], cfg["burst"],
                            cfg["window"], cfg["max_replies"], cfg["jitter"])
        self.sent = 0
        self.dead = 0
        self.t0 = time.monotonic()
        self.records = []
        self.canary = None
        self.protocol = None

    def guard(self):
        if self.sent >= self.cfg["max_packets"]:
            raise Stall(f"packet budget {self.cfg['max_packets']} exhausted")
        if time.monotonic() - self.t0 > self.cfg["deadline"]:
            raise Stall(f"deadline {self.cfg['deadline']}s reached")

    def circuit(self, cat):
        if has_signal(cat):
            self.dead = 0
            return
        self.dead += 1
        if self.dead >= self.cfg["stall_after"]:
            alive = self.canary and not self.tx.exchange(self.canary)["timed_out"]
            if not alive:
                raise Stall(f"{self.dead} dead replies; canary dead too")
            self.dead = 0

    def packet(self, c):
        qid = os.urandom(4) if c["qid"] else b""
        return bytes([c["type"]]) + qid + c["body"]

    def run_case(self, c):
        self.guard()
        pkt = self.packet(c)
        rec = self.tx.exchange(pkt)
        self.sent += 1
        cat, detail = classify(rec, c)
        if has_signal(cat) and self.canary is None:
            self.canary = pkt
        if detail.get("host_protocol") is not None:
            self.protocol = detail["host_protocol"]
        self.circuit(cat)
        out = {"id": uuid.uuid4().hex[:10], **c, "category": cat,
               "detail": detail, "first_ms": rec["first_ms"],
               "sent_len": rec["sent_len"], "sent_hex": rec["sent_hex"][:MAX_HEX],
               "replies": rec["replies"][:2]}
        out.pop("body", None)
        self.records.append(out)
        if has_signal(cat):
            print(f"  HIT {c['class']:28s} -> {cat}", flush=True)
        return out

# ---- analyze ------------------------------------------------------------

SEVERITY = {"ALIVE": "info", "VERSION_EXPOSED": "low", "VERSION_MISMATCH_BRANCH":
            "low", "REQS_UNVALIDATED": "low", "REQS_PAGING_LAX": "low",
            "BODY_UNCHECKED": "medium", "OVERSIZE_ACCEPTED": "medium",
            "STATE_BYPASS": "low", "LAYOUT_AMBIGUOUS": "info",
            "JSON_LAX": "low", "SILENT": "info"}


def finding(key, title, ids, interp, caveat, conf="low"):
    return {"id": None, "key": key, "severity": SEVERITY[key], "title": title,
            "evidence": ids, "interpretation": interp, "caveat": caveat,
            "confidence": conf}


def analyze(records):
    out = []
    by = defaultdict(list)
    for r in records:
        by[r["group"]].append(r)

    live = [r for r in records if r["category"] == "PONG"]
    if live:
        out.append(finding("ALIVE", "SIMPLE_PING answered with PONG",
                           [r["id"] for r in live],
                           "the port speaks the engine UDP protocol, not a "
                           "generic service", "one direction only", "high"))

    ver = [r for r in records if r["detail"].get("host_protocol") is not None]
    for r in ver:
        p = r["detail"]["host_protocol"]
        if 0 < p < 10000:
            out.append(finding("VERSION_EXPOSED", f"protocol version {p} disclosed",
                               [r["id"]], "host query answers with its version",
                               "version alone says nothing about safety", "high"))
            break

    vq = [r for r in records if r["group"] == "vq_qid"]
    answered_no_id = [r for r in vq if r["class"] == "host_query_no_qid"
                      and r["category"] == "QUERY_RESPONSE"]
    if answered_no_id:
        out.append(finding("BODY_UNCHECKED", "host query answered without a query id",
                           [r["id"] for r in answered_no_id],
                           "the 4-byte id is not validated before replying",
                           "the engine does not filter either; low impact", "low"))

    lax = [r for r in records if r["group"] == "rq_malformed"
           and r["category"] == "QUERY_RESPONSE"]
    if lax:
        out.append(finding("REQS_UNVALIDATED", "malformed requirements query answered",
                           [r["id"] for r in lax],
                           "no version/field check before parsing",
                           "replies may be default fragments", "low"))

    pag = [r for r in records if r["group"] == "rq_paging"
           and r["category"] == "QUERY_RESPONSE"]
    odd = [r for r in pag if r["class"] in ("reqs_page999", "reqs_page_negative")]
    if odd:
        out.append(finding("REQS_PAGING_LAX", "out-of-range page still answered",
                           [r["id"] for r in odd],
                           "page numbers are not clamped or rejected",
                           "client caps at 64 itself", "low"))

    jl = [r for r in records if r["group"] == "pg_json"
          and r["category"] == "JSON_PONG"]
    if jl:
        out.append(finding("JSON_LAX", "JSON ping answered",
                           [r["id"] for r in jl],
                           "JSON path is reachable without a session",
                           "answer content not inspected here", "low"))

    over = [r for r in records if r["class"].startswith("request_pad_")
            and r["category"] in ("ACCEPT", "DENY")]
    if over:
        big = [r for r in over if "9000" in r["class"] or "10001" in r["class"]]
        if big:
            out.append(finding("OVERSIZE_ACCEPTED", "request parsed near buffer size",
                               [r["id"] for r in big],
                               "reader buffer is 10000 bytes; larger bodies still "
                               "reached the logic thread",
                               "parsing != acceptance; session state unknown",
                               "medium"))

    bypass = [r for r in records if r["group"] == "st_bypass"
              and r["category"] in ("ACCEPT", "DENY", "QUERY_RESPONSE", "ACK")]
    if bypass:
        out.append(finding("STATE_BYPASS", "post-handshake types answered without one",
                           [r["id"] for r in bypass],
                           "gameplay types are not gated on session state",
                           "replies may be refusals; check category", "low"))

    lay = [r for r in by.get("rq_layout", []) if r["category"] == "TIMEOUT"]
    if lay and len(lay) == len(by.get("rq_layout", [])):
        out.append(finding("LAYOUT_AMBIGUOUS", "no request layout answered",
                           [r["id"] for r in lay],
                           "CLIENT_REQUEST body layout still unknown; the C++ "
                           "builder was not read",
                           "send a real capture to confirm", "medium"))

    if not [r for r in records if has_signal(r["category"])]:
        out.append(finding("SILENT", "nothing answered at all", [],
                           "wrong port, firewalled, or server down",
                           "no conclusion beyond reachability", "high"))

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
    return {"groups": dict(led), "proven": proven, "total": len(led),
            "ratio": round(proven / len(led), 2) if led else 0.0}

# ---- report -------------------------------------------------------------

def write_report(path, meta, records):
    doc = {"meta": {**meta, "tool": f"bs_udp_audit_v3/{VERSION}",
                    "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                               time.gmtime())},
           "coverage": coverage(records), "findings": analyze(records),
           "cases": records}
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=2, ensure_ascii=False))
    return doc, p


def summary(doc):
    cov = doc["coverage"]
    lines = [f"coverage: {cov['proven']}/{cov['total']} groups proven "
             f"({cov['ratio']:.0%})"]
    if cov["ratio"] < 0.6:
        lines.append("  -> below 0.6, not comprehensive")
    for g, e in sorted(cov["groups"].items()):
        lines.append(f"  {g:14s} cases={e['cases']:3d} signal={e['signal']:3d} "
                     f"[{e['status']}]")
    lines.append(f"findings: {len(doc['findings'])}")
    for f in doc["findings"]:
        lines.append(f"  {f['id']} {f['severity']:6s} {f['title']} "
                     f"(conf={f['confidence']})")
        lines.append(f"       caveat: {f['caveat']}")
    return "\n".join(lines)

# ---- selfcheck ----------------------------------------------------------

def selfcheck():
    bad = []
    qid = b"\xaa\xbb\xcc\xdd"
    c = case("version", P_HOST_QUERY, qid, "x", "g", qid=True)
    good = {"timed_out": False, "replies": [
        {"hex": (bytes([P_HOST_QUERY_RESPONSE]) + qid
                 + struct.pack("<I", 39)).hex()}]}
    cat, d = classify(good, c)
    if cat != "QUERY_RESPONSE" or d.get("host_protocol") != 39:
        bad.append("version reply not parsed")
    wrong = {"timed_out": False, "replies": [
        {"hex": (bytes([P_HOST_QUERY_RESPONSE]) + b"\x01\x02\x03\x04"
                 + struct.pack("<I", 39)).hex()}]}
    if classify(wrong, c)[0] != "FOREIGN":
        bad.append("mismatched query id accepted")
    if classify({"timed_out": True, "replies": []}, c)[0] != "TIMEOUT":
        bad.append("timeout misclassified")
    if classify({"timed_out": False, "replies": [{"hex": "0c"}]}, c)[0] != "PONG":
        bad.append("pong misclassified")
    req = case("requirements", P_REQUIREMENTS_QUERY, qid, "x", "g", qid=True)
    rr = {"timed_out": False, "replies": [
        {"hex": (bytes([P_REQUIREMENTS_RESPONSE]) + qid
                 + b'{"v":1,"p":0,"n":1,"r":{"pw":1}}').hex()}]}
    cat, d = classify(rr, req)
    if d.get("reqs", {}).get("r", {}).get("pw") != 1:
        bad.append("requirements json not parsed")
    if len(p_ping()) < 8 or len(p_request()) < 6:
        bad.append("probe sets too small")
    recs = [{"id": "r1", "group": "pg_live", "category": "TIMEOUT",
             "class": "x", "detail": {}, "first_ms": 5, "sent_len": 1,
             "sent_hex": "0b", "replies": []}]
    if not analyze(recs):
        bad.append("analyzer silent on empty run")
    if coverage(recs)["ratio"] != 0.0:
        bad.append("coverage over-claims")
    return bad

# ---- cli ----------------------------------------------------------------

def add_opts(p):
    p.add_argument("host", nargs="?", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--phases", default=",".join(ORDER))
    p.add_argument("--out", default=None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--rate", type=float, default=3.0)
    p.add_argument("--burst", type=int, default=2)
    p.add_argument("--window", type=float, default=0.6)
    p.add_argument("--jitter", type=float, default=0.2)
    p.add_argument("--max-packets", type=int, default=300)
    p.add_argument("--deadline", type=float, default=420.0)
    p.add_argument("--stall-after", type=int, default=10)
    p.add_argument("--max-replies", type=int, default=3)


def cmd_analyze(path):
    doc = json.loads(pathlib.Path(path).read_text())
    doc["findings"] = analyze(doc.get("cases", []))
    doc["coverage"] = coverage(doc.get("cases", []))
    print(summary(doc))
    return 0


def cmd_replay(path, cid, rate):
    doc = json.loads(pathlib.Path(path).read_text())
    meta = doc["meta"]
    m = next((c for c in doc.get("cases", []) if c["id"] == cid), None)
    if not m:
        print("case not found", file=sys.stderr)
        return 2
    tx = Transport(meta["host"], meta["port"], rate, 2, 0.8, 3, 0.0)
    tx.open()
    try:
        rec = tx.exchange(bytes.fromhex(m["sent_hex"]))
    finally:
        tx.close()
    cat, d = classify(rec, m)
    print(json.dumps({"case": cid, "category": cat, "detail": d,
                      "first_ms": rec["first_ms"], "replies": rec["replies"]},
                     indent=2))
    return 0


def cmd_run(a):
    phases = [x.strip() for x in a.phases.split(",") if x.strip()]
    for p in phases:
        if p not in PHASES:
            raise SystemExit(f"unknown phase: {p}")
    out = a.out or f"runs/{int(time.time())}-{a.host.replace('.', '_')}.json"

    if a.dry_run:
        n = sum(len(PHASES[p]()) for p in phases)
        print(f"target: {a.host}:{a.port}/udp")
        print(f"dry run: {n} packets | phases={phases}")
        print(f"eta at {a.rate} pps ~ {n / max(a.rate, 0.1):.0f}s "
              f"(cap {a.max_packets})")
        return 0

    r = Runner(a.__dict__)
    meta = {"host": a.host, "port": a.port, "argv": sys.argv[1:]}
    print(f"target: {a.host}:{a.port}/udp")
    r.tx.open()
    stalled = None
    try:
        for ph in phases:
            cs = PHASES[ph]()
            print(f"[{ph}] {len(cs)} cases")
            for c in cs:
                r.run_case(c)
                print(".", end="", flush=True)
            print()
            if ph == "version" and r.protocol is not None:
                print(f"  host protocol = {r.protocol}"
                      + (" (legacy, no requirements)"
                         if r.protocol < LANG_STR_WIRE else ""))
                meta["host_protocol"] = r.protocol
    except Stall as e:
        stalled = str(e)
        meta["stalled"] = stalled
        print(f"\n[stall] {stalled}", file=sys.stderr)
    except KeyboardInterrupt:
        stalled = "interrupted"
        meta["stalled"] = stalled
        print("\n[interrupt]", file=sys.stderr)
    finally:
        r.tx.close()

    meta["packets_sent"] = r.sent
    meta["elapsed_s"] = round(time.monotonic() - r.t0, 1)
    doc, path = write_report(out, meta, r.records)
    print()
    print(summary(doc))
    print(f"\nwritten: {path}")
    print(f"re-analyze: python {os.path.basename(__file__)} --analyze {path}")
    return 3 if stalled else 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="bs_udp_audit_v3")
    ap.add_argument("--selfcheck", action="store_true")
    ap.add_argument("--analyze")
    ap.add_argument("--replay")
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

    p = argparse.ArgumentParser(prog="bs_udp_audit_v3")
    add_opts(p)
    return cmd_run(p.parse_args(rest))


if __name__ == "__main__":
    sys.exit(main())