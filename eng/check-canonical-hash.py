#!/usr/bin/env python3
"""Computes the payload hash of an event read from standard input, without any MP Audit code.

Python's compact JSON with sorted keys equals RFC 8785 for the values the contract uses, as long as the names are
ASCII: Python sorts by code point and the RFC by UTF-16 code unit, and the two agree below U+10000.
"""
import hashlib
import json
import sys

event = json.load(sys.stdin)
event.pop("payloadhash", None)
text = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
print("sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest())
