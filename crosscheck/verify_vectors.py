#!/usr/bin/env python3
"""Run every Silent Receipts v1 test vector through the independent verifier.

Usage: verify_vectors.py [path-to-vectors.json] [-v]

Prints one line per mismatching field (case, field, expected, got) and exits
0 only if every case reproduces its `expected` object exactly.  With -v, the
verifier's internal reason for each failure is printed too.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import verifier  # noqa: E402

DEFAULT_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "..", "spec", "vectors.json")
FIELDS = ("verdict", "failed_step", "timestamp", "outputs", "caveats")


def run_case(case):
    return verifier.verify(case["receipt"], case["evidence"], case["anchor"],
                           case["policy"], case["bitcoin_headers"])


def main(argv):
    verbose = "-v" in argv
    args = [a for a in argv if a != "-v"]
    path = args[0] if args else DEFAULT_VECTORS
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("format") != "silent-receipts/v1":
        print("unexpected vector format %r" % doc.get("format"))
        return 2

    start = time.monotonic()
    passed = 0
    cases = doc["cases"]
    for case in cases:
        name = case.get("name", "?")
        expected = case["expected"]
        try:
            got = run_case(case)
        except Exception as e:  # a crash is a mismatch, not the end of the run
            print("%s: verifier raised %s: %s" % (name, type(e).__name__, e))
            continue
        bad = False
        for field in FIELDS:
            if expected.get(field) != got.get(field):
                bad = True
                print("%s: %s: expected %s, got %s" % (
                    name, field, json.dumps(expected.get(field)), json.dumps(got.get(field))))
        extra = set(expected) - set(FIELDS)
        if extra:
            bad = True
            print("%s: expected has fields this runner does not know: %s" % (name, sorted(extra)))
        if not bad:
            passed += 1
        elif verbose and "why" in got:
            print("    (%s)" % got["why"])
    elapsed = time.monotonic() - start
    print("%d/%d cases match (%.1f s)" % (passed, len(cases), elapsed))
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
