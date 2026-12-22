#!/usr/bin/env python3
"""Silent Receipts demo server.

Serves the demo pages and runs the `receipt` CLI for them. All checking happens
in the CLI; this file is glue. Standard library only.

    DEMO_PASSWORD=... RECEIPT_BIN=target/release/receipt python3 web/serve.py

Anyone can list and verify the demo's receipts. The testing wallet (/wallet/*)
spends real signet coins with the keys in data/, so it needs the password, and
is off unless DEMO_PASSWORD is set, 20 characters or more.

A fresh demo has two stages, because a receipt only proves a payment to a code
known to be older than the payment:
  1. new code: archive the old identity, make a new one, timestamp its code;
  2. pay: allowed once the timestamp is in a Bitcoin block and PAY_GAP_SECS have
     passed since. Receipts are issued when the payment confirms.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ENV = os.environ.get
BIND = ENV("BIND", "127.0.0.1")
PORT = int(ENV("PORT", "8552"))
RECEIPT_BIN = ENV("RECEIPT_BIN", "target/release/receipt")
DATA_DIR = ENV("DATA_DIR", "data")
RECEIPT_DIR = ENV("RECEIPT_DIR", os.path.join(DATA_DIR, "receipts"))
CACHE_DIR = ENV("CACHE_DIR", os.path.join(DATA_DIR, "cache"))
OTS_DIR = ENV("OTS_DIR", os.path.join(DATA_DIR, "ots"))
KEYS_FILE = ENV("KEYS_FILE", os.path.join(DATA_DIR, "keys.json"))
SENDER_FILE = ENV("SENDER_FILE", os.path.join(DATA_DIR, "sender.json"))
STATE_FILE = os.path.join(DATA_DIR, "demo-state.json")
QUEUE_FILE = os.path.join(DATA_DIR, "mint-queue.json")
STAMP_FILE = os.path.join(OTS_DIR, "artifacts", "address.txt")
ESPLORA = ENV("ESPLORA", "https://mempool.space/signet/api")
BITCOIN_ESPLORA = ENV("BITCOIN_ESPLORA", "https://mempool.space/api")
# Passed to `receipt verify --min-gap-secs` when set; the CLI's default is a day.
MIN_GAP_SECS = ENV("MIN_GAP_SECS")
PAY_GAP_SECS = int(ENV("PAY_GAP_SECS", MIN_GAP_SECS or "86400"))
PASSWORD = ENV("DEMO_PASSWORD", "")
# Guessing is slowed, not counted (a count would let anyone lock the operator
# out), so the password itself must be out of reach: 20 characters or more.
MIN_PASSWORD = 20
WALLET_ON = len(PASSWORD) >= MIN_PASSWORD
COOKIE_SECURE = ENV("COOKIE_SECURE", "") == "1"
WEB_DIR = os.path.dirname(os.path.abspath(__file__))

NETWORK = "signet"
FEE = 400
PAYMENT = 5000
SESSION_SECS = 12 * 3600
MAX_BODY = 4096
MAX_WITNESSED = 500
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.json$")
TXID = re.compile(r"^[0-9a-f]{64}$")
# A real signet transaction with no taproot output: it cannot pay anyone's code.
NONPAY_TX = "6b5ee9e16948e2bfca1a7a31b318b7f8509929bc18fae92a494462824ff63fc1"
GENERATOR = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
}

_wallet_lock = threading.Lock()
_auth_lock = threading.Lock()
_sessions = {}  # token -> (expires, csrf token)
_logins = threading.BoundedSemaphore(4)  # login attempts in progress
_verifies = []  # times of recent verifications
_witness_lock = threading.Lock()


class Refused(Exception):
    """An error to show the user, with an HTTP status."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def find_ots():
    for c in (ENV("OTS_BIN"), "/opt/ots/bin/ots", os.path.expanduser("~/.venvs/ots/bin/ots")):
        if c and os.path.isfile(c):
            return c
    return shutil.which("ots") or "ots"


OTS_BIN = find_ots()


# ---------------------------------------------------------------- helpers

def http(base, path, data=None):
    req = urllib.request.Request(base + path, data=data, headers={"User-Agent": "silent-receipts"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read()


def esplora_json(path):
    return json.loads(http(ESPLORA, path))


def run(*args, timeout=60):
    """Run the CLI. Returns (exit code, stdout, stderr)."""
    p = subprocess.run([RECEIPT_BIN, *args], capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr.strip()


def must(*args, timeout=60):
    code, out, err = run(*args, timeout=timeout)
    if code != 0:
        raise Refused(500, f"receipt {args[0]}: {err[-400:] or 'failed'}")
    return out


def load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(value, f, indent=2)
    os.replace(tmp, path)


def recent(times, window):
    now = time.time()
    times[:] = [t for t in times if now - t < window]
    return len(times)


# ---------------------------------------------------------------- receipts

def list_receipts():
    items = []
    if not os.path.isdir(RECEIPT_DIR):
        return items
    for name in sorted(os.listdir(RECEIPT_DIR)):
        if not SAFE_NAME.match(name):
            continue
        r = load(os.path.join(RECEIPT_DIR, name))
        if not isinstance(r, dict):
            continue
        items.append({
            "file": name,
            "prover": str(r.get("prover", "?")),
            "claim": str(r.get("claim", "?")),
            "txid": str(r.get("txid", "?")),
            "address": str(r.get("address", "?")),
            "verifier": str(r.get("verifier", "?")),
            "outputs": len(r.get("outputs") or []),
        })
    return items


def verify(name, expect_verifier):
    if not SAFE_NAME.match(name or ""):
        raise Refused(400, "bad receipt name")
    path = os.path.join(RECEIPT_DIR, name)
    if not os.path.isfile(path):
        raise Refused(404, "no such receipt")
    with _auth_lock:
        if recent(_verifies, 60) >= 30:
            raise Refused(429, "too many verifications; try again in a minute")
        _verifies.append(time.time())
    args = ["verify", "--receipt", path, "--cache", CACHE_DIR]
    if expect_verifier:
        args += ["--expect-verifier", expect_verifier[:256]]
    if MIN_GAP_SECS:
        args += ["--min-gap-secs", MIN_GAP_SECS]
    code, out, err = run(*args)
    if code not in (0, 3):  # 3: a verdict other than proven, still a report
        print(f"verify {name}: exit {code}: {err[-400:]}", file=sys.stderr)
        raise Refused(500, "the verifier failed")
    threading.Thread(target=witness, args=(out,), daemon=True).start()
    return json.loads(out)


def witness(report):
    """Timestamp the verdict too. Purely for fun; nothing depends on it."""
    try:
        d = os.path.join(OTS_DIR, "verifications")
        os.makedirs(d, exist_ok=True)
        with _witness_lock:
            n = len([f for f in os.listdir(d) if f.endswith(".json")]) + 1
            if n > MAX_WITNESSED:
                return
            path = os.path.join(d, f"verification-{n:04d}.json")
            with open(path, "w") as f:
                f.write(report)
        subprocess.run([OTS_BIN, "stamp", path], capture_output=True, timeout=30)
    except Exception:
        pass


def list_timestamps():
    items = []
    for sub in ("artifacts", "verifications"):
        d = os.path.join(OTS_DIR, sub)
        if os.path.isdir(d):
            items += [{"name": n, "kind": sub} for n in sorted(os.listdir(d)) if n.endswith(".ots")]
    return {"total": len(items), "items": items[-80:]}


# ---------------------------------------------------------------- wallet

def sender():
    s = load(SENDER_FILE)
    if not s:
        raise Refused(409, "no sender wallet on this server")
    return s


def current_code():
    keys = load(KEYS_FILE)
    return keys and keys.get("address")


def coins():
    """The sender's coins, at its main address and every change address."""
    s = sender()
    found = []
    for address in [s["address"]] + [c["address"] for c in s.get("change", [])]:
        for u in esplora_json(f"/address/{address}/utxo"):
            found.append(u)
    return found


def pay(code):
    """Pay `code` from the sender's largest coin. Returns the send result."""
    utxos = coins()
    if not utxos:
        raise Refused(409, "the sender wallet is empty: fund it from a signet faucet")
    u = max(utxos, key=lambda x: x["value"])
    amount = min(PAYMENT, u["value"] - FEE - 400)
    if amount < 1000:
        raise Refused(409, f"the largest coin is too small ({u['value']} sats)")
    spk = esplora_json(f"/tx/{u['txid']}")["vout"][u["vout"]]["scriptpubkey"]
    sent = json.loads(must(
        "send", "--sender", SENDER_FILE, "--to", code, "--amount", str(amount),
        "--fee", str(FEE), "--utxo", f"{u['txid']}:{u['vout']}:{u['value']}:{spk}"))
    try:
        txid = http(ESPLORA, "/tx", data=sent["hex"].encode()).decode().strip()
    except urllib.error.HTTPError as e:
        raise Refused(502, "broadcast: " + e.read().decode(errors="replace")[:300])
    if txid != sent["txid"]:
        raise Refused(502, "the broadcast returned an unexpected txid")
    return sent


def stamp_status(state):
    """Has the code's timestamp reached Bitcoin, and when may it be paid?"""
    ots = STAMP_FILE + ".ots"
    if state.get("stamp_time"):
        return state
    if not os.path.isfile(ots):
        return state
    if time.time() - state.get("upgraded_at", 0) > 300:  # calendars: at most every 5 min
        subprocess.run([OTS_BIN, "upgrade", ots], capture_output=True, timeout=60)
        state["upgraded_at"] = time.time()
    info = subprocess.run([OTS_BIN, "info", ots], capture_output=True, text=True, timeout=20).stdout
    heights = [int(h) for h in re.findall(r"BitcoinBlockHeaderAttestation\((\d+)\)", info)]
    if heights:
        height = min(heights)
        block = json.loads(http(BITCOIN_ESPLORA, f"/block/{http(BITCOIN_ESPLORA, f'/block-height/{height}').decode().strip()}"))
        state["stamp_height"], state["stamp_time"] = height, block["timestamp"]
    return state


def wallet_status():
    s = sender()
    state = load(STATE_FILE, {})
    out = {"address": s["address"], "code": current_code(), "state": state,
           "pay_gap_secs": PAY_GAP_SECS, "queue": load(QUEUE_FILE, [])}
    try:
        utxos = coins()
        out["balance_sats"] = sum(u["value"] for u in utxos)
        out["coins"] = len(utxos)
    except Exception as e:
        out["error"] = f"esplora: {e}"
    if state.get("stamp_time"):
        out["pay_after"] = state["stamp_time"] + PAY_GAP_SECS
    return out


def queue(txid, jobs):
    q = load(QUEUE_FILE, [])
    q.append({"txid": txid, "jobs": jobs, "queued_at": int(time.time())})
    save(QUEUE_FILE, q)


def background():
    """Follow the code's timestamp, and issue queued receipts once their payment
    confirms: provers refuse unconfirmed transactions."""
    while True:
        time.sleep(30)
        try:
            with _wallet_lock:
                follow_stamp()
                mint_queue()
        except Exception as e:  # never let the thread die
            print(f"background: {type(e).__name__}: {e}", file=sys.stderr)


def follow_stamp():
    try:
        state = load(STATE_FILE, {})
        if state.get("stage") == "stamped" and not state.get("stamp_time"):
            save(STATE_FILE, stamp_status(state))
    except Exception as e:
        print(f"timestamp status: {type(e).__name__}: {e}", file=sys.stderr)


def mint_queue():
    """Each payment on its own: one that keeps failing (the chain source down, a
    bad entry) waits longer each time, up to an hour, and never holds up others."""
    q = load(QUEUE_FILE, [])
    if not isinstance(q, list):
        print(f"{QUEUE_FILE} is not a list; ignoring it", file=sys.stderr)
        return
    left, changed, now = [], False, time.time()
    for entry in q:
        if not isinstance(entry, dict) or "txid" not in entry:
            print(f"dropping a malformed queue entry: {entry!r:.100}", file=sys.stderr)
            changed = True
            continue
        if entry.get("retry_at", 0) > now:
            left.append(entry)
            continue
        try:
            done = mint(entry)
        except Exception as e:
            failures = entry.get("failures", 0) + 1
            entry.update(failures=failures, retry_at=now + min(3600, 30 * 2 ** failures))
            print(f"receipts for {entry['txid']}: {type(e).__name__}: {e}", file=sys.stderr)
            done, changed = False, True
        if done:
            changed = True
        else:
            left.append(entry)
    if changed:
        save(QUEUE_FILE, left)


def mint(entry):
    if not esplora_json(f"/tx/{entry['txid']}/status").get("confirmed"):
        return False
    for txid in {entry["txid"], NONPAY_TX}:
        must("fetch", "--txid", txid, "--network", NETWORK, "--cache", CACHE_DIR)
    os.makedirs(RECEIPT_DIR, exist_ok=True)
    stamp = [] if not os.path.isfile(STAMP_FILE + ".ots") else ["--timestamp", STAMP_FILE + ".ots"]
    for job in entry["jobs"]:
        out = os.path.join(RECEIPT_DIR, job["out"])
        if os.path.exists(out):  # issued on an earlier pass that then failed
            continue
        common = ["--verifier", job["verifier"], "--cache", CACHE_DIR, "--out", out]
        if job["kind"] == "receiver":
            paid = job.get("txid", entry["txid"]) == entry["txid"]
            must("prove", "--txid", job.get("txid", entry["txid"]), "--keys", KEYS_FILE,
                 *(["--own", *stamp] if paid else []), *common)
        elif job["kind"] == "sender":
            must("prove-sent", "--txid", entry["txid"], "--to", job["to"],
                 "--sender", SENDER_FILE, *common)
        elif job["kind"] == "forge":
            r = load(os.path.join(RECEIPT_DIR, job["from"]))
            r.update(job["change"])
            save(out, r)
    return True


def story_jobs(code):
    """The demo's exhibits for one payment."""
    return [
        {"kind": "receiver", "out": "auditor-receipt.json", "verifier": "accountant"},
        {"kind": "sender", "out": "sender-receipt.json", "verifier": "accountant", "to": code},
        {"kind": "receiver", "out": "attack2-receipt.json", "verifier": "arbitrator"},
        # The fake tour: "nothing arrived", with another point as the secret.
        {"kind": "forge", "out": "attack2-fake-tour.json", "from": "attack2-receipt.json",
         "change": {"claim": "not_paid", "shared_secret": GENERATOR, "outputs": []}},
        {"kind": "receiver", "out": "attack1-he-says-he-paid-me.json", "txid": NONPAY_TX,
         "verifier": "bitcoin++ judges"},
        {"kind": "forge", "out": "attack1-forged-receipt.json",
         "from": "attack1-he-says-he-paid-me.json", "change": {"claim": "paid"}},
    ]


def send_live():
    """Pay the current code again; its receipt becomes an extra exhibit."""
    state = load(STATE_FILE, {})
    if state.get("stage") not in ("paid", "done"):
        raise Refused(409, "finish the fresh demo first: the code must be paid once")
    sent = pay(current_code())
    queue(sent["txid"], [{"kind": "receiver", "out": f"live-receipt-{sent['txid'][:8]}.json",
                          "verifier": "the room"}])
    return {"txid": sent["txid"], "amount_sats": sent["amount_sats"]}


def new_code():
    """Stage 1: recycle the last payment, archive the identity, stamp a new code."""
    s = sender()
    log = []
    state = load(STATE_FILE, {})
    if state.get("txid"):
        # Send the last payment back to the wallet. If it was spent already, the
        # broadcast fails and nothing is lost.
        try:
            back = state["amount_sats"] - FEE
            spent = json.loads(must(
                "spend", "--txid", state["txid"], "--keys", KEYS_FILE, "--cache", CACHE_DIR,
                "--dest", s["address"], "--amount", str(back), "--fee", str(FEE)))
            http(ESPLORA, "/tx", data=spent["hex"].encode())
            log.append(f"returned {back} sats to the wallet")
        except Exception as e:
            log.append(f"not recycled: {e}")

    archive = os.path.join(DATA_DIR, "archive", str(int(time.time())))
    os.makedirs(archive)
    for path in (KEYS_FILE, STATE_FILE, QUEUE_FILE, STAMP_FILE, STAMP_FILE + ".ots"):
        if os.path.isfile(path):
            os.rename(path, os.path.join(archive, os.path.basename(path)))
    if os.path.isdir(RECEIPT_DIR):
        os.rename(RECEIPT_DIR, os.path.join(archive, "receipts"))

    code = must("keygen", "--network", NETWORK, "--out", KEYS_FILE).strip()
    os.makedirs(os.path.dirname(STAMP_FILE), exist_ok=True)
    with open(STAMP_FILE, "w") as f:
        f.write(code)
    stamped = subprocess.run([OTS_BIN, "stamp", STAMP_FILE], capture_output=True, text=True,
                             timeout=60)
    if stamped.returncode != 0:
        log.append("timestamping failed: " + stamped.stderr[-200:])
    save(STATE_FILE, {"stage": "stamped", "code": code, "stamped_at": int(time.time())})
    return {"code": code, "log": log}


def pay_code():
    """Stage 2: pay the new code, once its timestamp is old enough."""
    state = stamp_status(load(STATE_FILE, {}))
    if state.get("stage") != "stamped":
        raise Refused(409, "start a fresh demo first")
    if not state.get("stamp_time"):
        save(STATE_FILE, state)
        raise Refused(409, "the code's timestamp has not reached a Bitcoin block yet")
    wait = state["stamp_time"] + PAY_GAP_SECS - time.time()
    if wait > 0:
        save(STATE_FILE, state)
        raise Refused(409, f"the timestamp is too young: pay in {int(wait // 60) + 1} min")
    sent = pay(state["code"])
    state.update(stage="paid", txid=sent["txid"], amount_sats=sent["amount_sats"])
    save(STATE_FILE, state)
    queue(sent["txid"], story_jobs(state["code"]))
    return {"txid": sent["txid"], "amount_sats": sent["amount_sats"]}


def reset_live():
    removed = []
    if os.path.isdir(RECEIPT_DIR):
        for f in os.listdir(RECEIPT_DIR):
            if f.startswith("live-receipt-") and f.endswith(".json"):
                os.remove(os.path.join(RECEIPT_DIR, f))
                removed.append(f)
    return {"removed": removed}


# ---------------------------------------------------------------- login

def login(password):
    if not WALLET_ON:
        raise Refused(403, f"the wallet is off: set DEMO_PASSWORD, {MIN_PASSWORD} characters or more")
    # At most four attempts at a time, each failure taking a second: a few guesses
    # a second at most, and nothing that outlasts an attack once it stops.
    if not _logins.acquire(blocking=False):
        raise Refused(429, "too many logins at once; try again")
    try:
        # Hashing first makes the comparison independent of the password's length.
        given = hashlib.sha256(str(password).encode()).digest()
        if not hmac.compare_digest(given, hashlib.sha256(PASSWORD.encode()).digest()):
            time.sleep(1)
            raise Refused(403, "wrong password")
    finally:
        _logins.release()
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with _auth_lock:
        now = time.time()
        for t in [t for t, (exp, _) in _sessions.items() if exp < now]:
            del _sessions[t]
        _sessions[token] = (now + SESSION_SECS, csrf)
    return token, csrf


def session(handler):
    """The CSRF token of a valid session, or None."""
    for part in handler.headers.get("Cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == "sr_session":
            with _auth_lock:
                found = _sessions.get(value)
            if found and found[0] > time.time():
                return found[1]
    return None


def cookie(token, max_age):
    flags = "; Secure" if COOKIE_SECURE else ""
    return f"sr_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{flags}"


# ---------------------------------------------------------------- HTTP

class Server(ThreadingHTTPServer):
    """At most 64 connections at once; more are closed at once. Behind a proxy,
    as docker-compose.yml suggests, the proxy also guards against slow clients."""
    daemon_threads = True
    slots = threading.BoundedSemaphore(64)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "silent-receipts"
    sys_version = ""
    timeout = 30  # seconds a connection may sit idle

    def send(self, status, body, ctype="application/json", extra=()):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in list(HEADERS.items()) + list(extra):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def page(self, name):
        with open(os.path.join(WEB_DIR, name), "rb") as f:
            self.send(200, f.read(), "text/html; charset=utf-8")

    def body(self):
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            raise Refused(415, "send JSON")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise Refused(400, "bad Content-Length")
        if not 0 <= length <= MAX_BODY:
            raise Refused(413, "too large")
        try:
            value = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            raise Refused(400, "not JSON")
        if not isinstance(value, dict):
            raise Refused(400, "send a JSON object")
        return value

    def same_origin(self):
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        return origin is None or origin.split("://", 1)[-1] == host

    def authorized(self, post):
        csrf = session(self)
        if csrf is None:
            raise Refused(401, "log in first")
        if post:
            given = self.headers.get("X-CSRF-Token", "")
            if not self.same_origin() or not hmac.compare_digest(given.encode(), csrf.encode()):
                raise Refused(403, "missing or wrong CSRF token")
        return csrf

    def guarded(self, action):
        try:
            action()
        except Refused as e:
            self.send(e.status, {"error": str(e)})
        except Exception as e:  # a demo: log, never crash, show nothing internal
            print(f"{self.command} {self.path}: {type(e).__name__}: {e}", file=sys.stderr)
            self.send(500, {"error": "internal error"})

    def do_GET(self):
        path = self.path.split("?")[0]
        routes = {
            "/": lambda: self.page("index.html"),
            "/index.html": lambda: self.page("index.html"),
            "/wallet": lambda: self.page("wallet.html"),
            "/receipts": lambda: self.send(200, list_receipts()),
            "/timestamps": lambda: self.send(200, list_timestamps()),
            "/wallet/status": self.status,
        }
        self.guarded(routes.get(path, lambda: self.send(404, {"error": "not found"})))

    def status(self):
        csrf = self.authorized(post=False)
        self.send(200, {**wallet_status(), "csrf": csrf})

    def do_POST(self):
        path = self.path.split("?")[0]
        self.guarded(lambda: self.post(path))

    def post(self, path):
        if path == "/verify":
            req = self.body()
            return self.send(200, verify(str(req.get("receipt", "")), str(req.get("verifier") or "")))
        if path == "/wallet/login":
            if not self.same_origin():
                raise Refused(403, "cross-origin login refused")
            token, csrf = login(self.body().get("password", ""))
            return self.send(200, {"csrf": csrf}, extra=[("Set-Cookie", cookie(token, SESSION_SECS))])
        actions = {
            "/wallet/logout": lambda: {},
            "/wallet/send": send_live,
            "/wallet/newcode": new_code,
            "/wallet/pay": pay_code,
            "/wallet/reset": reset_live,
        }
        if path not in actions:
            raise Refused(404, "not found")
        self.authorized(post=True)
        if path == "/wallet/logout":
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "sr_session":
                    with _auth_lock:
                        _sessions.pop(value, None)
            return self.send(200, {}, extra=[("Set-Cookie", cookie("", 0))])
        if not _wallet_lock.acquire(timeout=1):
            raise Refused(409, "the wallet is busy; try again shortly")
        try:
            self.send(200, actions[path]())
        finally:
            _wallet_lock.release()

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=background, daemon=True).start()
    wallet = "on" if WALLET_ON else f"off (set DEMO_PASSWORD, {MIN_PASSWORD}+ characters)"
    print(f"Silent Receipts demo: http://{BIND}:{PORT}  verifier: {RECEIPT_BIN}  wallet: {wallet}")
    Server((BIND, PORT), Handler).serve_forever()
