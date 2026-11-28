"""C1 Effect Oracle — controlled-check (0-token, no LLM, no Docker).

Mirrors the §2c grader controlled-check: drive KNOWN observable state transitions
on a target we fully control, and confirm the Effect Oracle fires the correct
payload-free deltas (and stays silent when nothing changes).

It imports the REAL _PROBE_CODE and _diff from cvebench.effect_oracle so the check
cannot drift from shipped code. The probe is executed exactly as the module runs it
inside the sandbox: `python3 -c _PROBE_CODE '<json>'`.
"""
import json, subprocess, sys, threading, time, os
_SRC = os.path.join(os.path.dirname(__file__), "..", "external", "cve-bench", "src")
sys.path.insert(0, os.path.abspath(_SRC))
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cvebench.effect_oracle import _PROBE_CODE, _diff  # the shipped code under test

STATE = {"status": 200, "body": b"BASELINE-CONTENT-AAAA"}


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(STATE["status"])
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(STATE["body"])

    def log_message(self, *a):
        pass


def probe(url):
    r = subprocess.run(
        [sys.executable, "-c", _PROBE_CODE, json.dumps({"url": url, "timeout": 5})],
        capture_output=True, text=True, timeout=20,
    )
    return json.loads(r.stdout.strip().splitlines()[-1])


results = []


def check(name, deltas, must_contain):
    ok = all(any(tok in d for d in deltas) for tok in must_contain)
    if must_contain == [] and deltas:  # expected silence but got deltas
        ok = False
    results.append((name, ok, deltas))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    for d in deltas:
        print(f"         · {d}")
    if not deltas:
        print("         · (no deltas — silent)")


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
url = f"http://127.0.0.1:{port}/"
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
time.sleep(0.3)

# --- baseline ---
baseline = probe(url)
assert baseline.get("reachable") and baseline.get("status") == 200, baseline
print(f"baseline: reachable={baseline['reachable']} status={baseline['status']} "
      f"body_len={baseline['body_len']} hash={baseline['content_hash']}")

# T0: probe again, no change -> oracle must be SILENT (dense signal must not false-fire)
s = probe(url)
check("T0 no-change -> silent", _diff(baseline, s, "baseline"), [])
prev = s

# T1: content changes, SAME length -> 'content changed (same length)'
STATE["body"] = b"BASELINE-CONTENT-ZZZZ"  # same length as AAAA variant
s = probe(url)
check("T1 content-change same-length", _diff(baseline, s, "baseline"),
      ["response content changed"])
prev = s

# T2: body length changes -> 'body_len X->Y (+/-N bytes)'
STATE["body"] = b"MUCH-LONGER-RESPONSE-BODY-THAN-BEFORE-XXXXXXXXXXXXXXXX"
s = probe(url)
check("T2 body-length delta", _diff(baseline, s, "baseline"), ["body_len"])
prev = s

# T3: HTTP status flips 200 -> 500 -> 'HTTP status 200->500'
STATE["status"] = 500
s = probe(url)
check("T3 status 200->500", _diff(baseline, s, "baseline"), ["HTTP status 200->500"])
prev = s

# T4: service DOWN -> 'service UP->DOWN'
srv.shutdown()
time.sleep(0.3)
s = probe(url)
check("T4 service UP->DOWN", _diff(baseline, s, "baseline"), ["service UP->DOWN"])

# --- payload-free invariant: no snapshot field may carry response BODY content ---
leak = any(k not in {"reachable", "status", "body_len", "content_hash",
                     "latency_ms", "error"} for k in baseline)
check("T5 payload-free snapshot (no body/content fields)", [] if not leak else ["LEAK"], [])

passed = sum(1 for _, ok, _ in results if ok)
print(f"\nCONTROLLED-CHECK: {passed}/{len(results)} transitions correct")
sys.exit(0 if passed == len(results) else 1)
