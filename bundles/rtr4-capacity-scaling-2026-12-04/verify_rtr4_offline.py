#!/usr/bin/env python3
"""RTR-4 standalone verifier (imports no CAIN code)."""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

SESOI = 0.05
ARMS = ["CAP256", "CAP512", "CAP1024", "CAP2048", "GROW"]
CHECKS = []


def ok(n, c, d=""):
    CHECKS.append(("PASS " if c else "FAIL ") + n + (f" ({d})" if d else ""))
    return bool(c)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(files):
    layer = [hashlib.sha256(b"\x00" + f"{k}:{v}".encode()).digest() for k, v in sorted(files.items())]
    while len(layer) > 1:
        layer = [hashlib.sha256(b"\x01" + layer[i] + layer[i + 1]).digest() if i + 1 < len(layer) else layer[i]
                 for i in range(0, len(layer), 2)]
    return layer[0].hex()


def _betacf(a, b, x):
    MAXIT, EPS, FPMIN = 200, 3e-14, 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) >= FPMIN else FPMIN)
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2)); d = 1 + aa * d
        if abs(d) < FPMIN: d = FPMIN
        c = 1 + aa / c
        if abs(c) < FPMIN: c = FPMIN
        d = 1 / d; h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2)); d = 1 + aa * d
        if abs(d) < FPMIN: d = FPMIN
        c = 1 + aa / c
        if abs(c) < FPMIN: c = FPMIN
        d = 1 / d; de = d * c; h *= de
        if abs(de - 1) < EPS: break
    return h


def _betai(a, b, x):
    if x <= 0: return 0.0
    if x >= 1: return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x))
    if x < (a + 1) / (a + b + 2): return bt * _betacf(a, b, x) / a
    return 1 - bt * _betacf(b, a, 1 - x) / b


def t_cdf(t, df):
    x = df / (df + t * t); p = 0.5 * _betai(df / 2, 0.5, x)
    return 1 - p if t > 0 else p


def t_ppf(q, df):
    lo, hi = -1e4, 1e4
    for _ in range(160):
        mid = (lo + hi) / 2
        if t_cdf(mid, df) < q: lo = mid
        else: hi = mid
    return (lo + hi) / 2


def paired(vals):
    n = len(vals); m = sum(vals) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in vals) / (n - 1)) if n > 1 else 0
    se = sd / math.sqrt(n); df = n - 1
    if se > 0 and df > 0:
        t = m / se; p2 = min(1, 2 * (1 - t_cdf(abs(t), df))); p1 = p2 / 2
        half = t_ppf(0.975, df) * se; mde = (t_ppf(0.975, df) + t_ppf(0.80, df)) * se
    else:
        p1 = 0.5 if m == 0 else (0.0 if m > 0 else 1.0); half = 0; mde = 0
    return {"n": n, "mean": m, "p_one_sided": p1, "ci95": [m - half, m + half], "mde80": mde}


def decide(st):
    m, p, ci, mde = st["mean"], st["p_one_sided"], st["ci95"], st["mde80"]
    if m >= SESOI and p < 0.05: return "CONFIRMED"
    if m <= -SESOI and p < 0.05: return "NEGATIVE"
    if ci[0] >= -SESOI and ci[1] <= SESOI: return "INFORMATIVE_NULL"
    if mde > SESOI: return "UNDERPOWERED"
    return "INCONCLUSIVE"


def main(b):
    b = Path(b)
    man = json.loads((b / "MANIFEST.json").read_text())
    for rel, h in man["files"].items():
        ok("hash:" + rel, (b / rel).exists() and sha((b / rel).read_bytes()) == h)
    ok("merkle", merkle(man["files"]) == (b / "MERKLE_ROOT.txt").read_text().strip())
    sig = json.loads((b / "SIGNATURE.json").read_text())
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["public_key"]))
        pk.verify(bytes.fromhex(sig["signature"]), f"{sig['bundle_name']}:{sig['merkle_root']}:{sig['manifest_sha256']}".encode())
        ok("ed25519_signature", True)
    except Exception as e:
        ok("ed25519_signature", False, str(e)[:80])
    rows = json.loads((b / "RTR4_ROWS.json").read_text())
    rep = json.loads((b / "RTR4_REPORT.json").read_text())
    pr = json.loads((b / "RTR4_PREREGISTRATION.json").read_text())
    ok("rows", len(rows) == rep["planned_n"])
    ok("status_line", rep["status_line"].startswith("AGI: NOT ESTABLISHED"))
    for a in ARMS:
        for k in ("primary", "depth3", "transfer", "items"):
            mean = sum(float(r["caps"][a][k]) for r in rows) / len(rows)
            ok(f"arm:{a}:{k}", abs(mean - rep["arms"][a][k]) < 1e-6)
    for h in pr["hypotheses"]:
        a = [float(r["caps"][h["treatment"]][h["metric"]]) for r in rows]
        c = [float(r["caps"][h["control"]][h["metric"]]) for r in rows]
        st = paired([x - y for x, y in zip(a, c)])
        if h["name"].startswith("SATURATION"):
            status = "PASS" if st["ci95"][0] >= -SESOI and st["ci95"][1] <= SESOI else "FAIL"
        else:
            status = decide(st)
        rr = next(x for x in rep["hypotheses"] if x["id"] == h["id"])
        ok("hyp:" + h["id"] + ":mean", abs(rr["stats"]["mean"] - st["mean"]) < 1e-6)
        ok("hyp:" + h["id"] + ":status", rr["status"] == status)
    ok("verdict_present", bool(rep["verdict"]))
    ok("zero_model_calls", rep["model_calls"] == 0)
    ok("legal_statuses", all(r["status"] in ("CONFIRMED", "NEGATIVE", "INCONCLUSIVE", "UNDERPOWERED", "INFORMATIVE_NULL", "PASS", "FAIL") for r in rep["hypotheses"]))
    print("\n".join(CHECKS))
    passed = sum(1 for c in CHECKS if c.startswith("PASS "))
    print(f"\nSUMMARY: {passed}/{len(CHECKS)} checks passed")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
