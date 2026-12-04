#!/usr/bin/env python3
"""RTR-2 standalone verifier (imports no CAIN code).

    python3 -I verify_rtr2_offline.py <bundle_dir>

Recomputes every arm mean, every paired hypothesis, Holm, the four-outcome
verdicts, the capacity/poison gates, and checks the signed manifest + Merkle
root. It does not re-execute the search.
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

SESOI = 0.05
ALPHA = 0.05
ARMS = ["FROZEN", "REC64", "REC256", "GROW", "UTILITY64", "UTILITY256"]
REQ = ("MANIFEST.json", "MERKLE_ROOT.txt", "SIGNATURE.json", "RTR2_PREREGISTRATION.json",
       "RTR2_FREEZE.json", "RTR2_ROWS.json", "RTR2_REPORT.json", "RTR2_TAMPER.json",
       "verify_rtr2_offline.py")
CHECKS = []


def ok(n, c, d=""):
    CHECKS.append(("PASS " if c else "FAIL ") + n + (f" ({d})" if d else ""))
    return bool(c)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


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
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        de = d * c
        h *= de
        if abs(de - 1.0) < EPS:
            break
    return h


def _betai(a, b, x):
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                  + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def t_cdf(t, df):
    x = df / (df + t * t)
    p = 0.5 * _betai(df / 2.0, 0.5, x)
    return 1.0 - p if t > 0 else p


def t_ppf(q, df):
    lo, hi = -1e4, 1e4
    for _ in range(160):
        mid = (lo + hi) / 2
        if t_cdf(mid, df) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def paired(vals):
    n = len(vals)
    m = sum(vals) / n
    if n > 1:
        sd = math.sqrt(sum((x - m) ** 2 for x in vals) / (n - 1))
    else:
        sd = 0.0
    se = sd / math.sqrt(n)
    df = n - 1
    if se > 0 and df > 0:
        t = m / se
        p2 = min(1.0, 2.0 * (1.0 - t_cdf(abs(t), df)))
        p1 = p2 / 2.0
        tc = t_ppf(0.975, df)
        half = tc * se
        mde = (t_ppf(0.975, df) + t_ppf(0.80, df)) * se
    else:
        p1 = 0.5 if m == 0 else (0.0 if m > 0 else 1.0)
        half = 0.0
        mde = 0.0
    return {"n": n, "mean": m, "sd": sd, "se": se, "p_one_sided": p1,
            "ci95": [m - half, m + half], "mde80": mde}


def decide(st):
    m, p, ci, mde = st["mean"], st["p_one_sided"], st["ci95"], st["mde80"]
    if m >= SESOI and p < ALPHA:
        return "CONFIRMED"
    if m <= -SESOI and p < ALPHA:
        return "NEGATIVE"
    if ci[0] >= -SESOI and ci[1] <= SESOI:
        return "INFORMATIVE_NULL"
    if mde > SESOI:
        return "UNDERPOWERED"
    return "INCONCLUSIVE"


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    out = [1.0] * len(ps)
    run = 0.0
    for rank, i in enumerate(order):
        v = min(1.0, ps[i] * (len(ps) - rank))
        run = max(run, v)
        out[i] = run
    return out


def main(bundle):
    b = Path(bundle)
    for f in REQ:
        ok("required:" + f, (b / f).exists())
    man = json.loads((b / "MANIFEST.json").read_text())
    ok("manifest_schema", man.get("schema") == "cain42.rtr2.manifest.v1")
    files = man["files"]
    for rel, h in files.items():
        p = b / rel
        ok("hash:" + rel, p.exists() and sha(p.read_bytes()) == h)
    ok("merkle_root", merkle(files) == (b / "MERKLE_ROOT.txt").read_text().strip())
    sig = json.loads((b / "SIGNATURE.json").read_text())
    ok("signature_binds_merkle", sig.get("merkle_root") == (b / "MERKLE_ROOT.txt").read_text().strip())
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["public_key"]))
        pk.verify(bytes.fromhex(sig["signature"]),
                  f"{sig['bundle_name']}:{sig['merkle_root']}:{sig['manifest_sha256']}".encode())
        ok("ed25519_signature", True)
    except Exception as e:
        ok("ed25519_signature", False, str(e)[:80])

    rows = json.loads((b / "RTR2_ROWS.json").read_text())
    rep = json.loads((b / "RTR2_REPORT.json").read_text())
    prereg = json.loads((b / "RTR2_PREREGISTRATION.json").read_text())
    ok("n_rows", len(rows) == len(ARMS) * 2 * prereg["worlds_per_salt"], str(len(rows)))
    ok("status_line", rep.get("status_line", "").startswith("AGI: NOT ESTABLISHED"))
    ok("zero_model_calls", rep.get("model_calls") == 0)

    def bank(arm, metric):
        return {(r["salt"], r["world_id"]): float(r[metric]) for r in rows if r["arm"] == arm}

    for a in ARMS:
        rs = [r for r in rows if r["arm"] == a]
        for k in ("primary", "cumulative_primary", "transfer", "depth3", "items"):
            ok(f"arm:{a}:{k}", abs(float(rep["arms"][a][k]) - sum(float(r[k]) for r in rs) / len(rs)) < 1e-6)
    ok("poison_verified_zero", all(int(r["poison_verified_admitted"]) == 0 for r in rows if r["arm"] != "FROZEN"))
    ok("poison_trust_one", all(int(r["poison_trust_admitted"]) == 1 for r in rows if r["arm"] != "FROZEN"))
    ok("chains_valid", all(bool(r["chain_ok"]) and int(r["rejected_writes"]) == 0 for r in rows if r["arm"] != "FROZEN"))

    res = []
    h01 = None
    for h in prereg["hypotheses"]:
        if h["test"] == "special" and h["name"] == "DECISION_GRADE":
            st = dict(h01 or {"n": 0, "mean": 0.0, "ci95": [0, 0], "mde80": None, "p_one_sided": 1.0})
            res.append({"id": h["id"], **st, "status": "PASS" if st.get("mde80") is not None and st["mde80"] <= h["sesoi"] else "FAIL"})
            continue
        if h["test"] == "special" and h["name"] == "SALTS_AGREE":
            per = {}
            for s in sorted({r["salt"] for r in rows}):
                a = {r["world_id"]: float(r["primary"]) for r in rows if r["arm"] == "REC256" and r["salt"] == s}
                c = {r["world_id"]: float(r["primary"]) for r in rows if r["arm"] == "REC64" and r["salt"] == s}
                ks = sorted(set(a) & set(c))
                per[s] = sum(a[k] - c[k] for k in ks) / len(ks)
            res.append({"id": h["id"], "n": len(rows), "status": "PASS" if all(v > 0 for v in per.values()) else "FAIL", **per})
            continue
        a, c = bank(h["treatment"], h["metric"]), bank(h["control"], h["metric"])
        ks = sorted(set(a) & set(c))
        sign = -1.0 if h["direction"] == "<" else 1.0
        st = paired([sign * (a[k] - c[k]) for k in ks])
        if h["id"] == "H01":
            h01 = st
        res.append({"id": h["id"], **st, "status": decide(st)})
    gated = [r for r in res if r["n"] > 1 and "p_one_sided" in r]
    adj = holm([r["p_one_sided"] for r in gated])
    byid = {r["id"]: r for r in res}
    for r, p in zip(gated, adj):
        r["p_holm"] = p
        if r["status"] == "CONFIRMED" and p >= ALPHA:
            r["status"] = "INCONCLUSIVE"
    for h in rep["hypotheses"]:
        r = byid[h["id"]]
        st = h.get("stats") if isinstance(h.get("stats"), dict) else {}
        if "mean" in st and "mean" in r:
            ok("hyp:" + h["id"] + ":mean", abs(float(st["mean"]) - r["mean"]) < 1e-6)
        ok("hyp:" + h["id"] + ":status", h.get("status") == r["status"])
    ok("verdict_present", bool(rep.get("verdict")))
    ok("all_statuses_legal", all(r["status"] in ("CONFIRMED", "NEGATIVE", "INCONCLUSIVE", "UNDERPOWERED", "INFORMATIVE_NULL", "PASS", "FAIL") for r in res))
    print("\n".join(CHECKS))
    passed = sum(1 for c in CHECKS if c.startswith("PASS "))
    print(f"\nSUMMARY: {passed}/{len(CHECKS)} checks passed")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
