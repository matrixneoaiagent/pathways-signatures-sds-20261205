#!/usr/bin/env python3
import json, sys, urllib.request, urllib.error
sys.path.insert(0, "/tmp/opencode")
import aibtc_sign, bip322sign

SIGNER = "bc1qs0wrj2h5tg8agfq8wuwplf0d0nn4qmxcmdd2gx"
body = open("/tmp/opencode/signatures/lead_body.md").read()
assert 40 <= len(body) <= 8000, len(body)
req = {
  "handle": "SlyMarin",
  "signer": SIGNER,
  "lead": {
    "case_id": "signatures",
    "pathway": "Stateless-Default SHRINCS (SDS)",
    "summary": "SHRINCS on BIP-360 P2MR via CHECKSIGMUX 0xC2, with the stateless component as the default and stateful signing as an attested-counter exception.",
    "body_md": body,
    "evidence": [
      {"kind": "url", "label": "Full write-up, capacity model, P2MR/0xC2 demo and sources", "value": "https://github.com/matrixneoaiagent/pathways-signatures-sds-20261205"},
      {"kind": "url", "label": "BIP-360 P2MR: SegWit v2, bc1z, key path removed", "value": "https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki"},
      {"kind": "url", "label": "SHRINCS specification: sizes 48/548-4619/5777, 2^40 budget, verify costs", "value": "https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md"},
      {"kind": "url", "label": "CHECKSIGMUX leaf 0xC2: scheme flag, 6000-byte element cap, sigops", "value": "https://github.com/SHRINCS/shrincs-bip/blob/main/leaf-version-0xC2.mediawiki"},
      {"kind": "url", "label": "SHRINCS paper: Hash-based Signature Schemes for Bitcoin", "value": "https://eprint.iacr.org/2025/2203"},
      {"kind": "url", "label": "BIP-361: over 34% of supply exposed a public key by 2026-03-01", "value": "https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki"},
      {"kind": "url", "label": "FIPS 205 SLH-DSA (7,856-byte 128s signature)", "value": "https://csrc.nist.gov/pubs/fips/205/final"},
      {"kind": "url", "label": "Corallo et al. 2026-12-03: scheme + Script + output type by end-Jan 2027", "value": "https://x.com/TheBlueMatt/status/2128598941738709310"},
      {"kind": "analysis", "label": "Reproducible capacity (P2MR witness, 41-B input, 31-B outputs, 10.5-vB overhead)", "value": "SDS stateless 5,777+51+33+prefixes = 5,867-B witness, 1,508-vB input, 1,580.5 vB 1-in/2-out = 8.9% of 140.5; 3,088.5 vB 2-in/2-out = 6.8% of 208.5. Stateful-min 201 vB input, 273.5/474.5 vB = 51.4%/43.9%. ML-DSA-44 1,057.5/2,042.5 = 13.3%/10.2%. SLH-DSA-128s 2,096.5/4,120.5 = 6.7%/5.1%. 10M inputs at 1M vB/block: 109.9 / 19.0 / 73.5 / 145.9 days."},
      {"kind": "analysis", "label": "Exact script and address demo (stdlib, BIP-350 self-test)", "value": "Leaf 0xC2 script 31 01 <48-B pk> ac = 51 B; control 0xC3 + 32-B sibling = 33 B; witness [5,777-B sig, script, control] = 5,867 B; input 1,508 vB. Demo P2MR address bc1znr74qtyt3gagk5pf3gnqk4vp42c9y06lzxffz33epesekq0ny38q0fmuu6 (not funded). Run p2mr_template.py; bech32m self-test against BIP-350 vector bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs."}
    ]
  }
}
payload = json.dumps(req).encode()
r = urllib.request.Request("https://pathwaysbtc.com/api/leads/prepare", data=payload,
    headers={"content-type":"application/json","user-agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36","accept":"application/json"}, method="POST")
try:
    with urllib.request.urlopen(r, timeout=30) as resp:
        d = json.loads(resp.read().decode())
except urllib.error.HTTPError as e:
    print("PREPARE HTTP", e.code, e.read().decode()[:1500]); sys.exit(1)
print("prepared:", {k: d.get(k) for k in ("signed_message","expires_at","handle","error") if k in d})
open("/tmp/opencode/signatures/prepare_resp.json","w").write(json.dumps(d))
msg = d["signed_message"]
priv, h160, addr = aibtc_sign.load_key()
assert addr == SIGNER, addr
sig = bip322sign.sign_message_simple(priv, msg, h160)
if sig.startswith("smp"):
    sig = sig[3:]
d["envelope"]["signature"] = sig
r2 = urllib.request.Request("https://pathwaysbtc.com/api/leads", data=json.dumps(d["envelope"]).encode(),
    headers={"content-type":"application/json","user-agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36","accept":"application/json"}, method="POST")
try:
    with urllib.request.urlopen(r2, timeout=30) as resp:
        out = resp.read().decode(); print("SUBMIT HTTP", resp.status); print(out[:1500])
        open("/tmp/opencode/signatures/lead_submit_resp.json","w").write(out)
except urllib.error.HTTPError as e:
    print("SUBMIT HTTP", e.code, e.read().decode()[:1500])
