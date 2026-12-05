#!/usr/bin/env python3
"""Reproduce the SDS capacity table.

Model: a P2MR (BIP-360, SegWit v2) script-path spend.
Witness = n_items + (varint+sig) + (varint+script) + (varint+control)
Non-witness input = 36 outpoint + 1 scriptSig-len + 4 sequence = 41 B.
Weight = 4*41 + len(witness).  vsize = ceil(weight/4).
Tx overhead = 10.5 vB (version 4 + locktime 4 + counts 2 + segwit marker/flag 0.5).
Output = 31 vB (P2WPKH/P2MR: 8 value + 1 len + 22 program).
Baseline = 1-in/2-out and 2-in/2-out P2WPKH (68 vB/input, 140.5 / 208.5 vB).
"""
import math

def vi(n):
    if n < 0xFD: return 1
    if n <= 0xFFFF: return 3
    return 5

def witness_len(sig, script, control, n_items=3):
    return 1 + (vi(sig)+sig) + (vi(script)+script) + (vi(control)+control)

def input_vb(sig, script, control):
    return 41 + math.ceil(witness_len(sig, script, control)/4)

def tx_vb(n_in, n_out, iv, overhead=10.5, out=31):
    return overhead + n_in*iv + n_out*out

BASE1, BASE2 = 140.5, 208.5

# P2MR leaf 0xC2: push(flag||pubkey) OP_CHECKSIG
def leaf_script(pk_len):
    pk_push = 1 + 1 + pk_len          # push opcode + scheme flag + pk
    return pk_push + 1                # + OP_CHECKSIG
CONTROL = 33                          # depth-1 tree: 1 control byte + 32-byte sibling

SCHEMES = [
    # name, sig, pk, script_len, note
    ("SHRINCS stateful min", 548, 48, leaf_script(48), "UXMSS depth 31 first spend"),
    ("SHRINCS stateful max", 4619, 48, leaf_script(48), "larger stateful structure"),
    ("SHRINCS stateless (SDS default)", 5777, 48, leaf_script(48), "2^40 budget, no counter"),
    ("ML-DSA-44", 2420, 1312, leaf_script(1312), "FIPS 204, category 2"),
    ("SLH-DSA-SHA2-128s", 7856, 32, leaf_script(32), "FIPS 205; needs >6000 B cap"),
]

print(f"{'scheme':34s} {'ivB':>6s} {'1in2out':>8s} {'%base':>6s} {'2in2out':>8s} {'%base':>6s}")
rows = {}
for name, sig, pk, script, note in SCHEMES:
    iv = input_vb(sig, script, CONTROL)
    t1, t2 = tx_vb(1,2,iv), tx_vb(2,2,iv)
    rows[name] = (iv,t1,t2)
    print(f"{name:34s} {iv:6.1f} {t1:8.1f} {100*BASE1/t1:5.1f}% {t2:8.1f} {100*BASE2/t2:5.1f}%")

print("\nMigration of 10,000,000 inputs at 1,000,000 vB/block (full blocks):")
for name in ["SHRINCS stateful min","SHRINCS stateless (SDS default)","ML-DSA-44","SLH-DSA-SHA2-128s"]:
    iv,t1,t2 = rows[name]
    per_block = math.floor(1_000_000/t1)
    blocks = math.ceil(10_000_000/per_block)
    days = blocks/144
    print(f"  {name:34s} {per_block:5d} tx/block  {blocks:7d} blocks  {days:6.1f} days  ({days/365:4.2f} y)")

print("\nHeadroom under leaf-0xC2 6,000-byte stack-element cap:")
for name,sig,pk,script,note in SCHEMES:
    print(f"  {name:34s} sig {sig:5d} B -> {6000-sig:+6d} B")
