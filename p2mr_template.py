#!/usr/bin/env python3
"""Build the exact SDS P2MR + CHECKSIGMUX (leaf 0xC2) script tree and address.

Stdlib only.  No key material: the two "public keys" below are fixed demo
strings derived from SHA-256 labels, clearly not funded addresses.

Reference:
  BIP-360 (P2MR, SegWit v2, bc1z)
  BIP-341 (TapLeaf/TapBranch tagged hashes, control block)
  BIP-350 (bech32m)
  CHECKSIGMUX leaf 0xC2 (scheme flag byte prepended to the pubkey)
"""
import hashlib

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
OP_CHECKSIG = 0xAC
LEAF_VERSION = 0xC2

def sha256(b): return hashlib.sha256(b).digest()

def tagged_hash(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)

def compact_size(n):
    if n < 0xFD: return bytes([n])
    if n <= 0xFFFF: return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")

def tapleaf_hash(script, leaf_version=LEAF_VERSION):
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)

def tapbranch(a, b):
    return tagged_hash("TapBranch", a + b if a < b else b + a)

def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk

def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def bech32m_encode(hrp, data):
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)

def convertbits(data, frombits, tobits, pad=True):
    acc = 0; bits = 0; ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret

def segwit_v2_address(program32, hrp="bc"):
    assert len(program32) == 32
    data = [2] + convertbits(program32, 8, 5)
    return bech32m_encode(hrp, data)

def pq_leaf(pk48):
    # <push 49> <0x01 scheme flag> <48-byte pk> OP_CHECKSIG
    assert len(pk48) == 48
    return bytes([49, 0x01]) + pk48 + bytes([OP_CHECKSIG])

def demo_pk(label):
    return b"".join(sha256(label.encode() + bytes([i]))[:16] for i in range(3))

def main():
    pk_spend = demo_pk("SDS demo spend key")
    pk_recovery = demo_pk("SDS demo recovery key")
    leaf_spend, leaf_recovery = pq_leaf(pk_spend), pq_leaf(pk_recovery)
    h_spend, h_rec = tapleaf_hash(leaf_spend), tapleaf_hash(leaf_recovery)
    root = tapbranch(h_spend, h_rec)
    spk = bytes([0x52, 0x20]) + root          # OP_2 <32-byte root>
    addr = segwit_v2_address(root)
    control = bytes([LEAF_VERSION | 1]) + h_rec  # parity bit is always 1 in P2MR

    # witness for the spend leaf: [sig, script, control]
    def vi(n): return len(compact_size(n))
    sig_len = 5777
    witness = (bytes([3]) + compact_size(sig_len) + b"\x00" * sig_len
               + compact_size(len(leaf_spend)) + leaf_spend
               + compact_size(len(control)) + control)
    import math
    weight = 4 * 41 + len(witness)
    print("scheme_flag          : 0x01 (SHRINCS)")
    print("leaf_version         : 0x%02x (CHECKSIGMUX)" % LEAF_VERSION)
    print("leaf_script_hex      : %s" % leaf_spend.hex())
    print("leaf_script_bytes    : %d" % len(leaf_spend))
    print("tapleaf_hash_spend   : %s" % h_spend.hex())
    print("tapleaf_hash_recover : %s" % h_rec.hex())
    print("merkle_root          : %s" % root.hex())
    print("scriptPubKey_hex     : %s" % spk.hex())
    print("address_mainnet      : %s" % addr)
    print("address_testnet      : %s" % segwit_v2_address(root, "tb"))
    print("control_block_bytes  : %d (%s...)" % (len(control), control[:1].hex()))
    print("witness_bytes        : %d" % len(witness))
    print("input_weight         : %d WU" % weight)
    print("input_vsize          : %d vB" % math.ceil(weight / 4))

    # self-test: BIP-350 v2 test vector
    prog = bytes.fromhex("751e76e8199196d454941c45d1b3a323")
    vec = bech32m_encode("bc", [2] + convertbits(prog, 8, 5))
    assert vec == "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", vec
    print("bech32m_self_test    : OK")

if __name__ == "__main__":
    main()
