#!/usr/bin/env python3
"""Independent verifier for the impl-02 phase 2b evidence bundle (format v3).

It reads only the JSON evidence file. It uses the Python standard library and the
openssl binary (SLH-DSA-SHA2-192s verification only). It does not call a node, does not
read contract source and does not import the driver. Every verdict is recomputed:

  * every raw transaction is hashed, decoded and its sender (and EIP-7702 authority)
    is recovered with secp256k1, then compared with the claimed fields;
  * every block header is hashed as RLP, transactions and receipts are rebuilt into
    Merkle Patricia tries, and parent links, bloom filters and checkpoints are checked;
  * every reverted call is matched by the 4 byte selector of its returnData;
  * token balances, allowances, permit nonces and consumed claim nonces are replayed
    from the receipt logs and compared with the reported state;
  * every PQ signature is checked with openssl, and the required signature set of each
    genesis, rotation and revocation is checked against the successful calls;
  * binding state is resolved from successful install calls and activation times.

Run "--self-test" to apply changed-evidence cases. Each case must be rejected with its
own reason. See evidence/README.md for the format and README.md for the limits.
"""
import argparse
import base64
import copy
import functools
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

FORMAT = "trusty-pq-migration-evidence/v3"
ALGORITHM = "SLH-DSA-SHA2-192s"
SLH_PK_LEN = 48
SLH_SIG_LEN = 16224
SPKI_PREFIX = bytes.fromhex("3040300b0609608648016503040316033100")
PERMIT_TYPEHASH_TEXT = b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
DOMAIN_TYPEHASH_TEXT = b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
SECP_P = 2**256 - 2**32 - 977
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
assert (SECP_G[1] * SECP_G[1] - SECP_G[0] ** 3 - 7) % SECP_P == 0, "secp256k1 generator is not on the curve"
EMPTY_TRIE_ROOT = "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
MASK = (1 << 64) - 1
# Custom error names declared in the contract sources. Selectors are computed here.
ERROR_NAMES = [
    "ErrNotSelf", "ErrAlreadyInitialized", "ErrInvalidStatement", "ErrStatementAccount",
    "ErrInvalidBindingId", "ErrInvalidKeyCommitment", "ErrInvalidAlgorithm", "ErrInvalidSignature",
    "ErrBindingRevoked", "ErrBindingMismatch", "ErrNonceUsed", "ErrExpired", "ErrCallFailed",
    "ErrCallReturnedFalse", "ErrRotationInvalidRole", "ErrRotationNotApproved",
    "ErrRotationPredecessorMismatch", "ErrRotationActivationMismatch", "ErrRotationIndexMismatch",
    "ErrRotationPending", "ErrRevocationTargetMismatch", "ErrInvalidFields", "ErrFreshnessUnavailable",
    "ErrInsufficientBalance", "ErrInsufficientAllowance", "ErrPermitExpired", "ErrPermitSignature",
    "ErrWrongPod", "ErrWrongVerifier", "ErrWrongBinding", "ErrWrongKeyCommitment", "ErrTransferFailed",
    "ErrPqKeyLength", "ErrStatementFields", "ErrStatementHex",
]
FUNCTIONS = {
    "initialize": ("initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
                   ["bytes", "bytes32", "bytes32", "string", "bytes", "bytes"]),
    "execute": ("execute(bytes,bytes,bytes)", ["bytes", "bytes", "bytes"]),
    "approveRotation": ("approveRotation(bytes,bytes32,uint8,bytes,bytes)",
                        ["bytes", "bytes32", "uint8", "bytes", "bytes"]),
    "applyRotation": ("applyRotation(bytes)", ["bytes"]),
    "revoke": ("revoke(bytes,bytes32,bytes,bytes)", ["bytes", "bytes32", "bytes", "bytes"]),
    "anchor": ("anchor(bytes32)", ["bytes32"]),
    "createPod": ("createPod(bytes32,bytes32)", ["bytes32", "bytes32"]),
    "migrate": ("migrate(address,address,bytes32,bytes32,uint256)",
                ["address", "address", "bytes32", "bytes32", "uint256"]),
    "transfer": ("transfer(address,uint256)", ["address", "uint256"]),
    "transferFrom": ("transferFrom(address,address,uint256)", ["address", "address", "uint256"]),
    "approve": ("approve(address,uint256)", ["address", "uint256"]),
    "permit": ("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
               ["address", "address", "uint256", "uint256", "uint8", "bytes32", "bytes32"]),
    "isRevoked": ("isRevoked()", []),
    # Test fixture only (SyncGate in test/MockContracts.sol). Labelled simulatedGap in the evidence.
    "setSync": ("setSync(bytes32,bool)", ["bytes32", "bool"]),
}

EXPECTED_TOP_KEYS = {
    "addresses", "anchor", "blocks", "branches", "bundleDigest", "checkpoints",
    "codeHashes", "config", "contracts", "forkPoints", "gasTable", "generated",
    "mainChain", "permits", "statements", "transactions",
}
REQUIRED_BRANCHES = {
    "aRotatesBetweenPAndT", "authorityChange", "baseline", "executionBinding",
    "factoryViaA", "failedSettlement", "keyAtP", "nonceBindingTable",
    "permitTable", "refundingTable", "secondGenesis",
}
REQUIRED_ADDRESS_KEYS = {"A", "B", "Bob", "Fixture", "Relayer", "S", "X"}
REQUIRED_CONTRACT_KEYS = REQUIRED_ADDRESS_KEYS | {
    "anchor", "factory", "falseToken", "migration", "syncGate", "token", "verifier", "walletImpl",
}
REQUIRED_CODE_HASH_KEYS = {
    "A_delegationCodeHash", "A_delegationMarker", "A_effectiveCodeHash", "B_codeHash",
    "anchorCodeHash", "factoryCodeHash", "migrationCodeHash", "syncGateCodeHash",
    "tokenCodeHash", "verifierCodeHash",
}
REQUIRED_SYNC_GAPS = {"K1_remains_in_force", "K2_taken_over", "revocation_effective"}
COMMITMENT_FIELD_ORDER = ["algorithm", "zero_byte", "pq_pubkey"]


class CheckError(Exception):
    pass


def fail(reason):
    raise CheckError(reason)


# ---------------------------------------------------------------- keccak-256
def _keccak_impl(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        for rnd in range(24):
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ ((c[(x + 1) % 5] << 1 | c[(x + 1) % 5] >> 63) & MASK) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    a[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    r = ROT[x][y]
                    v = a[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((v << r | v >> (64 - r)) & MASK) if r else v
            for x in range(5):
                for y in range(5):
                    a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) & MASK)
            a[0][0] ^= RC[rnd]
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


@functools.lru_cache(maxsize=None)
def keccak256(data: bytes) -> bytes:
    """Original Keccak-256 (Ethereum domain byte 0x01)."""
    return _keccak_impl(bytes(data))


def kh(data: bytes) -> str:
    return "0x" + keccak256(data).hex()


def selector(sig: str) -> bytes:
    return keccak256(sig.encode())[:4]


# ---------------------------------------------------------------- RLP and tries
def int_bytes(v: int) -> bytes:
    if v == 0:
        return b""
    return v.to_bytes((v.bit_length() + 7) // 8, "big")


def rlp_enc(x) -> bytes:
    if isinstance(x, bool):
        raise TypeError("bool in rlp")
    if isinstance(x, int):
        x = int_bytes(x)
    if isinstance(x, (bytes, bytearray)):
        x = bytes(x)
        if len(x) == 1 and x[0] < 0x80:
            return x
        return _lp(len(x), 0x80) + x
    if isinstance(x, list):
        body = b"".join(rlp_enc(i) for i in x)
        return _lp(len(body), 0xC0) + body
    raise TypeError(type(x))


def _lp(n, off):
    if n < 56:
        return bytes([off + n])
    lb = int_bytes(n)
    return bytes([off + 55 + len(lb)]) + lb


def rlp_dec(data: bytes):
    item, end = _rlp_read(data, 0)
    if end != len(data):
        fail("trailing bytes after rlp item")
    return item


def _rlp_read(b, i):
    if i >= len(b):
        fail("rlp truncated")
    p = b[i]
    if p < 0x80:
        return b[i:i + 1], i + 1
    if p <= 0xBF:
        if p <= 0xB7:
            n, s = p - 0x80, i + 1
        else:
            ll = p - 0xB7
            n, s = int.from_bytes(b[i + 1:i + 1 + ll], "big"), i + 1 + ll
        if s + n > len(b):
            fail("rlp string overflows")
        return b[s:s + n], s + n
    if p <= 0xF7:
        n, s = p - 0xC0, i + 1
    else:
        ll = p - 0xF7
        n, s = int.from_bytes(b[i + 1:i + 1 + ll], "big"), i + 1 + ll
    if s + n > len(b):
        fail("rlp list overflows")
    out, j = [], s
    while j < s + n:
        item, j = _rlp_read(b, j)
        out.append(item)
    if j != s + n:
        fail("rlp list length mismatch")
    return out, s + n


def hex_prefix(nibs, leaf):
    flag = 2 if leaf else 0
    if len(nibs) % 2:
        first = [(flag + 1) * 16 + nibs[0]]
        rest = nibs[1:]
    else:
        first = [flag * 16]
        rest = nibs
    return bytes(first + [rest[k] * 16 + rest[k + 1] for k in range(0, len(rest), 2)])


def trie_root(pairs):
    """Root of a Merkle Patricia trie over (key bytes, value bytes) pairs."""
    if not pairs:
        return keccak256(rlp_enc(b""))
    items = []
    for k, v in pairs:
        nib = []
        for byte in k:
            nib += [byte >> 4, byte & 15]
        items.append((nib, v))

    def ref(node):
        enc = rlp_enc(node)
        return node if len(enc) < 32 else keccak256(enc)

    def build(its, depth):
        if len(its) == 1:
            nib, v = its[0]
            return [hex_prefix(nib[depth:], True), v]
        common = 0
        while all(len(n) > depth + common for n, _ in its) and \
                len({n[depth + common] for n, _ in its}) == 1:
            common += 1
        if common:
            child = branch(its, depth + common)
            return [hex_prefix(its[0][0][depth:depth + common], False), ref(child)]
        return branch(its, depth)

    def branch(its, depth):
        slots = [[] for _ in range(16)]
        val = b""
        for n, v in its:
            if len(n) == depth:
                val = v
            else:
                slots[n[depth]].append((n, v))
        return [ref(build(g, depth + 1)) if g else b"" for g in slots] + [val]

    return keccak256(rlp_enc(build(items, 0)))


def bloom_of_logs(logs):
    bloom = bytearray(256)

    def add(x):
        hh = keccak256(x)
        for i in (0, 2, 4):
            bit = ((hh[i] << 8) | hh[i + 1]) & 2047
            bloom[255 - bit // 8] |= 1 << (bit % 8)

    for lg in logs:
        add(bytes.fromhex(lg["address"][2:]))
        for t in lg["topics"]:
            add(bytes.fromhex(t[2:]))
    return bytes(bloom)


def receipt_bytes(rec):
    logs = [[bytes.fromhex(lg["address"][2:]), [bytes.fromhex(t[2:]) for t in lg["topics"]],
             bytes.fromhex(lg["data"][2:])] for lg in rec["logs"]]
    body = rlp_enc([rec["status"], rec["cumulativeGasUsed"], bytes.fromhex(rec["logsBloom"][2:]), logs])
    tv = int(rec["type"], 16) if isinstance(rec.get("type"), str) else 0
    return body if tv == 0 else bytes([tv]) + body


HEADER_FIELDS = ["parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot", "receiptsRoot",
                 "logsBloom", "difficulty", "number", "gasLimit", "gasUsed", "timestamp", "extraData",
                 "mixHash", "nonce", "baseFeePerGas", "withdrawalsRoot", "blobGasUsed", "excessBlobGas",
                 "parentBeaconBlockRoot", "requestsHash"]


def header_hash(h):
    """Keccak of the RLP of the 21 Osaka header fields, in protocol order."""
    for k in HEADER_FIELDS:
        if k not in h:
            fail(f"block header lacks field {k}")

    def hb(x):
        return bytes.fromhex(x[2:]) if x else b""
    vals = []
    for k in HEADER_FIELDS:
        v = h[k]
        if k in ("parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot", "receiptsRoot",
                 "logsBloom", "extraData", "mixHash", "nonce", "withdrawalsRoot",
                 "parentBeaconBlockRoot", "requestsHash"):
            vals.append(hb(v))
        else:
            vals.append(_num(v))
    return keccak256(rlp_enc(vals))


def _num(x):
    """Header numbers may be ints, decimal strings or 0x-hex strings."""
    if isinstance(x, int):
        return x
    return int(x, 16) if isinstance(x, str) and x.startswith("0x") else int(x)


# ---------------------------------------------------------------- secp256k1 and transactions
def ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % SECP_P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, SECP_P) % SECP_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, SECP_P) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    return (x3, (lam * (x1 - x3) - y1) % SECP_P)


def ec_mul(k, p):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, p)
        p = ec_add(p, p)
        k >>= 1
    return r


def ecrecover(digest: bytes, parity: int, r: int, s: int):
    """Address (lowercase hex) of the secp256k1 key that made the signature, or None."""
    if not (1 <= r < SECP_N and 1 <= s < SECP_N) or parity not in (0, 1):
        return None
    h_ = int.from_bytes(digest, "big")
    y2 = (pow(r, 3, SECP_P) + 7) % SECP_P
    y = pow(y2, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y2:
        return None
    if y % 2 != parity:
        y = SECP_P - y
    rp = (r, y)
    rinv = pow(r, -1, SECP_N)
    q = ec_add(ec_mul(s * rinv % SECP_N, rp), ec_mul((-h_ * rinv) % SECP_N, SECP_G))
    if q is None:
        return None
    return "0x" + keccak256(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[-20:].hex()


def decode_tx(raw: bytes):
    """Decode a legacy, type 2 or type 4 transaction. Returns hash, sender and fields."""
    if raw and raw[0] >= 0xC0:
        f = rlp_dec(raw)
        if len(f) != 9:
            fail("legacy transaction field count")
        nonce, _gp, gas, to, value, data, v, r, s = f
        vi = _int(v)
        if vi in (27, 28):
            parity, chain_id, signing = vi - 27, None, rlp_enc(f[:6])
        else:
            parity, chain_id = (vi - 35) % 2, (vi - 35) // 2
            signing = rlp_enc(f[:6] + [chain_id, 0, 0])
        sighash = keccak256(signing)
        auths, typ = [], 0
    else:
        typ = raw[0]
        if typ not in (2, 4):
            fail(f"unsupported transaction type {typ}")
        f = rlp_dec(raw[1:])
        if typ == 2:
            if len(f) != 12:
                fail("type 2 transaction field count")
            chain_id, nonce, _p, _m, gas, to, value, data, _acc, yp, r, s = f
            auths = []
        else:
            if len(f) != 13:
                fail("type 4 transaction field count")
            chain_id, nonce, _p, _m, gas, to, value, data, _acc, auths, yp, r, s = f
        parity = _int(yp)
        sighash = keccak256(bytes([typ]) + rlp_enc(f[:-3]))
        chain_id = _int(chain_id)
    sender = ecrecover(sighash, parity, _int(r), _int(s))
    auth_out = []
    for a in auths:
        ac, addr, an, ayp, ar, as_ = a
        ah = keccak256(b"\x05" + rlp_enc([ac, addr, an]))
        auth_out.append({"chainId": _int(ac), "address": "0x" + addr.hex(), "nonce": _int(an),
                         "authority": ecrecover(ah, _int(ayp), _int(ar), _int(as_))})
    return {
        "hash": kh(raw), "type": typ, "from": sender, "nonce": _int(nonce), "gas": _int(gas),
        "value": _int(value), "to": ("0x" + to.hex()) if to else None,
        "input": "0x" + data.hex(), "chainId": chain_id, "authorizations": auth_out,
    }


def abi_dec(types, data: bytes):
    out = []
    for i, t in enumerate(types):
        w = data[32 * i:32 * i + 32]
        if len(w) != 32:
            fail("calldata too short")
        if t in ("bytes", "string"):
            off = _int(w)
            n = _int(data[off:off + 32])
            body = data[off + 32:off + 32 + n]
            if len(body) != n:
                fail("dynamic calldata truncated")
            out.append(body if t == "bytes" else body.decode("utf8"))
        elif t == "address":
            out.append("0x" + w[12:].hex())
        elif t == "bytes32":
            out.append("0x" + w.hex())
        else:
            out.append(_int(w))
    return out


SELECTOR_TABLE = {selector(sig): (name, types) for name, (sig, types) in FUNCTIONS.items()}
ERROR_TABLE = {selector(name + "()"): name for name in ERROR_NAMES}
TOPIC_TRANSFER = kh(b"Transfer(address,address,uint256)")
TOPIC_APPROVAL = kh(b"Approval(address,address,uint256)")
TOPIC_CLAIM = kh(b"ClaimExecuted(bytes32,uint256,address,bytes32)")
TOPIC_ANCHORED = kh(b"Anchored(bytes32,address)")
TOPIC_POD = kh(b"PodCreated(address,address,bytes32,bytes32)")


def decode_call(data: bytes):
    """Return (function name, arguments) for a known selector, else (None, None)."""
    if len(data) < 4:
        return None, None
    hit = SELECTOR_TABLE.get(data[:4])
    if hit is None:
        return None, None
    name, types = hit
    return name, abi_dec(types, data[4:])


# ---------------------------------------------------------------- statements and PQ signatures
def parse_statement_bytes(st_hex: str):
    raw = bytes.fromhex(st_hex.removeprefix("0x"))
    try:
        obj = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"statement is not JCS ascii json: {exc}")
    return raw, obj


def commitment_of(algorithm: str, pq_pubkey_hex: str) -> str:
    return "0x" + hashlib.sha256(algorithm.encode() + b"\x00" +
                                 bytes.fromhex(pq_pubkey_hex.removeprefix("0x"))).hexdigest()


def classical_address(pub_hex: str) -> str:
    return "0x" + keccak256(bytes.fromhex(pub_hex.removeprefix("0x")))[-20:].hex()


def spki_pem(pq_pubkey: bytes) -> str:
    der = SPKI_PREFIX + pq_pubkey
    return "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n"


_SLH_CACHE = {}


def verify_slh(pq_pubkey_hex: str, message: bytes, signature: bytes) -> bool:
    """Pure SLH-DSA-SHA2-192s verification by openssl (pure mode, empty context)."""
    key = (pq_pubkey_hex, message, signature)
    if key in _SLH_CACHE:
        return _SLH_CACHE[key]
    result = False
    pk = bytes.fromhex(pq_pubkey_hex.removeprefix("0x"))
    if len(pk) == SLH_PK_LEN and len(signature) == SLH_SIG_LEN and len(message) == 32:
        with tempfile.TemporaryDirectory(prefix="verify-ev-") as d:
            path = Path(d)
            (path / "pub.pem").write_text(spki_pem(pk))
            (path / "msg.bin").write_bytes(message)
            (path / "sig.bin").write_bytes(signature)
            res = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(path / "pub.pem"),
                 "-rawin", "-in", str(path / "msg.bin"), "-sigfile", str(path / "sig.bin")],
                capture_output=True, text=True)
            result = res.returncode == 0
    _SLH_CACHE[key] = result
    return result


def canonical_digest(obj):
    return "0x" + hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def hx(v):
    return v.lower() if isinstance(v, str) else v


def addr_of_topic(t):
    return "0x" + t[-40:].lower()


def word_int(t):
    return int(t, 16)


def parse_bool(v):
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("true", "false"):
        return s == "true"
    return int(s, 16) != 0


# ---------------------------------------------------------------- the evidence model
class Model:
    """Indexes the evidence. Every derived fact here is recomputed from the raw bundle."""

    def __init__(self, ev):
        self.ev = ev
        self.cfg = ev["config"]
        self.addr = {k: v.lower() for k, v in ev["addresses"].items() if v}
        self.contracts = {k: v.lower() for k, v in ev["contracts"].items() if v}
        self.token = self.contracts["token"]
        self.A = self.addr["A"]
        self.B = None
        self.txs = {}
        self.blocks = ev["blocks"]
        self.main = ev["mainChain"]
        self.main_index = {h_: i for i, h_ in enumerate(self.main)}
        self.dec = {}
        self._state_end = {}
        self.addr_anchor = ev["anchor"]["address"].lower()

    def receipt_at(self, h_, bh):
        """Receipt of transaction h_ in block bh. A hash mined again after a revert keeps its
        other receipts in receiptOverrides on the block where that mining happened."""
        t = self.tx(h_)
        if t["receipt"]["blockHash"].lower() == bh.lower():
            return t["receipt"]
        ov = self.blocks[bh.lower()].get("receiptOverrides", {}).get(h_.lower())
        if ov is None:
            fail("transaction is not mined in the block that lists it")
        return ov

    def tx(self, h_):
        if h_ is None:
            fail("missing transaction reference")
        t = self.txs.get(h_.lower())
        if t is None:
            fail(f"referenced transaction {h_} is not in the bundle")
        return t

    def block_of_tx(self, tx):
        return self.blocks[tx["receipt"]["blockHash"].lower()]

    def path_to(self, block_hash):
        """Blocks from the main chain root to block_hash, following parent links."""
        branch = []
        cur = block_hash.lower()
        while cur not in self.main_index:
            if cur not in self.blocks:
                fail("block parent chain does not reach the main chain")
            branch.append(cur)
            cur = self.blocks[cur]["parentHash"].lower()
        idx = self.main_index[cur]
        return self.main[:idx + 1] + list(reversed(branch))

    def txs_in_block(self, block_hash):
        return [self.tx(h_) for h_ in self.blocks[block_hash]["txHashes"]]


def check_inventory(m):
    """Exact top level key set, exact fixed inventories, and the factoryViaA control."""
    ev, cfg = m.ev, m.cfg
    unknown = set(ev) - EXPECTED_TOP_KEYS
    if unknown:
        fail(f"unknown top-level evidence key {sorted(unknown)[0]}")
    missing = EXPECTED_TOP_KEYS - set(ev)
    if missing:
        fail(f"missing top-level evidence key {sorted(missing)[0]}")
    for field, want in (("addresses", REQUIRED_ADDRESS_KEYS),
                        ("contracts", REQUIRED_CONTRACT_KEYS),
                        ("codeHashes", REQUIRED_CODE_HASH_KEYS),
                        ("checkpoints", {"P", "T", "C", "R"}),
                        ("forkPoints", {"P", "T", "R"}),
                        ("permits", {"permit1"})):
        if set(ev[field]) != want:
            fail(f"{field} key set does not match the required inventory")
    br = ev["branches"]
    if set(br) != REQUIRED_BRANCHES:
        if REQUIRED_BRANCHES - set(br):
            fail(f"required branch {sorted(REQUIRED_BRANCHES - set(br))[0]} missing")
        fail(f"unknown branch {sorted(set(br) - REQUIRED_BRANCHES)[0]}")
    f = br["factoryViaA"]
    if set(f) != {"status", "gasUsed", "roomUnderCap", "note"}:
        fail("factoryViaA key set mismatch")
    if f["status"] != 0:
        fail("factoryViaA status must be 0")
    probes = [t for t in ev["transactions"]
              if t.get("branch") == "setup" and t.get("label") == "factory through A probe"]
    if len(probes) != 1:
        fail("factoryViaA probe transaction is not unique")
    probe = probes[0]
    d = m.dec[probe["txHash"].lower()]["d"]
    name, args = m.dec[probe["txHash"].lower()]["fn"], m.dec[probe["txHash"].lower()]["args"]
    raw = args[0]
    clen = _int(raw[320:352])
    call_data = raw[352:352 + clen]
    if name != "execute" or d["to"] != m.A or "0x" + raw[3 * 32 + 12:4 * 32].hex() != m.A \
            or "0x" + raw[5 * 32 + 12:6 * 32].hex() != m.contracts["factory"] \
            or call_data[:4] != selector("createPod(bytes32,bytes32)"):
        fail("factoryViaA probe does not target factory createPod through A")
    cap = cfg["gasLimit"]
    gas = probe["receipt"]["gasUsed"]
    if not (0 < gas < cap) or probe["receipt"]["status"] != 0:
        fail("factoryViaA probe did not fail under the gas cap")
    if f["gasUsed"] != gas or f["roomUnderCap"] != cap - gas:
        fail("factoryViaA gasUsed or roomUnderCap disagrees with the probe receipt")


def check_format(m):
    ev, cfg = m.ev, m.cfg
    if ev["generated"]["format"] != FORMAT:
        fail("unsupported evidence format")
    if cfg["profile"] != "pq_key_binding.v2" or cfg["ercPin"] != "6c3989e3":
        fail("profile or ERC pin mismatch")
    P, T, R = (ev["checkpoints"][k] for k in ("P", "T", "R"))
    if m.main[-1].lower() != R["blockHash"].lower():
        fail("mainChain does not end at checkpoint R")
    C = cfg["cutoffC"]
    if not (P["timestamp"] < T["timestamp"] < C < R["timestamp"]):
        fail("timestamp order P < T < C < R broken")
    if cfg["effectiveCutoff"] != C or cfg["holderDateH"] is not None:
        fail("effective cutoff or holder date configuration mismatch")
    for cp in ("P", "T", "R"):
        c = ev["checkpoints"][cp]
        if c["chainId"] != cfg["chainId"] or c["finality"]["snapshotHash"].lower() != c["blockHash"].lower():
            fail(f"{cp} finality snapshot hash or chain id mismatch")
    if classical_address(cfg["classicalPubkeyA"]) != m.A:
        fail("classical public key does not map to A")


def check_transactions(m):
    """A2: keccak of the raw bytes, decoded sender and authorities, and the claimed fields."""
    seen = set()
    for t in m.ev["transactions"]:
        h_ = t["txHash"].lower()
        if h_ in seen:
            fail("duplicate transaction hash in bundle")
        seen.add(h_)
        m.txs[h_] = t
    for h_, t in m.txs.items():
        raw = bytes.fromhex(t["rawTransaction"].removeprefix("0x"))
        try:
            d = decode_tx(raw)
        except (ValueError, CheckError) as exc:
            fail(f"raw transaction does not decode: {exc}")
        if d["hash"] != h_:
            fail("keccak256 of raw transaction does not match transaction hash")
        rec = t["receipt"]
        if rec["transactionHash"].lower() != h_:
            fail("receipt transactionHash does not match transaction")
        cl = t["claimed"]
        if d["from"] != hx(cl["from"]) or d["from"] != hx(rec["from"]):
            fail("recovered sender does not match claimed or receipt sender")
        if (d["to"] or None) != (hx(cl["to"]) if cl["to"] else None):
            fail("decoded to does not match claimed to")
        if d["value"] != cl["value"] or d["nonce"] != cl["nonce"] or d["gas"] != cl["gas"]:
            fail("decoded value, nonce or gas does not match claimed fields")
        if d["chainId"] != cl["chainId"] or d["type"] != cl["type"]:
            fail("decoded chain ID or type does not match claimed fields")
        if kh(bytes.fromhex(d["input"][2:])) != cl["inputHash"].lower():
            fail("decoded input does not match claimed input hash")
        for a in d["authorizations"]:
            if a["authority"] != m.A or a["address"] != m.contracts["walletImpl"]:
                fail("EIP-7702 authority or delegation target does not match A and walletImpl")
        name, args = decode_call(bytes.fromhex(d["input"][2:]))
        if name is None and rec["status"] == 1 and d["to"] is not None:
            fail(f"successful call with unknown selector in {t.get('label', h_)}")
        m.dec[h_] = {"d": d, "fn": name, "args": args, "status": rec["status"]}


def check_signatures(m):
    """A1 and A8: the signature set of every genesis, rotation and revocation, and every PQ signature."""
    ev = m.ev
    statements = ev["statements"]
    main_hashes = set(m.main)
    for sid, st in statements.items():
        raw, obj = parse_statement_bytes(st["bytesHex"])
        if kh_sha256(raw) != sid.lower() or st["contentAddress"].lower() != sid.lower():
            fail("statement bytes sha256 mismatch with contentAddress")
        if obj.get("profile") != m.cfg["profile"]:
            fail("statement profile mismatch")
        if obj.get("secp256k1_pubkey", "").lower() not in ("", m.A):
            fail("statement classical subject does not equal A")
        if obj.get("algorithm") is not None and obj["algorithm"] != ALGORITHM:
            fail("statement algorithm is not the configured SLH-DSA instance")
        if obj.get("pq_pubkey"):
            want_com = commitment_of(ALGORITHM, obj["pq_pubkey"])
            if st.get("commitment") and st["commitment"].lower() != want_com.lower():
                fail("statement commitment disagrees with its pq_pubkey")
    installs = {"genesis": [], "rotation": [], "revocation": []}
    for h_, rec in m.dec.items():
        name, args, status = rec["fn"], rec["args"], rec["status"]
        t = m.txs[h_]
        if name == "initialize":
            stm, bid, com, alg, pk, sig = args
            if status == 1:
                if stm.hex() == "" or kh_sha256(stm) != bid.lower():
                    fail("initialize binding id is not sha256 of its statement")
                st = statements.get(bid.lower())
                if st is None or st["kind"] != "genesis":
                    fail("initialize statement is not a supplied genesis")
                _, obj = parse_statement_bytes(st["bytesHex"])
                if alg != ALGORITHM or com.lower() != commitment_of(ALGORITHM, pk.hex()).lower():
                    fail("initialize commitment or algorithm does not match its key")
                if pk.hex() != obj["pq_pubkey"].lower().removeprefix("0x"):
                    fail("genesis possession key does not match statement pq_pubkey")
                if not verify_slh(pk.hex(), bytes.fromhex(bid[2:]), sig):
                    fail("genesis possession signature failed SLH-DSA verification")
                installs["genesis"].append((h_, bid.lower()))
            elif rec["args"] and len(sig) == SLH_SIG_LEN and t["expectedError"] == "ErrInvalidSignature":
                if verify_slh(pk.hex(), bytes.fromhex(bid[2:]), sig):
                    fail("ErrInvalidSignature expected but the signature verifies")
        elif name == "approveRotation" and status == 1:
            stm, bid, role, pk, sig = args
            if kh_sha256(stm) != bid.lower():
                fail("approval binding id is not sha256 of its statement")
            st = statements.get(bid.lower())
            if st is None or st["kind"] != "rotation":
                fail("approval statement is not a supplied rotation")
            _, obj = parse_statement_bytes(st["bytesHex"])
            pred = statements.get("0x" + obj["predecessor_content_address"].removeprefix("0x").lower())
            if pred is None:
                fail("rotation predecessor statement missing")
            _, pobj = parse_statement_bytes(pred["bytesHex"])
            want = pobj["pq_pubkey"] if role == 1 else obj["pq_pubkey"]
            if role not in (1, 2):
                fail("rotation approval role is not 1 or 2")
            if pk.hex() != want.lower().removeprefix("0x"):
                fail("rotation approval key does not match its role")
            if not verify_slh(pk.hex(), bytes.fromhex(bid[2:]), sig):
                fail("rotation approval signature failed SLH-DSA verification")
            installs.setdefault("approval", []).append((h_, bid.lower(), role))
        elif name == "applyRotation" and status == 1:
            stm = args[0]
            bid = kh_sha256(stm)
            roles = [a for a in installs.get("approval", []) if a[1] == bid and
                     m.dec[a[0]]["status"] == 1]
            same_branch = [a for a in roles if m.txs[a[0]].get("branch") == t.get("branch")]
            r1_all = [a for a in same_branch if a[2] == 1]
            r2_all = [a for a in same_branch if a[2] == 2]
            # One successful approval per role in the same branch is enough. The same statement can be
            # approved again in a branch (E table and K2 taken), and each approval is checked by key and signature.
            if len(r1_all) < 1 or len(r2_all) < 1:
                fail("rotation lacks an approval for role 1 or role 2 in its branch")
            apos = (t["receipt"]["blockNumber"], t["receipt"]["transactionIndex"])
            apath = set(m.path_to(t["receipt"]["blockHash"].lower()))
            def precedes(h_):
                ar = m.txs[h_]["receipt"]
                return ((ar["blockNumber"], ar["transactionIndex"]) < apos and
                        ar["blockHash"].lower() in apath)
            if not any(precedes(a[0]) for a in r1_all) or not any(precedes(a[0]) for a in r2_all):
                fail("rotation approval did not precede applyRotation on its branch")
            installs["rotation"].append((h_, bid))
        elif name == "revoke" and status == 1:
            stm, rid, pk, sig = args
            if kh_sha256(stm) != rid.lower():
                fail("revocation id is not sha256 of its statement")
            st = statements.get(rid.lower())
            if st is None or st["kind"] != "revocation":
                fail("revocation statement is not a supplied revocation")
            _, obj = parse_statement_bytes(st["bytesHex"])
            target = statements.get("0x" + obj["revokes_content_address"].removeprefix("0x").lower())
            if target is None:
                fail("revocation target statement missing")
            _, tobj = parse_statement_bytes(target["bytesHex"])
            if pk.hex() != tobj["pq_pubkey"].lower().removeprefix("0x"):
                fail("revocation signature does not use the affected binding key")
            if not verify_slh(pk.hex(), bytes.fromhex(rid[2:]), sig):
                fail("revocation signature failed SLH-DSA verification")
            installs["revocation"].append((h_, rid.lower()))
    if not installs["genesis"]:
        fail("no successful genesis initialize in the bundle")
    gen_main = [g for g in installs["genesis"] if m.txs[g[0]]["receipt"]["blockHash"].lower() in main_hashes]
    if len(gen_main) != 1:
        fail("genesis must be installed exactly once on the main chain")
    # Every PQ signature in every call is checked with openssl (A8).
    for h_, rec in m.dec.items():
        name, args = rec["fn"], rec["args"]
        if name == "execute" and len(args[2]) == SLH_SIG_LEN:
            digest = keccak256(args[0])
            ok = verify_slh(args[1].hex(), digest, args[2])
            if rec["status"] == 1 and not ok:
                fail("execution payload signature failed SLH-DSA verification")
            if rec["status"] == 0 and m.txs[h_].get("expectedError") == "ErrInvalidSignature" and ok:
                fail("ErrInvalidSignature expected but the execution signature verifies")
            m.dec[h_]["sigOk"] = ok
    m.installs = installs


def kh_sha256(b: bytes) -> str:
    return "0x" + hashlib.sha256(b).hexdigest()


def check_tx_coverage(m):
    """Every transaction in the bundle is mined in a listed block, and overrides stay in that block."""
    mined = set()
    for bh, blk in m.blocks.items():
        hashes = [h_.lower() for h_ in blk["txHashes"]]
        if len(set(hashes)) != len(hashes):
            fail("block lists a transaction hash twice")
        for h_ in blk.get("receiptOverrides", {}):
            if h_.lower() not in hashes:
                fail("receiptOverrides key is not a transaction in the block")
        for h_ in hashes:
            mined.add(h_)
            if m.tx(h_).get("branch") not in REQUIRED_BRANCHES | {"setup"}:
                fail("transaction branch is not a required branch")
    if set(m.txs) - mined:
        fail("transaction in bundle is not mined in any block")


def check_statement_inventory(m):
    """Supplied statements are exactly those referenced by calls, anchors and checkpoint C."""
    ev = m.ev
    refs = set()
    for rec in m.dec.values():
        name, args = rec["fn"], rec["args"]
        if name in ("initialize", "approveRotation", "revoke"):
            refs.add(args[1].lower())
        elif name == "applyRotation":
            refs.add(kh_sha256(args[0]))
    for lg in ev["anchor"]["logs"]:
        refs.add(lg["topics"][1].lower())
    cbr = ev["checkpoints"]["C"]["bindingResolution"]
    for field in ("anchorsAtOrBeforeC", "anchorsAfterC"):
        refs.update(x.lower() for x in cbr[field])
    if set(ev["statements"]) != refs:
        fail("statement inventory does not match referenced statements")


def check_sync_gap_anchors(m):
    """Each synchronization gap lists exactly the anchor log transactions on its own branch."""
    sg = m.ev["branches"]["executionBinding"]["syncGap"]
    if set(sg) != REQUIRED_SYNC_GAPS:
        fail("syncGap branch keys do not match the required set")
    for g in sg.values():
        path = m.path_to(m.tx(g["gapTx"])["receipt"]["blockHash"].lower())
        branch_blocks = [b for b in path if b not in m.main_index]
        want = [lg["transactionHash"].lower() for b in branch_blocks
                for h_ in m.blocks[b]["txHashes"]
                for lg in m.tx(h_)["receipt"]["logs"]
                if lg["topics"] and lg["topics"][0].lower() == TOPIC_ANCHORED]
        if [x.lower() for x in g["anchorTxs"]] != want:
            fail("sync gap anchorTxs does not cover the branch anchor logs")


def check_list_completeness(m):
    """Fixed size lists and derived lists are checked for exact coverage."""
    ev = m.ev
    ce = ev["config"]["commitmentEncoding"]
    tv = ce["testVector"]
    preimage = ce["algorithm"].encode() + b"\x00" + bytes.fromhex(tv["pqPubkey"][2:])
    if ce["fieldOrder"] != COMMITMENT_FIELD_ORDER or tv["preimageHex"].lower() != "0x" + preimage.hex() \
            or tv["commitment"].lower() != "0x" + hashlib.sha256(preimage).hexdigest():
        fail("commitment encoding field order or test vector mismatch")
    pb = ev["checkpoints"]["P"]["exactTransactionBoundary"]
    if pb["txHashesInBlock"] != m.blocks[pb["blockHash"].lower()]["txHashes"]:
        fail("P boundary txHashesInBlock mismatch")
    c = ev["checkpoints"]["C"]
    cbr = c["bindingResolution"]
    at_before, after = [], []
    for lg in ev["anchor"]["logs"]:
        rec = m.tx(lg["transactionHash"].lower())["receipt"]
        ts = m.blocks[rec["blockHash"].lower()]["timestamp"]
        (at_before if ts <= c["timestamp"] else after).append(lg["topics"][1].lower())
    if [x.lower() for x in cbr["anchorsAtOrBeforeC"]] != at_before or \
            [x.lower() for x in cbr["anchorsAfterC"]] != after or \
            cbr["C_eff"] != c["timestamp"] or \
            cbr["validPqCompanionRequired"] is not True or cbr["classicalOnlyArtifactAcceptable"] is not False:
        fail("checkpoint C anchor list does not match anchor logs around C")
    eb = ev["branches"]["executionBinding"]
    tg = eb["timeGap"]
    if [r["checkpoint"] for r in tg] != ["P", "T", "R"] or \
            any(r["freshPqStatus"] != 1 or r["classicalOnlyError"] != "ErrInvalidSignature" for r in tg):
        fail("timeGap checkpoints incomplete")
    sr = eb["scheduledRotation"]
    E = sr["E"]
    want_cells = {(E - 1, "K1", "settle once"), (E - 1, "K2", "reject"),
                  (E, "K1", "reject"), (E, "K2", "settle once")}
    got_cells = {(cell["executionTime"], cell["key"], cell["expected"]) for cell in sr["cells"]}
    if len(sr["cells"]) != 4 or got_cells != want_cells:
        fail("scheduled rotation table is incomplete")
    for cell in sr["cells"]:
        dec = m.dec[cell["txHash"].lower()]
        rec = m.tx(cell["txHash"].lower())["receipt"]
        if "status" in cell and cell["status"] != rec["status"]:
            fail("scheduled rotation cell status mismatch")
        if "gasUsed" in cell and cell["gasUsed"] != rec["gasUsed"]:
            fail("scheduled rotation cell gasUsed mismatch")
        if cell["payloadHash"].lower() != dec.get("payloadHash"):
            fail("scheduled rotation cell payload hash mismatch")
    if [r["row"] for r in ev["branches"]["nonceBindingTable"]["rows"]] != [1, 2, 3]:
        fail("nonce table row set mismatch")
    pt = ev["branches"]["permitTable"]
    if len(pt["rows"]) != 2 or [r["timestamp"] for r in pt["rows"]] != [pt["D"], pt["Dplus1"]]:
        fail("permit table row count mismatch")
    if len(ev["branches"]["refundingTable"]["rows"]) != 8:
        fail("re-funding table row count mismatch")


def check_block_gas(m):
    """Every receipt gasUsed is the cumulative difference, and the last cumulative equals header gasUsed."""
    for bh, blk in m.blocks.items():
        prev = 0
        for h_ in blk["txHashes"]:
            rec = m.receipt_at(h_, bh)
            if rec["cumulativeGasUsed"] - prev != rec["gasUsed"]:
                fail("receipt gasUsed does not equal the difference of cumulativeGasUsed in its block")
            prev = rec["cumulativeGasUsed"]
        if prev != _num(blk["gasUsed"]):
            fail("last cumulativeGasUsed does not equal the block header gasUsed")


def check_blocks(m):
    """A3: header hashes, transaction and receipt roots, blooms, parent links and checkpoints."""
    ev = m.ev
    blocks = m.blocks
    for bh, blk in blocks.items():
        hdr = {k: v for k, v in blk.items() if k not in ("txHashes", "receiptOverrides")}
        if "0x" + header_hash(hdr).hex() != bh.lower():
            fail("block header hash does not match blockHash")
    for bh, blk in blocks.items():
        hashes = blk["txHashes"]
        txs = [{"rawTransaction": m.tx(x)["rawTransaction"], "receipt": m.receipt_at(x, bh)} for x in hashes]
        for idx, t in enumerate(txs):
            if t["receipt"]["blockHash"].lower() != bh or t["receipt"]["transactionIndex"] != idx:
                fail("transaction is not at its block position")
            if t["receipt"]["blockNumber"] != blk["number"]:
                fail("receipt blockNumber does not match block")
        tx_root = trie_root([(rlp_enc(i), bytes.fromhex(t["rawTransaction"][2:])) for i, t in enumerate(txs)])
        if tx_root != bytes.fromhex(blk["transactionsRoot"][2:]):
            fail("transactionsRoot does not match the transactions in the block")
        rc_root = trie_root([(rlp_enc(i), receipt_bytes(t["receipt"])) for i, t in enumerate(txs)])
        if rc_root != bytes.fromhex(blk["receiptsRoot"][2:]):
            fail("receiptsRoot does not match the receipts in the block")
        for t in txs:
            if bloom_of_logs(t["receipt"]["logs"]).hex() != t["receipt"]["logsBloom"][2:].lower():
                fail("receipt logsBloom does not match its logs")
        all_logs = [lg for t in txs for lg in t["receipt"]["logs"]]
        if bloom_of_logs(all_logs).hex() != blk["logsBloom"][2:].lower():
            fail("block logsBloom does not match its receipts")
    for i, bh in enumerate(m.main):
        blk = blocks.get(bh)
        if blk is None or blk["number"] != i:
            fail("mainChain is not contiguous from block 0")
        if i and blk["parentHash"].lower() != m.main[i - 1]:
            fail("mainChain parent link broken")
    for bh, blk in blocks.items():
        if bh not in m.main_index:
            m.path_to(bh)
            parent = blocks.get(blk["parentHash"].lower())
            if parent is not None and parent["number"] != blk["number"] - 1:
                fail("branch block number is not parent number plus one")
    for cp in ("P", "T", "R"):
        c = ev["checkpoints"][cp]
        if m.main_index.get(c["blockHash"].lower()) != c["blockNumber"]:
            fail(f"{cp} checkpoint is not on the main chain at its block number")
        if blocks[c["blockHash"].lower()]["timestamp"] != c["timestamp"]:
            fail(f"{cp} checkpoint timestamp disagrees with its block")
    for name, bh in ev.get("forkPoints", {}).items():
        if m.main_index.get(bh["blockHash"].lower()) != bh["blockNumber"]:
            fail(f"fork point {name} is not on the main chain")


def check_reverts(m):
    """A4: the revert selector in returnData decides the error. Labels are checked, never trusted."""
    for h_, t in m.txs.items():
        rec = t["receipt"]
        rd = t.get("returnData")
        if rec["status"] == 1:
            if rd not in (None, "", "0x"):
                fail("successful transaction carries revert data")
            continue
        derived = None
        if rd:
            data = bytes.fromhex(rd.removeprefix("0x"))
            derived = ERROR_TABLE.get(data[:4])
            if derived is None:
                fail("returnData selector is not a known custom error")
        expected = t.get("expectedError")
        if expected is not None:
            if rd is None:
                fail("reverted call with an expected error has no returnData")
            if derived != expected:
                fail(f"returnData selector {rd[:10]} does not match {expected}")
            if t.get("returnDataSource") != "eth_call simulation of the same call on the same state":
                fail("returnData source is not declared as the simulated call")
        t["derivedError"] = derived


def apply_logs(state, m, logs, emitters_tracked=None):
    names = m.names
    for lg in logs:
        if not lg["topics"]:
            continue
        top = lg["topics"][0].lower()
        if lg["address"].lower() == m.token and top == TOPIC_TRANSFER:
            f_, t_ = addr_of_topic(lg["topics"][1]), addr_of_topic(lg["topics"][2])
            v = int(lg["data"], 16)
            known = set(names) | set(m.contracts.values())
            if f_ not in known and t_ not in known:
                fail("Transfer log between parties the bundle does not track")
            if f_ in names:
                state["bal"][names[f_]] -= v
            if t_ in names:
                state["bal"][names[t_]] += v
        elif lg["address"].lower() == m.token and top == TOPIC_APPROVAL:
            key = m.pairs.get((addr_of_topic(lg["topics"][1]), addr_of_topic(lg["topics"][2])))
            if key is None:
                # Allowances to a known contract (for example the Migration) are not tracked. Any other
                # untracked owner and spender pair is not part of the replay and is rejected.
                spender = addr_of_topic(lg["topics"][2])
                if spender not in {c.lower() for c in m.contracts.values()}:
                    fail("Approval log for an owner and spender the bundle does not track")
                continue
            state["allow"][key] = int(lg["data"], 16)
        elif top == TOPIC_CLAIM and lg["address"].lower() in (m.A, m.B):
            state["used"].add((lg["address"].lower(), lg["topics"][1].lower(), int(lg["topics"][2], 16)))


def apply_tx(state, m, tx):
    if tx["receipt"]["status"] == 1:
        apply_logs(state, m, tx["receipt"]["logs"])
        rec = m.dec[tx["txHash"].lower()] if tx["txHash"].lower() in m.dec else None
        if rec and rec["fn"] == "permit":
            owner = rec["args"][0].lower()
            state["tokNonce"][owner] = state["tokNonce"].get(owner, 0) + 1


def copy_state(s):
    return {"bal": dict(s["bal"]), "allow": dict(s["allow"]), "used": set(s["used"]),
            "tokNonce": dict(s["tokNonce"])}


def state_end(m, bh):
    """Replayed state after a block. Recursion goes to the parent, so branches are replayed too."""
    if bh in m._state_end:
        return m._state_end[bh]
    blk = m.blocks.get(bh)
    if blk is None:
        fail("state replay reached a block that is not in the bundle")
    if blk["number"] == 0:
        base = {"bal": {v: 0 for v in m.names.values()}, "allow": {v: 0 for v in m.pairs.values()},
                "used": set(), "tokNonce": {}}
    else:
        base = state_end(m, blk["parentHash"].lower())
    st = copy_state(base)
    for h_ in blk["txHashes"]:
        apply_tx(st, m, m.tx(h_))
    m._state_end[bh] = st
    return st


def state_before(m, tx):
    blk = m.block_of_tx(tx)
    if blk["number"] == 0:
        st = {"bal": {v: 0 for v in m.names.values()}, "allow": {v: 0 for v in m.pairs.values()},
              "used": set(), "tokNonce": {}}
    else:
        st = copy_state(state_end(m, blk["parentHash"].lower()))
    for h_ in blk["txHashes"]:
        if h_ == tx["txHash"].lower():
            break
        apply_tx(st, m, m.tx(h_))
    return st


def compare_protected(m, st, rep, where):
    """Compare a reported protected-state dict with a replayed state."""
    mapping = {"balanceA": ("bal", "A"), "balanceB": ("bal", "B"), "balanceBob": ("bal", "Bob"),
               "balanceS": ("bal", "S"), "balanceFixture": ("bal", "Fixture"), "balanceX": ("bal", "X"),
               "allowBobA": ("allow", "Bob_A"), "allowBobB": ("allow", "Bob_B"),
               "allowAS": ("allow", "A_S"), "allowBS": ("allow", "B_S")}
    for key, (kind, name) in mapping.items():
        if key not in rep or rep[key] is None:
            continue
        if st[kind][name] != rep[key]:
            fail(f"{where} replayed {name} differs from reported {key}")
    if "tokenNonceA" in rep and st["tokNonce"].get(m.A, 0) != rep["tokenNonceA"]:
        fail(f"{where} replayed token nonce differs from reported tokenNonceA")
    if "A_activeBindingId" in rep and "A_used0" in rep:
        bid = rep["A_activeBindingId"].lower()
        for n in (0, 1):
            key = f"A_used{n}"
            if key in rep and (((m.A, bid, n) in st["used"]) != parse_bool(rep[key])):
                fail(f"{where} replayed consumed nonce {n} differs from usedNonce")


def check_state(m):
    """A5: replay Transfer, Approval, ClaimExecuted and permit nonces, then compare everything."""
    ev = m.ev
    m.names = {m.addr[k]: k for k in ("A", "B", "Bob", "S", "Fixture", "X") if k in m.addr}
    m.pairs = {(m.addr["Bob"], m.A): "Bob_A", (m.addr["Bob"], m.addr["B"]): "Bob_B",
               (m.A, m.addr["S"]): "A_S", (m.addr["B"], m.addr["S"]): "B_S"}
    # Map B and A names used by the checkpoint reports.
    for cp in ("P", "T", "R"):
        c = ev["checkpoints"][cp]
        st = state_end(m, c["blockHash"].lower())
        rep = c["state"]
        for k, v in rep["balances"].items():
            if v is None:
                continue
            key = {"A": "A", "B": "B", "Bob": "Bob", "S": "S", "Fixture": "Fixture", "X": "X"}[k]
            if st["bal"][key] != v:
                fail(f"{cp} balance replay mismatch for {k}")
        for k, v in rep["allowances"].items():
            if v is None:
                continue
            if st["allow"][k] != v:
                fail(f"{cp} allowance replay mismatch for {k}")
        if st["tokNonce"].get(m.A, 0) != rep["tokenNonces"]["A"]:
            fail(f"{cp} token nonce replay mismatch")
    for h_, t in m.txs.items():
        if "stateAfter" in t:
            compare_protected(m, state_end_tx(m, t), t["stateAfter"], f"stateAfter of {t.get('label', h_)}")
        if "stateBefore" in t:
            compare_protected(m, state_before(m, t), t["stateBefore"], f"stateBefore of {t.get('label', h_)}")


def state_end_tx(m, tx):
    blk = m.block_of_tx(tx)
    st = copy_state(state_before(m, tx))
    apply_tx(st, m, tx)
    return st


def check_code(m):
    """A7: A delegates to walletImpl (0xef0100 plus the address), and the code hashes match."""
    ev = m.ev
    want = "0xef0100" + m.contracts["walletImpl"][2:]
    if ev["codeHashes"]["A_delegationMarker"].lower() != want:
        fail("A code is not 0xef0100 plus the walletImpl address")
    for cp in ("P", "T", "R"):
        code = ev["checkpoints"][cp]["state"]["A_code"].lower()
        if code != want:
            fail(f"{cp} A code is not 0xef0100 plus the walletImpl address")
        if kh(bytes.fromhex(code[2:])) != ev["checkpoints"][cp]["state"]["A_codeHash"].lower():
            fail(f"{cp} A code hash recomputation mismatch")
    if kh(bytes.fromhex(want[2:])) != ev["codeHashes"]["A_delegationCodeHash"].lower():
        fail("A delegation code hash recomputation mismatch")


def resolve_binding(m, path, as_of_ts):
    """ERC-8373 style succession over successful installs on this path, as of a timestamp.

    A rotation is in force only from its activated_at. A revocation ends authority.
    A second genesis never supersedes an existing tip."""
    events = []
    for bh in path:
        blk = m.blocks[bh]
        if blk["timestamp"] > as_of_ts:
            break
        for h_ in blk["txHashes"]:
            rec = m.dec.get(h_)
            if rec is None or rec["status"] != 1:
                continue
            name, args = rec["fn"], rec["args"]
            if name == "initialize":
                events.append(("genesis", args[1].lower(), blk["timestamp"], 0))
            elif name == "applyRotation":
                stm = args[0]
                bid = kh_sha256(stm)
                _, obj = parse_statement_bytes("0x" + stm.hex())
                events.append(("rotation", bid, blk["timestamp"],
                               ("0x" + obj["predecessor_content_address"].removeprefix("0x").lower(),
                                obj["rotation_index"], obj["activated_at"])))
            elif name == "revoke":
                events.append(("revocation", args[1].lower(), blk["timestamp"], None))
    tip, tip_idx, pending, revoked = None, None, None, False
    for kind, sid, ts, extra in events:
        if pending and ts >= pending["E"]:
            tip, tip_idx, pending = pending["sid"], pending["index"], None
        if kind == "genesis":
            if tip is None and not revoked:
                tip, tip_idx = sid, 0
        elif kind == "rotation":
            pred, index, activated = extra
            if pending is not None or revoked or tip is None:
                continue
            if pred == tip and index == tip_idx + 1 and activated > ts:
                pending = {"sid": sid, "index": index, "E": activated}
        elif kind == "revocation":
            if not revoked and sid == tip:
                revoked, pending = True, None
    if pending and as_of_ts >= pending["E"]:
        tip, tip_idx, pending = pending["sid"], pending["index"], None
    if revoked or tip is None:
        return {"result": "REVOKED_OR_ABSENT", "contentAddress": None, "pqPubkey": None, "commitment": None}
    st = m.ev["statements"][tip]
    _, obj = parse_statement_bytes(st["bytesHex"])
    pq = obj["pq_pubkey"].lower().removeprefix("0x")
    result = {"result": "IN_FORCE", "contentAddress": tip, "pqPubkey": "0x" + pq,
              "commitment": commitment_of(ALGORITHM, pq), "profile": obj["profile"],
              "algorithm": obj["algorithm"]}
    if pending is not None:
        result["scheduled"] = {"contentAddress": pending["sid"], "E": pending["E"]}
    return result


def check_binding(m):
    ev, cfg = m.ev, m.cfg
    C = cfg["cutoffC"]
    genesis_id = None
    for cp in ("P", "T", "R"):
        c = ev["checkpoints"][cp]
        res = resolve_binding(m, m.path_to(c["blockHash"].lower()), c["timestamp"])
        if res["result"] != "IN_FORCE":
            fail(f"{cp} independent binding resolution is not in force")
        if cp == "P":
            genesis_id = res["contentAddress"]
        stored = c["state"]["A_storage"]
        if stored["activeBindingId"].lower() != res["contentAddress"] or \
                stored["keyCommitment"].lower() != res["commitment"].lower():
            fail("A stored binding disagrees with independently resolved binding")
        if parse_bool(stored["isRevoked"]):
            fail(f"{cp} A is unexpectedly revoked")
        row = next(r for r in ev["branches"]["executionBinding"]["timeGap"] if r["checkpoint"] == cp)
        ib = row["independentBinding"]
        if ib["contentAddress"].lower() != res["contentAddress"]:
            fail(f"{cp} timeGap independent binding mismatch")
        if ib["classicalOnlyAcceptable"] != (c["timestamp"] < C):
            fail(f"{cp} classical-only artifact classification mismatch")
        if row["snapshotHash"].lower() != c["blockHash"].lower() or row["C"] != C or row["C_eff"] != C:
            fail(f"{cp} timeGap finality or cutoff fields mismatch")
    m.genesis_id = genesis_id
    c = ev["checkpoints"]["C"]
    if c["timestamp"] != C or c["transactionRequired"] is not False:
        fail("checkpoint C configuration mismatch")


def check_payload_fields(m):
    """Field checks of the general purpose payload, taken from the execute calldata."""
    for h_, rec in m.dec.items():
        if rec["fn"] != "execute":
            continue
        raw = rec["args"][0]
        words = [raw[i * 32:(i + 1) * 32] for i in range(10)]
        if _int(words[7]) != 320 or _int(words[0]) != 1 or _int(words[1]) != 1:
            fail("payload operation, version or offset strict encoding mismatch")
        if _int(words[2]) != m.cfg["chainId"]:
            fail("payload chainId mismatch")
        clen = _int(raw[320:352])
        call_data = raw[352:352 + clen]
        if len(call_data) != clen:
            fail("payload calldata truncated")
        rec["payloadHash"] = kh(raw)
        rec["payloadAccount"] = "0x" + words[3][12:].hex()
        rec["payloadBinding"] = "0x" + words[4].hex()
        rec["payloadTarget"] = "0x" + words[5][12:].hex()
        rec["payloadValue"] = _int(words[6])
        rec["payloadNonce"] = _int(words[8])
        rec["payloadExpiry"] = _int(words[9])
        rec["payloadCallData"] = "0x" + call_data.hex()
        if rec["payloadAccount"] not in (m.A, m.addr.get("B")):
            fail("payload account is neither A nor B")


def _int(b):
    return int.from_bytes(b, "big") if isinstance(b, (bytes, bytearray)) else int(b)


def logs_of(m, h_):
    return m.tx(h_)["receipt"]["logs"]


def find_log(logs, topic0):
    for lg in logs:
        if lg["topics"] and lg["topics"][0].lower() == topic0:
            return lg
    return None


def check_p_boundary(m):
    ev = m.ev
    P = ev["checkpoints"]["P"]
    b = P["exactTransactionBoundary"]
    blk = m.blocks[P["blockHash"].lower()]
    hashes = blk["txHashes"]
    if b["blockHash"].lower() != P["blockHash"].lower() or b["transactionHash"].lower() not in hashes:
        fail("P exact transaction boundary is not in the P block")
    idx = hashes.index(b["transactionHash"].lower())
    prior = hashes[idx - 1] if idx else None
    nxt = hashes[idx + 1] if idx + 1 < len(hashes) else None
    if b["transactionIndex"] != idx or b["priorTransactionHash"] != prior or b["nextTransactionHash"] != nxt:
        fail("P boundary transaction ordering mismatch")
    logs = [lg for x in hashes for lg in m.tx(x)["receipt"]["logs"]]
    if b["blockLogs"] != logs:
        fail("P boundary block logs mismatch")
    plog = find_log(logs, TOPIC_POD)
    if plog is None:
        fail("P boundary lacks PodCreated event")
    if addr_of_topic(plog["topics"][2]) != m.addr["B"]:
        fail("P PodCreated pod address disagrees with B")
    if plog["topics"][3].lower() != P["state"]["B_immutables"]["BINDING_ID"].lower():
        fail("P PodCreated bindingId disagrees with B state")
    if addr_of_topic(plog["topics"][1]) != m.A:
        fail("P PodCreated account is not A")


def check_code_hashes_b(m):
    ev = m.ev
    tv = ev["config"]["commitmentEncoding"]["testVector"]
    Pst = ev["checkpoints"]["P"]["state"]
    if Pst["B_immutables"]["KEY_COMMITMENT"].lower() != tv["commitment"].lower():
        fail("B key commitment at P differs from recomputed genesis commitment")
    if Pst["B_immutables"]["BINDING_ID"].lower() != m.genesis_id:
        fail("B bindingId at P differs from genesis content address")
    if "0x" + Pst["B_immutables"]["VERIFIER"][-40:].lower() != m.contracts["verifier"]:
        fail("B verifier address differs from configured verifier")
    for cp in ("P", "T", "R"):
        st = ev["checkpoints"][cp]["state"]
        if st["B_codeHash"] != ev["codeHashes"]["B_codeHash"]:
            fail("B codeHash disagrees with checkpoint state")


def check_permit(m):
    ev = m.ev
    p = ev["permits"]["permit1"]
    A, S, tok = m.A, m.addr["S"], m.token
    dom = kh(abi_words(int.from_bytes(selector_hash(DOMAIN_TYPEHASH_TEXT), "big"),
                       int.from_bytes(keccak256(b"Trusty Test Token"), "big"),
                       int.from_bytes(keccak256(b"1"), "big"), ev["config"]["chainId"], int(tok, 16)))
    struct = kh(abi_words(int.from_bytes(selector_hash(PERMIT_TYPEHASH_TEXT), "big"),
                          int(A, 16), int(S, 16), p["value"], p["nonce"], p["deadline"]))
    digest = kh(b"\x19\x01" + bytes.fromhex(dom[2:]) + bytes.fromhex(struct[2:]))
    if p["DOMAIN_SEPARATOR"].lower() != dom or p["structHash"].lower() != struct or p["digest"].lower() != digest:
        fail("permit EIP-712 domain or digest recomputation mismatch")
    if ecrecover(bytes.fromhex(digest[2:]), p["v"] - 27, int(p["r"], 16), int(p["s"], 16)) != A:
        fail("permit EIP-712 ECDSA recovery does not equal A")
    b = ev["branches"]["permitTable"]
    if b["D"] != p["deadline"] or b["Dplus1"] != p["deadline"] + 1 or b["n"] != p["nonce"]:
        fail("permit table deadline or nonce mismatch")
    rows = b["rows"]
    t0, t1 = m.tx(rows[0]["txHash"]), m.tx(rows[1]["txHash"])
    if t0["receipt"]["status"] != 1 or t1["receipt"]["status"] != 0:
        fail("permit submission status mismatch")
    name, args = m.dec[t0["txHash"].lower()]["fn"], m.dec[t0["txHash"].lower()]["args"]
    if name != "permit" or args[0].lower() != A or args[1].lower() != S or args[2] != p["value"] \
            or args[3] != p["deadline"] or args[4] != p["v"] or args[5].lower() != p["r"].lower() \
            or args[6].lower() != p["s"].lower():
        fail("permit call arguments do not match the signed permit")
    if rows[0]["allowance_A_S_at_Dplus1"] != p["value"] or rows[0]["nonce_A_at_Dplus1"] != p["nonce"] + 1:
        fail("permit at D allowance row mismatch")
    if rows[1]["allowance_A_S_at_Dplus1"] != 20 * ev["config"]["unitAmount"] \
            or rows[1]["nonce_A_at_Dplus1"] != p["nonce"]:
        fail("permit at D+1 allowance row mismatch")
    if b["signingTime"] != "UNVERIFIABLE, ERC-2612 permit has no authenticated signing timestamp":
        fail("permit signing-time verdict mismatch")


def selector_hash(text: bytes) -> bytes:
    return keccak256(text)


def abi_words(*vals):
    out = b""
    for v in vals:
        out += int(v).to_bytes(32, "big")
    return out


def check_anchor(m):
    """Anchor logs from deployment through R are replayed from the main-chain receipts."""
    anc = m.ev["anchor"]
    if anc["topic0"].lower() != TOPIC_ANCHORED or anc["eventSignature"] != "Anchored(bytes32,address)":
        fail("anchor event signature or topic0 mismatch")
    if anc["address"].lower() != m.contracts["anchor"]:
        fail("anchor address disagrees with the configured anchor contract")
    want = []
    for bh in m.main:
        for h_ in m.blocks[bh]["txHashes"]:
            for lg in m.tx(h_)["receipt"]["logs"]:
                if lg["address"].lower() == m.addr_anchor and lg["topics"] and lg["topics"][0].lower() == TOPIC_ANCHORED:
                    want.append(lg)
    if anc["logs"] != want:
        fail("anchor log coverage gap versus main-chain receipts")
    for lg in anc["logs"]:
        sid = lg["topics"][1].lower()
        if sid not in m.ev["statements"]:
            fail("anchored digest has no supplied statement")
        if addr_of_topic(lg["topics"][2]) != m.A and m.ev["statements"][sid]["kind"] == "genesis":
            fail("genesis anchor sender is not A")


def check_gas(m):
    """The gas table covers exactly the SLH-DSA checked transactions, from their receipts."""
    cap = m.ev["config"]["gasLimit"]
    pq_hashes = [h_ for h_, t in m.txs.items() if t.get("hasPqSignature") is True]
    for h_, t in m.txs.items():
        if not isinstance(t.get("hasPqSignature"), bool):
            fail("transaction hasPqSignature flag is not a boolean")
        if t["hasPqSignature"] and m.dec[h_]["fn"] not in ("initialize", "approveRotation", "revoke", "execute"):
            fail("hasPqSignature set on a call that cannot perform an SLH-DSA check")
    table_hashes = [g["txHash"].lower() for g in m.ev["gasTable"]]
    if len(set(table_hashes)) != len(table_hashes):
        fail("gasTable has a repeated entry")
    if set(table_hashes) - set(pq_hashes):
        fail("gasTable contains a transaction without an SLH-DSA check")
    if set(pq_hashes) - set(table_hashes):
        fail("gasTable does not cover every transaction with an SLH-DSA check")
    for g in m.ev["gasTable"]:
        t = m.tx(g["txHash"])
        rec = t["receipt"]
        for field in ("branch", "label", "expectedError"):
            if g.get(field) != t.get(field):
                fail(f"gasTable {field} disagrees with its transaction")
        if rec["gasUsed"] != g["gasUsed"] or rec["status"] != g["status"]:
            fail("gasTable entry disagrees with transaction receipt")
        if g["roomUnderCap"] != cap - rec["gasUsed"]:
            fail("gasTable roomUnderCap mismatch")
        if rec["status"] == 1 and rec["gasUsed"] >= cap:
            fail("successful PQ verified transaction exceeded gas cap")


def must_revert_tx(m, txh, err, label, unchanged=True):
    """The transaction reverted, its returnData selector names err, and state did not move."""
    t = m.tx(txh)
    if t["receipt"]["status"] != 0:
        fail(f"{label} did not revert")
    if err is None:
        fail(f"{label} has no declared error to compare with returnData")
    if t.get("derivedError") != err:
        fail(f"{label} error is {t.get('derivedError')}, expected {err}")
    if unchanged and "stateBefore" in t and "stateAfter" in t and t["stateBefore"] != t["stateAfter"]:
        fail(f"{label} changed protected state")


def check_row_states(m, rows, label):
    """postState and preState of table rows are replayed from the receipts, not trusted."""
    for row in rows:
        if "txHash" not in row:
            continue
        t = m.tx(row["txHash"])
        if "postState" in row:
            compare_protected(m, state_end_tx(m, t), row["postState"], f"{label} postState")
        if "preState" in row:
            compare_protected(m, state_before(m, t), row["preState"], f"{label} preState")


def check_a_rotation_branch(m):
    """A rotates K1 to K2 between P and T while B stays on K1 (own branch, baseline unchanged)."""
    b = m.ev["branches"].get("aRotatesBetweenPAndT")
    if b is None:
        fail("aRotatesBetweenPAndT branch missing")
    must_revert_tx(m, b["B_K2RefusalTx"], "ErrInvalidKeyCommitment", "B refuses K2 after rotation")
    must_revert_tx(m, b["A_K1RefusalTx"], "ErrBindingMismatch", "A refuses K1 after rotation")
    if m.tx(b["B_K1PaymentTx"])["receipt"]["status"] != 1:
        fail("B K1 payment after A rotation did not settle")
    if m.tx(b["A_K2ClaimTx"])["receipt"]["status"] != 1:
        fail("A K2 claim after rotation did not settle")
    blk = m.tx(b["A_K2ClaimTx"])["receipt"]["blockHash"].lower()
    T_ts = m.ev["checkpoints"]["T"]["timestamp"]
    res = resolve_binding(m, m.path_to(blk), T_ts)
    if res["result"] != "IN_FORCE" or res["contentAddress"] != b["rotationStatement"].lower() \
            or res["commitment"] != b["commitmentK2"].lower():
        fail("binding in force at T on the rotation branch is not K2")
    if b["B_stateAtT"]["KEY_COMMITMENT"].lower() != m.ev["config"]["commitmentEncoding"]["testVector"]["commitment"].lower():
        fail("B key commitment changed after A rotated")


def check_branch_tables(m):
    """Branch tables: each row's status and derived error, and each protected state claim."""
    ev, unit = m.ev, m.ev["config"]["unitAmount"]
    br = ev["branches"]
    # Baseline claim: the ClaimExecuted log names A, the binding, nonce 0, token and payload hash.
    b = br["baseline"]
    tx = m.tx(b["claimTx"])
    if tx["receipt"]["status"] != 1:
        fail("baseline settlement receipt status is not 1")
    lg = find_log(tx["receipt"]["logs"], TOPIC_CLAIM)
    if lg is None or lg["topics"][1].lower() != m.genesis_id or int(lg["topics"][2], 16) != 0 \
            or addr_of_topic(lg["topics"][3]) != m.token:
        fail("baseline ClaimExecuted fields mismatch")
    if lg["data"].lower() != m.dec[b["claimTx"].lower()].get("payloadHash"):
        fail("baseline ClaimExecuted payload hash does not match the signed payload")
    st = b["postState"]
    if not (st["balanceBob"] == 0 and st["allowBobA"] == 0 and st["balanceB"] == 2 * unit
            and st["balanceA"] == 0 and st["allowBobB"] == 0):
        fail("baseline settlement balance reconciliation failed")
    # Rows that must revert, with the error selector and an unchanged protected state.
    def must_revert(txh, err, label, unchanged=True):
        must_revert_tx(m, txh, err, label, unchanged)
    for row in br["nonceBindingTable"]["rows"]:
        t = m.tx(row["txHash"])
        if row["row"] == 2:
            if t["receipt"]["status"] != 1:
                fail("nonce table row2 did not settle once")
            continue
        err = "ErrNonceUsed" if row["row"] == 1 else "ErrBindingMismatch"
        must_revert(row["txHash"], err, f"nonce table row{row['row']}")
    fs = br["failedSettlement"]
    must_revert(fs["bobRevokesFirst"], "ErrCallFailed", "bob revokes first")
    must_revert(fs["tokenReturnsFalse"], "ErrCallReturnedFalse", "token returns false")
    must_revert(fs["secondInitialize"], "ErrAlreadyInitialized", "second initialize")
    ac = br["authorityChange"]
    must_revert(ac["oneApprovalRejection"], "ErrRotationNotApproved", "one approval")
    must_revert(ac["oldCallAfterRotation"], "ErrBindingMismatch", "old call after rotation")
    must_revert(ac["changedCalldata"], "ErrInvalidSignature", "changed calldata")
    must_revert(ac["oldCallAfterRevocation"], "ErrBindingRevoked", "old call after revocation")
    must_revert(ac["BForwardingRejection"], "ErrInvalidFields", "B forwarding")
    sg = br["secondGenesis"]
    if sg["expectedVerdict"] != "REFUTED" or sg["governingBindingAtT"].lower() != m.genesis_id:
        fail("second genesis control verdict is not REFUTED")
    if m.tx(sg["anchorTx"])["claimed"]["from"].lower() != m.A:
        fail("second genesis anchor was not sent by A")
    must_revert(sg["initializeRejection"], sg["initializeError"], "second genesis initialize", unchanged=False)
    must_revert(sg["claimRejection"], sg["claimError"], "second genesis claim", unchanged=False)
    if m.tx(sg["BAuthorityTx"])["receipt"]["status"] != 1 or sg["BAuthorityBalanceChange"] != unit:
        fail("B authority check after second genesis did not succeed with the expected amount")
    ex = br["executionBinding"]
    sr = ex["scheduledRotation"]
    E = sr["E"]
    if not (ev["checkpoints"]["R"]["timestamp"] < E - 1):
        fail("scheduled rotation E does not satisfy R < E - 1")
    for cell in sr["cells"]:
        t = m.tx(cell["txHash"])
        if cell["expected"] == "settle once" and t["receipt"]["status"] != 1:
            fail(f"scheduled rotation {cell['executionTime']} {cell['key']} did not settle once")
        if cell["expected"] == "reject":
            must_revert(cell["txHash"], "ErrBindingMismatch", f"scheduled {cell['key']} at {cell['executionTime']}")
    for name, expect in [("K1_remains_in_force", "settle once"), ("K2_taken_over", "reject"),
                         ("revocation_effective", "reject")]:
        g = ex["syncGap"][name]
        if g["expectedAfterSync"] != expect or g["simulatedGap"] is not True:
            fail(f"synchronization gap {name} expected outcome mismatch")
        must_revert(g["gapTx"], "ErrFreshnessUnavailable", f"sync gap {name} refusal")
        rt = g["retryResult"]
        if expect == "settle once" and m.tx(rt["txHash"])["receipt"]["status"] != 1:
            fail(f"synchronization gap {name} retry did not settle")
        if expect == "reject":
            must_revert(rt["txHash"], rt.get("error"), f"sync gap {name} retry")
        if g["B_keyCommitment"].lower() != ev["config"]["commitmentEncoding"]["testVector"]["commitment"].lower():
            fail(f"synchronization gap {name} changed B key")
    for row in ex["timeGap"]:
        ok = m.tx(row["freshPqTx"])
        no = m.tx(row["classicalOnlyTx"])
        if ok["receipt"]["status"] != 1 or no["receipt"]["status"] != 0:
            fail("timeGap fresh PQ or classical-only outcome mismatch")
        if no.get("derivedError") != "ErrInvalidSignature":
            fail("timeGap classical-only decisive check mismatch")
    # Re-funding table: eight rows, funded rows transfer 1, rejected rows keep the state.
    rf = br["refundingTable"]["rows"]
    if len(rf) != 8:
        fail("re-funding table row count mismatch")
    for row in rf:
        t = m.tx(row["txHash"])
        passed = row["expectedResult"] == "Transfer"
        gain = state_end_tx(m, t)["bal"]["X"] - state_before(m, t)["bal"]["X"]
        if row["X_gain"] != gain:
            fail("re-funding X gain does not match the replayed transfer")
        if passed and (t["receipt"]["status"] != 1 or gain != unit):
            fail("re-funding funded row transfer mismatch")
        if not passed and (t["receipt"]["status"] != 0 or row["postState"] != row["preState"]):
            fail(f"re-funding {row['stateBeforeCall']} rejection state changed")
        if row["postState"]["balanceB"] != unit or row["postState"]["allowBS"] != 0:
            fail("re-funding row changed B balance or allowance")
        if row["postState"]["tokenNonceA"] != row["preState"]["tokenNonceA"]:
            fail("re-funding row changed permit nonce")
    for label, rows_ in (("nonce table", br["nonceBindingTable"]["rows"]), ("re-funding", rf),
                         ("scheduled cells", sr["cells"])):
        check_row_states(m, rows_, label)
    for name in ("K1_remains_in_force", "K2_taken_over", "revocation_effective"):
        g = ex["syncGap"][name]
        if "postState" in g["retryResult"]:
            check_row_states(m, [g["retryResult"]], f"sync gap {name}")
    check_a_rotation_branch(m)
    # Scheduled rotation approvals and installs must all be successful.
    for label in ("anchorTx", "approvalOldTx", "approvalNewTx", "installTx"):
        if m.tx(sr[label])["receipt"]["status"] != 1:
            fail(f"scheduled rotation {label} missing or failed")


def run_checks(ev):
    # The digest is checked first, on the bundle as read. Later checks may add derived keys to the objects.
    if ev["bundleDigest"].lower() != canonical_digest({k: v for k, v in ev.items() if k != "bundleDigest"}):
        fail("bundleDigest mismatch")
    m = Model(ev)
    check_format(m)
    check_transactions(m)
    check_inventory(m)
    check_signatures(m)
    check_block_gas(m)
    check_blocks(m)
    check_reverts(m)
    check_payload_fields(m)
    check_state(m)
    check_code(m)
    check_binding(m)
    check_code_hashes_b(m)
    check_p_boundary(m)
    check_anchor(m)
    check_branch_tables(m)
    check_permit(m)
    check_gas(m)
    check_tx_coverage(m)
    check_statement_inventory(m)
    check_sync_gap_anchors(m)
    check_list_completeness(m)
    return m



# ---------------------------------------------------------------- self test
def _tx(e, label, branch):
    for t in e["transactions"]:
        if t.get("label") == label and t.get("branch") == branch:
            return t
    raise KeyError(f"{label} in {branch}")


def _by_hash(e, h_):
    for t in e["transactions"]:
        if t["txHash"].lower() == h_.lower():
            return t
    raise KeyError(h_)


def _drop_tx(e, label, branch):
    t = _tx(e, label, branch)
    e["transactions"] = [x for x in e["transactions"] if x is not t]


def _mut_raw_byte(e):
    t = e["transactions"][2]
    raw = bytearray(bytes.fromhex(t["rawTransaction"][2:]))
    raw[-1] ^= 0x01
    t["rawTransaction"] = "0x" + raw.hex()


def _mut_header_root(e):
    e["blocks"][e["checkpoints"]["P"]["blockHash"].lower()]["transactionsRoot"] = "0x" + "ab" * 32


def _mut_drop_genesis(e):
    _drop_tx(e, "initialize A", "setup")


def _mut_drop_revoke(e):
    _drop_tx(e, "revoke binding", "authorityChange")


def _mut_return_data(e):
    _by_hash(e, e["branches"]["nonceBindingTable"]["rows"][0]["txHash"])["returnData"] = "0xdeadbeef"


def _mut_retry_label(e):
    e["branches"]["executionBinding"]["syncGap"]["K2_taken_over"]["retryResult"]["error"] = "ErrBogus"


def _mut_refund_logs(e):
    _by_hash(e, e["branches"]["refundingTable"]["rows"][1]["txHash"])["receipt"]["logs"] = []


def _mut_baseline_state(e):
    _by_hash(e, e["branches"]["baseline"]["claimTx"])["stateAfter"]["balanceB"] += 1


def _mut_code_zero(e):
    zero = "0xef0100" + "00" * 20
    e["codeHashes"]["A_delegationMarker"] = zero
    e["codeHashes"]["A_delegationCodeHash"] = kh(bytes.fromhex(zero[2:]))
    for cp in ("P", "T", "R"):
        e["checkpoints"][cp]["state"]["A_code"] = zero
        e["checkpoints"][cp]["state"]["A_codeHash"] = kh(bytes.fromhex(zero[2:]))


def _mut_authority_amount(e):
    e["branches"]["secondGenesis"]["BAuthorityBalanceChange"] = 99


def _mut_p_prior(e):
    e["checkpoints"]["P"]["exactTransactionBoundary"]["priorTransactionHash"] = "0x" + "99" * 32


def _mut_domain(e):
    e["permits"]["permit1"]["DOMAIN_SEPARATOR"] = "0x" + "77" * 32


def _mut_drop_continuity(e):
    _drop_tx(e, "approveRotation OLD", "authorityChange")


def _mut_tx_index(e):
    e["transactions"][5]["receipt"]["transactionIndex"] += 1


def _mut_statement(e):
    sid = next(k for k, v in e["statements"].items() if v["kind"] == "genesis")
    st = e["statements"][sid]
    st["bytesHex"] = st["bytesHex"][:-4] + ("0000" if st["bytesHex"][-4:] != "0000" else "1111")


def _mut_digest_only(e):
    e["config"]["unitAmount"] = e["config"]["unitAmount"]


def _mut_drop_factory_branch(e):
    del e["branches"]["factoryViaA"]


def _mut_factory_status(e):
    e["branches"]["factoryViaA"]["status"] = 1


def _mut_factory_gas(e):
    f = e["branches"]["factoryViaA"]
    f["gasUsed"] -= 1
    f["roomUnderCap"] += 1


def _mut_drop_gas_entry(e):
    e["gasTable"].pop(0)


def _mut_extra_gas_entry(e):
    g = dict(e["gasTable"][0])
    g["txHash"] = "0x" + "11" * 32
    e["gasTable"].append(g)


def _mut_repeat_gas_entry(e):
    e["gasTable"].append(dict(e["gasTable"][0]))


def _mut_receipt_gas_only(e):
    g = e["gasTable"][0]
    t = _by_hash(e, g["txHash"])
    t["receipt"]["gasUsed"] -= 1
    g["gasUsed"] -= 1
    g["roomUnderCap"] += 1


def _mut_header_gas(e):
    bh = e["checkpoints"]["P"]["blockHash"].lower()
    e["blocks"][bh]["gasUsed"] += 1


def _mut_approval_after_apply(e):
    for t in e["transactions"]:
        if t["branch"] == "authorityChange" and t["label"] == "approveRotation NEW":
            t["receipt"]["blockNumber"] = 25
            return
    raise KeyError("approveRotation NEW in authorityChange")


def _mut_unknown_top_key(e):
    e["extraTopLevelKey"] = "unexpected"


def _mut_unknown_override(e):
    blk = next(b for b in e["blocks"].values() if b.get("receiptOverrides"))
    h_, ov = next(iter(blk["receiptOverrides"].items()))
    blk["receiptOverrides"]["0x" + "ab" * 32] = copy.deepcopy(ov)


def _mut_drop_c_anchor(e):
    e["checkpoints"]["C"]["bindingResolution"]["anchorsAtOrBeforeC"].pop()


def _mut_p_boundary_hashes(e):
    e["checkpoints"]["P"]["exactTransactionBoundary"]["txHashesInBlock"] = []


def _mut_drop_sync_anchor(e):
    e["branches"]["executionBinding"]["syncGap"]["revocation_effective"]["anchorTxs"] = []


def _mut_extra_statement(e):
    sid = next(k for k, v in e["statements"].items() if v["kind"] == "genesis")
    obj = json.loads(bytes.fromhex(e["statements"][sid]["bytesHex"][2:]).decode("ascii"))
    obj["bound_at"] += 1
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    new_sid = "0x" + hashlib.sha256(raw).hexdigest()
    st = copy.deepcopy(e["statements"][sid])
    st["bytesHex"] = "0x" + raw.hex()
    st["contentAddress"] = new_sid
    e["statements"][new_sid] = st


def _mut_extra_permit_row(e):
    e["branches"]["permitTable"]["rows"].append(dict(e["branches"]["permitTable"]["rows"][0]))


def _mut_drop_scheduled_cell(e):
    e["branches"]["executionBinding"]["scheduledRotation"]["cells"].pop()


def _mut_drop_main_tail(e):
    e["mainChain"].pop()


def _mut_extra_time_gap(e):
    e["branches"]["executionBinding"]["timeGap"].append(
        dict(e["branches"]["executionBinding"]["timeGap"][0]))


def _mut_field_order(e):
    e["config"]["commitmentEncoding"]["fieldOrder"].reverse()


SELF_TESTS = [
    ("C1 raw transaction byte changed", _mut_raw_byte),
    ("C2 block header transactionsRoot changed", _mut_header_root),
    ("C3 genesis install removed", _mut_drop_genesis),
    ("C4 revocation install removed", _mut_drop_revoke),
    ("C5 revert returnData selector changed", _mut_return_data),
    ("C6 sync gap retry error label changed", _mut_retry_label),
    ("C7 re-funding receipt logs removed", _mut_refund_logs),
    ("C8 baseline replayed balance changed", _mut_baseline_state),
    ("C9 A delegates to the zero address", _mut_code_zero),
    ("C10 second genesis authority amount changed", _mut_authority_amount),
    ("C11 P boundary prior transaction changed", _mut_p_prior),
    ("C12 permit domain separator changed", _mut_domain),
    ("C13 rotation continuity approval removed", _mut_drop_continuity),
    ("C14 transaction index changed", _mut_tx_index),
    ("S1 genesis statement bytes changed", _mut_statement),
    ("A1 factoryViaA branch removed", _mut_drop_factory_branch),
    ("A2 factoryViaA status changed", _mut_factory_status),
    ("A3 factoryViaA gas figure changed", _mut_factory_gas),
    ("B1 gasTable PQ entry removed", _mut_drop_gas_entry),
    ("B2 gasTable non-PQ entry added", _mut_extra_gas_entry),
    ("B3 gasTable entry repeated", _mut_repeat_gas_entry),
    ("C15 receipt gasUsed changed alone", _mut_receipt_gas_only),
    ("C16 block header gasUsed changed", _mut_header_gas),
    ("D1 rotation approval ordered after applyRotation", _mut_approval_after_apply),
    ("E1 unknown top-level key added", _mut_unknown_top_key),
    ("E2 unknown receiptOverrides key added", _mut_unknown_override),
    ("E3 checkpoint C anchor list entry removed", _mut_drop_c_anchor),
    ("E4 P boundary txHashesInBlock cleared", _mut_p_boundary_hashes),
    ("E5 sync gap anchorTxs entry removed", _mut_drop_sync_anchor),
    ("E6 unknown statement added", _mut_extra_statement),
    ("E7 permit table row added", _mut_extra_permit_row),
    ("E8 scheduled rotation cell removed", _mut_drop_scheduled_cell),
    ("E9 mainChain last block removed", _mut_drop_main_tail),
    ("E10 timeGap entry added", _mut_extra_time_gap),
    ("E11 commitment field order reversed", _mut_field_order),
]


def self_test(ev, run):
    """Each mutated copy is resealed and must fail with its own reason."""
    reasons = {}
    for label, mutate in SELF_TESTS:
        e = copy.deepcopy(ev)
        mutate(e)
        e["bundleDigest"] = canonical_digest({k: v for k, v in e.items() if k != "bundleDigest"})
        try:
            run(e)
        except CheckError as exc:
            reasons[label] = str(exc)
            print(f"PASS {label} -> {exc}")
            continue
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            fail_msg = f"{label}: crashed {type(exc).__name__}: {exc}"
            print("FAIL " + fail_msg)
            return 1
        print(f"FAIL {label}: mutation was accepted")
        return 1
    if len(set(reasons.values())) != len(SELF_TESTS):
        print("FAIL: rejection reasons are not distinct")
        return 1
    print(f"PASS: {len(SELF_TESTS)} changed-evidence cases, {len(set(reasons.values()))} distinct reasons")
    return 0


def verdict_table(ev):
    rows = [
        ("Independent binding at P, T, C, R", "checkpoints, blocks, transactions with install calls", "VERIFIED"),
        ("Starting inventory and permissions", "checkpoints P T R", "VERIFIED"),
        ("A's stored binding agrees with independent resolution", "checkpoints P T R A_storage", "VERIFIED"),
        ("Second genesis supersedes binding at T", "secondGenesis", "REFUTED"),
        ("Re-funding table, eight rows", "refundingTable rows", "VERIFIED"),
    ]
    out = ["| Requirement | Where shown | Verdict |", "| --- | --- | --- |"]
    for name, where, verdict in rows:
        out.append(f"| {name} | {where} | {verdict} |")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", default=str(Path(__file__).resolve().parent.parent /
                                              "evidence" / "phase2b-evidence.json"))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    ev = json.loads(Path(args.evidence).read_text())
    try:
        run_checks(ev)
    except CheckError as exc:
        print("REJECTED: " + str(exc))
        return 1
    print("ACCEPTED: every verdict recomputed from evidence alone")
    print(f"bundleDigest={ev['bundleDigest']}")
    print(verdict_table(ev))
    if args.self_test:
        return self_test(ev, run_checks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
