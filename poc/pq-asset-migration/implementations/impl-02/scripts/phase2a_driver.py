#!/usr/bin/env python3
"""Phase 2a baseline flow and controls for impl-02.

Uses only the Python standard library, openssl and cast. Every cast invocation
runs through the wrapper command in CAP when it is set, and directly
otherwise. Anvil's well-known public test keys are read
from the node's own startup output, so no private key is stored in this file.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CAP = os.environ.get("CAP")
BIN = os.path.expanduser("~/.foundry/bin")
CAST = f"{BIN}/cast"
ANVIL = f"{BIN}/anvil"
ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out"

GAS_LIMIT = 16777216
UNIT = 100 * 10**18
ALGORITHM = "SLH-DSA-SHA2-192s"
COMMIT_PREFIX = ALGORITHM.encode() + b"\x00"
OP_EXECUTE = 1
VERSION = 1

ERROR_NAMES = [
    "ErrNotSelf", "ErrAlreadyInitialized", "ErrInvalidStatement", "ErrInvalidBindingId",
    "ErrInvalidKeyCommitment", "ErrInvalidAlgorithm", "ErrInvalidSignature", "ErrInvalidFields",
    "ErrBindingRevoked", "ErrBindingMismatch", "ErrNonceUsed", "ErrExpired", "ErrCallFailed",
    "ErrCallReturnedFalse", "ErrRotationInvalidRole", "ErrRotationNotApproved",
    "ErrRotationPredecessorMismatch", "ErrRotationActivationMismatch", "ErrRotationPending",
    "ErrRevocationTargetMismatch", "ErrPqKeyLength", "ErrStatementFields", "ErrStatementHex",
    "ErrInsufficientBalance", "ErrInsufficientAllowance", "ErrPermitExpired", "ErrPermitSignature",
    "ErrWrongCodeHash", "ErrWrongKeyCommitment", "ErrTransferFailed",
    "ErrStatementAccount", "ErrRotationIndexMismatch", "ErrWrongPod",
    "ErrWrongVerifier", "ErrWrongBinding",
]
ERR_SELECTOR = {}

# secp256k1 for EIP-7702 authorization signing (raw ECDSA, no hashing)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def cap(cmd):
    return ([CAP] if CAP else []) + cmd


def run(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, capture_output=True, text=True, **kw)


def cast(args, check=True):
    return run(cap([CAST] + args), check=check)


def rpc(method, *args):
    out = cast(["rpc", "--rpc-url", RPC, method] + [str(a) for a in args])
    return json.loads(out.stdout.strip())


def keccak_hex(data: bytes) -> str:
    return cast(["keccak", "0x" + data.hex()]).stdout.strip()


def keccak_int(data: bytes) -> int:
    return int(keccak_hex(data), 16)


def abi_word(v):
    return "%064x" % v


def addr_word(addr):
    return abi_word(int(addr, 16))


def bytes32_word(b32):
    return b32.hex()


def encode_payload(account, binding_id, target, value, call_data, nonce, expiry):
    """abi.encode of the 10 fixed payload fields (operation, version first)."""
    off = 10 * 32
    head = [
        abi_word(OP_EXECUTE),
        abi_word(VERSION),
        abi_word(CHAIN_ID),
        addr_word(account),
        bytes32_word(binding_id),
        addr_word(target),
        abi_word(value),
        abi_word(off),
        abi_word(nonce),
        abi_word(expiry),
    ]
    if isinstance(call_data, str):
        call_data = bytes.fromhex(call_data.removeprefix("0x"))
    n = len(call_data)
    pad = (-n) % 32
    tail = abi_word(n) + call_data.hex() + "00" * pad
    return "0x" + "".join(head) + tail


def encode_call(signature, args):
    """ABI-encode a call from its canonical signature and python args, no cast arg parsing."""
    name, types_str = signature.split("(", 1)
    types = types_str.rstrip(")").split(",") if types_str.rstrip(")") else []
    assert len(types) == len(args), (signature, args)
    selector = keccak_hex((name + "(" + ",".join(types) + ")").encode())[:10]
    head = []
    tail = b""
    offset = 32 * len(types)
    for t, a in zip(types, args):
        if t == "bytes":
            data = bytes.fromhex(a[2:] if isinstance(a, str) and a.startswith("0x") else a)
            head.append(abi_word(offset))
            tail += len(data).to_bytes(32, "big") + data + bytes((-len(data)) % 32)
            offset += 32 + len(data) + (-len(data)) % 32
        elif t == "string":
            data = a.encode()
            head.append(abi_word(offset))
            tail += len(data).to_bytes(32, "big") + data + bytes((-len(data)) % 32)
            offset += 32 + len(data) + (-len(data)) % 32
        elif t == "address":
            head.append(addr_word(a))
        elif t == "bytes32":
            v = a[2:] if isinstance(a, str) and a.startswith("0x") else a
            assert len(v) == 64
            head.append(v.lower())
        else:
            if isinstance(a, int):
                v = a
            elif a.startswith("0x"):
                v = int(a, 16)
            else:
                try:
                    v = int(a, 10)
                except ValueError:
                    v = int(a, 16)
            head.append(abi_word(v))
    return "0x" + selector[2:] + "".join(head) + tail.hex()


def jcs(obj):
    """RFC 8785 canonical form for our ASCII-only objects with integer fields."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def statement_genesis(bound_at, pq_pub, classical):
    return jcs({
        "algorithm": ALGORITHM,
        "bound_at": int(bound_at),
        "pq_pubkey": pq_pub.hex(),
        "profile": "pq_key_binding.v2",
        "schema": "impl02.pq_key_binding.v2",
        "secp256k1_pubkey": "0x" + classical[2:].lower(),
    })


def statement_rotation(activated_at, bound_at, pq_pub, predecessor, classical, idx=1):
    return jcs({
        "activated_at": int(activated_at),
        "algorithm": ALGORITHM,
        "bound_at": int(bound_at),
        "pq_pubkey": pq_pub.hex(),
        "predecessor_content_address": predecessor.hex(),
        "profile": "pq_key_binding.v2",
        "rotation_index": int(idx),
        "schema": "impl02.pq_key_binding.v2",
        "secp256k1_pubkey": "0x" + classical[2:].lower(),
    })


def statement_revocation(target, classical):
    return jcs({
        "profile": "pq_key_binding.v2",
        "revokes_content_address": target.hex(),
        "schema": "impl02.revoke.v2",
        "secp256k1_pubkey": "0x" + classical[2:].lower(),
    })


def commitment(pq_pub):
    return hashlib.sha256(COMMIT_PREFIX + pq_pub).digest()


def statement_id(st):
    return hashlib.sha256(st).digest()


# ---- secp256k1 point math and raw ECDSA for EIP-7702 ----

def ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def ec_mul(k, p):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, p)
        p = ec_add(p, p)
        k >>= 1
    return r


def ecdsa_address(priv_hex):
    q = ec_mul(int(priv_hex, 16), G)
    b = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return "0x" + ("%064x" % keccak_int(b))[-40:]


def ecdsa_sign_raw(d, h):
    k = int.from_bytes(os.urandom(32), "big") % N or 1
    rpt = ec_mul(k, G)
    r = rpt[0] % N
    s = (pow(k, -1, N) * (h + r * d)) % N
    if s > N // 2:
        s = N - s
        parity = 1 - rpt[1] % 2
    else:
        parity = rpt[1] % 2
    return r, s, parity


def rlp_int(n):
    if n == 0:
        return b"\x80"
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if n < 0x80:
        return bytes([n])
    return (bytes([0x80 + len(b)]) + b) if len(b) <= 55 else b"\xb8" + bytes([len(b)]) + b


def rlp_bytes(b):
    return (bytes([0x80 + len(b)]) + b) if len(b) <= 55 else b"\xb8" + bytes([len(b)]) + b


def rlp_list(items):
    p = b"".join(items)
    return ((bytes([0xc0 + len(p)]) if len(p) <= 55 else b"\xf8" + bytes([len(p)])) + p)


def sign_authorization(priv_hex, delegate_addr, nonce, chain_id):
    delegate = bytes.fromhex(delegate_addr[2:])
    inner = rlp_list([rlp_int(chain_id), rlp_bytes(delegate), rlp_int(nonce)])
    h = keccak_int(b"\x05" + inner)
    r, s, v = ecdsa_sign_raw(int(priv_hex, 16), h)
    return "0x" + rlp_list([rlp_int(chain_id), rlp_bytes(delegate), rlp_int(nonce), rlp_int(v), rlp_int(r), rlp_int(s)]).hex()


# ---- openssl SLH-DSA helpers ----

class PqKeys:
    def __init__(self, work_dir):
        self.dir = Path(work_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.keys = {}
        self.pub = {}
        self.sig_cache = {}

    def generate(self, name):
        sk = self.dir / f"{name}.pem"
        pub_pem = self.dir / f"{name}.pub.pem"
        if not sk.exists():
            run(["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-192s", "-out", str(sk)])
            run(["openssl", "pkey", "-in", str(sk), "-pubout", "-out", str(pub_pem)])
        der = subprocess.run(["openssl", "pkey", "-in", str(sk), "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        assert len(der) == 66
        self.keys[name] = sk
        self.pub[name] = der[-48:]

    def pub_hex(self, name):
        return "0x" + self.pub[name].hex()

    def sign(self, name, digest: bytes) -> str:
        key = (name, digest.hex())
        if key in self.sig_cache:
            return self.sig_cache[key]
        assert len(digest) == 32
        mp = self.dir / "digest.bin"
        sp = self.dir / "digest.sig"
        mp.write_bytes(digest)
        run(["openssl", "pkeyutl", "-sign", "-inkey", str(self.keys[name]),
             "-rawin", "-in", str(mp), "-out", str(sp)])
        sig = sp.read_bytes()
        assert len(sig) == 16224
        out = "0x" + sig.hex()
        self.sig_cache[key] = out
        return out


# ---- chain driver ----

class Chain:
    def __init__(self, port, pq, evidence):
        self.port = port
        self.pq = pq
        self.evidence = evidence
        self.proc = None
        self.log_path = None
        self.keys = []
        self.addrs = []
        self.txs = []
        self.checkpoints = {}
        self.latest_ts = 0
        self.contracts = {}
        self.signed_checks = []
        self.start()

    def start(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log_path = tempfile.mktemp(prefix="anvil-p2a-", suffix=".log", dir="/tmp/opencode")
        self.log_file = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            cap([ANVIL, "--hardfork", "osaka", "--gas-limit", str(GAS_LIMIT),
                 "--port", str(self.port)]),
            stdout=self.log_file, stderr=subprocess.STDOUT, text=True,
        )
        global RPC, CHAIN_ID
        RPC = f"http://127.0.0.1:{self.port}"
        deadline = time.time() + 30
        text = ""
        while time.time() < deadline:
            text = Path(self.log_path).read_text()
            if "Listening on" in text:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("anvil did not start: " + text[-1000:])
        keys = re.findall(r"\((\d+)\) (0x[0-9a-f]{64})", text)
        self.keys = [k for _, k in keys[:10]]
        self.addrs = [ecdsa_address(k) for k in self.keys]
        assert len(self.keys) == 10
        CHAIN_ID = int(rpc("eth_chainId"), 16)
        self.latest_ts = int(rpc("eth_getBlockByNumber", "latest", "false")["timestamp"], 16)
        self.txs = []
        self.signed_checks = []

    def snap(self):
        return int(rpc("evm_snapshot"), 16)

    def revert(self, sid):
        ok = rpc("evm_revert", sid)
        if not ok:
            raise AssertionError("evm_revert failed")
        self.latest_ts = self.now()

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
        if self.log_file:
            self.log_file.close()

    def set_time(self, ts):
        if ts <= self.latest_ts:
            ts = self.latest_ts + 1
        rpc("anvil_setNextBlockTimestamp", ts)
        self.latest_ts = ts
        return ts

    def now(self):
        return int(rpc("eth_getBlockByNumber", "latest", "false")["timestamp"], 16)

    def block_info(self):
        b = rpc("eth_getBlockByNumber", "latest", "false")
        return {
            "chainId": CHAIN_ID,
            "blockNumber": int(b["number"], 16),
            "blockHash": b["hash"],
            "timestamp": int(b["timestamp"], 16),
        }

    def send(self, label, priv, to, signature=None, args=(), value=0, auth=None,
             gas=GAS_LIMIT, expect_ok=True, expect_error=None, has_pq_sig=False):
        from_addr = ecdsa_address(priv)
        calldata = ""
        if signature:
            calldata = encode_call(signature, args).removeprefix("0x")
        cmd = [CAST, "send", "--rpc-url", RPC, "--private-key", priv,
               "--gas-limit", str(gas)]
        if auth:
            cmd += ["--auth", auth]
        if value:
            cmd += ["--value", str(value)]
        cmd += [to, "0x" + calldata] if signature else [to]
        sel = ERR_SELECTOR.get(expect_error) if expect_error else None
        # Simulation first for exact custom error checks.
        if expect_error:
            sim_cmd = [CAST, "call", "--rpc-url", RPC, "--from", from_addr, to,
                       "0x" + calldata] if signature else [CAST, "call", "--rpc-url", RPC,
                       "--from", from_addr, to]
            sim = run(cap(sim_cmd), check=False)
            combined = sim.stdout + sim.stderr
            if expect_error not in combined and (sel is None or sel not in combined):
                raise AssertionError(f"{label}: expected {expect_error}/{sel} in simulation, got: {combined.strip()[-400:]}")
        res = run(cap(cmd), check=False)
        text = res.stdout + res.stderr
        if expect_ok:
            if res.returncode != 0 or "status               1 (success)" not in text:
                sim2 = run(cap([CAST, "call", "--rpc-url", RPC, "--from", from_addr,
                                to, "0x" + calldata]), check=False) if signature else None
                mg = re.search(r"gasUsed\s+(\d+)", text)
                mt = re.search(r"transactionHash\s+(0x[0-9a-f]{64})", text)
                raise AssertionError(f"{label}: expected success, tx={mt.group(1) if mt else '?'}, gasUsed={mg.group(1) if mg else '?'}, sim={sim2.stdout.strip() if sim2 else ''}, got: {text.strip()[-200:]}")
        else:
            if expect_error and expect_error not in text and (sel is None or sel not in text):
                raise AssertionError(f"{label}: expected {expect_error}/{sel}, got: {text.strip()[-800:]}")
        m_gas = re.search(r"gasUsed\s+(\d+)", text)
        m_tx = re.search(r"transactionHash\s+(0x[0-9a-f]{64})", text)
        m_status = re.search(r"status\s+(\d) \(([^)]+)\)", text)
        rec = {
            "label": label,
            "from": from_addr,
            "to": to,
            "gasUsed": int(m_gas.group(1)) if m_gas else None,
            "status": int(m_status.group(1)) if m_status else None,
            "txHash": m_tx.group(1) if m_tx else None,
            "expectedError": expect_error,
            "hasPqSignature": has_pq_sig,
            "block": self.block_info() if m_tx else None,
        }
        self.txs.append(rec)
        if has_pq_sig and rec["gasUsed"] is not None:
            self.signed_checks.append(rec)
        return rec

    def deploy(self, label, priv, name, args=()):
        art = {"verifier": ("SlhDsaSha2_192s", "SlhDsaSha2_192sVerifier"),
               "SlhDsaSha2_192sVerifier": ("SlhDsaSha2_192s", "SlhDsaSha2_192sVerifier"),
               "MockPod": ("MockContracts", "MockPod"),
               "MockFalseToken": ("MockContracts", "MockFalseToken")}.get(name, (name, name))
        obj = json.loads((OUT / f"{art[0]}.sol" / f"{art[1]}.json").read_text())["bytecode"]["object"]
        data = obj + "".join(args)
        cmd = [CAST, "send", "--rpc-url", RPC, "--private-key", priv,
               "--gas-limit", str(GAS_LIMIT), "--create", data]
        res = run(cap(cmd))
        text = res.stdout + res.stderr
        m = re.search(r"contractAddress\s+(0x[0-9a-fA-F]{40})", text)
        if not m or "status               1 (success)" not in text:
            raise AssertionError(f"deploy {name}: {text[-800:]}")
        self.contracts[label] = m.group(1)
        self.txs.append({"label": "deploy " + name, "gasUsed": int(re.search(r"gasUsed\s+(\d+)", text).group(1)),
                         "status": 1, "txHash": re.search(r"transactionHash\s+(0x[0-9a-f]{64})", text).group(1),
                         "block": self.block_info()})
        return m.group(1)

    def call(self, to, signature, *args):
        out = cast(["call", "--rpc-url", RPC, to, encode_call(signature, args)], check=False)
        text = out.stdout.strip()
        if out.returncode != 0:
            return "REVERT:" + text
        return text


def snapshot(chain, label):
    c = chain.contracts
    state = {
        "block": chain.block_info(),
        "A_code": rpc("eth_getCode", c["A"], "latest"),
        "A_binding": chain.call(c["A"], "activeBindingId()"),
        "A_commitment": chain.call(c["A"], "keyCommitment()"),
        "A_revoked": chain.call(c["A"], "isRevoked()"),
        "B_codehash": rpc("eth_getCode", c["B"], "latest") if "B" in c else None,
        "B_commitment": chain.call(c["B"], "KEY_COMMITMENT()") if "B" in c else None,
        "B_binding": chain.call(c["B"], "BINDING_ID()") if "B" in c else None,
        "balances": {
            "A": int(chain.call(c["token"], "balanceOf(address)", addr_word(chain.addrs[0])), 16),
            "B": int(chain.call(c["token"], "balanceOf(address)", addr_word(c["B"])), 16) if "B" in c else None,
            "Bob": int(chain.call(c["token"], "balanceOf(address)", addr_word(chain.addrs[1])), 16),
        },
        "allowance": {
            "Bob_A": int(chain.call(c["token"], "allowance(address,address)", addr_word(chain.addrs[1]), addr_word(c["A"])), 16),
            "Bob_B": int(chain.call(c["token"], "allowance(address,address)", addr_word(chain.addrs[1]), addr_word(c["B"])), 16) if "B" in c else None,
        },
        "A_nonce": int(rpc("eth_getTransactionCount", c["A"], "latest"), 16),
        "B_nonce": int(rpc("eth_getTransactionCount", c["B"], "latest"), 16) if "B" in c else None,
    }
    chain.checkpoints[label] = state
    return state


def protected_state(chain):
    c = chain.contracts
    bid = chain.call(c["A"], "activeBindingId()")
    if bid.startswith("REVERT"):
        bid = "0x" + "00" * 32
    return {
        "balanceA": chain.call(c["token"], "balanceOf(address)", addr_word(c["A"])),
        "balanceB": chain.call(c["token"], "balanceOf(address)", addr_word(c["B"])) if "B" in c else None,
        "balanceBob": chain.call(c["token"], "balanceOf(address)", addr_word(chain.addrs[1])),
        "allowBobA": chain.call(c["token"], "allowance(address,address)", addr_word(chain.addrs[1]), addr_word(c["A"])),
        "allowBobB": chain.call(c["token"], "allowance(address,address)", addr_word(chain.addrs[1]), addr_word(c["B"])) if "B" in c else None,
        "A_used0": chain.call(c["A"], "usedNonce(bytes32,uint256)", bid[2:], abi_word(0)),
        "A_used1": chain.call(c["A"], "usedNonce(bytes32,uint256)", bid[2:], abi_word(1)),
        "B_used0": chain.call(c["B"], "usedNonce(uint256)", abi_word(0)) if "B" in c else None,
        "A_bound": chain.call(c["A"], "activeBindingId()"),
        "A_commit": chain.call(c["A"], "keyCommitment()"),
    }


def check_reject(chain, label, action, expect_error):
    before = protected_state(chain)
    rec = action()
    after = protected_state(chain)
    if before != after:
        raise AssertionError(f"{label}: protected state changed: {before} -> {after}")
    rec["label"] = label
    rec["expectedError"] = expect_error
    rec["protectedStateUnchanged"] = True
    return rec


def event_topics(chain, txhash):
    out = cast(["receipt", "--rpc-url", RPC, "--json", txhash]).stdout.strip()
    return json.loads(out).get("logs", [])


def find_topic(logs, sig):
    topic = "0x" + keccak_hex(sig.encode()).removeprefix("0x").lower()
    for log in logs:
        if log.get("topics") and log["topics"][0].lower() == topic:
            return log
    raise AssertionError("event not found: " + sig)


def verify_events(chain, txhash, sig, expected_values):
    log = find_topic(event_topics(chain, txhash), sig)
    topics = [t.lower() for t in log["topics"]]
    for val in expected_values:
        v = val.lower().removeprefix("0x")
        if len(v) == 40:
            ok = any(t.removeprefix("0x").lower()[-40:] == v for t in topics)
        else:
            ok = any(t.removeprefix("0x").lower() == v for t in topics)
        if not ok:
            raise AssertionError(f"event {sig} missing topic {val}, topics={topics}")
    return log


def transfer_from_calldata(from_addr, to_addr, value):
    return encode_call("transferFrom(address,address,uint256)", (from_addr, to_addr, value))


def base_context(chain, pq):
    """Deploy everything, anchor genesis, delegate, initialize, create B, migrate."""
    c = chain.contracts
    A, Bob, S, Fixture, Relayer = chain.addrs[:5]
    A_key, Bob_key, S_key, Fix_key, Rel_key = chain.keys[:5]
    chain.set_time(chain.now() + 2)
    base_ts = chain.now()

    chain.deploy("token", A_key, "TestToken", (abi_word(3 * UNIT),))
    chain.deploy("anchor", A_key, "Anchor")
    chain.deploy("verifier", A_key, "SlhDsaSha2_192sVerifier")
    chain.deploy("walletImpl", A_key, "WalletA", (addr_word(c["verifier"]),))
    chain.deploy("factory", A_key, "PodFactory", (addr_word(c["verifier"]),))
    chain.deploy("migration", A_key, "Migration", (addr_word(c["factory"]), addr_word(c["verifier"])))
    c["A"] = A
    c["Bob"] = Bob
    c["S"] = S
    c["Fixture"] = Fixture
    c["Relayer"] = Relayer

    chain.send("fund Bob", A_key, c["token"], "transfer(address,uint256)",
               (addr_word(Bob), abi_word(UNIT)))
    chain.send("fund Fixture", A_key, c["token"], "transfer(address,uint256)",
               (addr_word(Fixture), abi_word(UNIT)))
    chain.send("Bob approves A", Bob_key, c["token"], "approve(address,uint256)",
               (addr_word(A), abi_word(UNIT)))
    chain.send("A approves Migration", A_key, c["token"], "approve(address,uint256)",
               (addr_word(c["migration"]), abi_word(UNIT)))

    pq.generate("K1")
    genesis = statement_genesis(base_ts + 3, pq.pub["K1"], A)
    bid = statement_id(genesis)
    com1 = commitment(pq.pub["K1"])
    sig_gen = pq.sign("K1", bid)

    chain.set_time(base_ts + 4)
    anchor = chain.send("anchor genesis from A", A_key, c["anchor"], "anchor(bytes32)",
                        (bytes32_word(bid),))
    verify_events(chain, anchor["txHash"], "Anchored(bytes32,address)", [bid.hex(), A[2:].lower()])

    # EIP-7702 authorization: sent by A, so auth nonce = current A nonce + 1.
    anonce = int(rpc("eth_getTransactionCount", A, "latest"), 16) + 1
    auth = sign_authorization(A_key, c["walletImpl"], anonce, CHAIN_ID)
    chain.send("delegate A", A_key, A, "isRevoked()", (), auth=auth)
    code = rpc("eth_getCode", A, "latest")
    assert code.lower() == "0xef0100" + c["walletImpl"][2:].lower(), code

    chain.set_time(base_ts + 5)
    init = chain.send("initialize A", A_key, A,
                      "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
                      ("0x" + genesis.hex(), bytes32_word(bid), bytes32_word(com1),
                       ALGORITHM, pq.pub_hex("K1"), sig_gen), has_pq_sig=True)
    verify_events(chain, init["txHash"], "BindingInitialized(bytes32,bytes32)", [bid.hex()])

    # Task item 8: try calling the factory through A's delegated code with a K1-signed
    # execute payload. Record the real gasUsed (expected to exceed the 16,777,216 cap).
    chain.set_time(base_ts + 8)
    fac_call = encode_call("createPod(bytes32,bytes32)", (bytes32_word(bid), bytes32_word(com1)))
    p_fac = encode_payload(A, bid, c["factory"], 0, fac_call, 0, base_ts + 50)
    d_fac = keccak_int(bytes.fromhex(p_fac[2:])).to_bytes(32, "big")
    s_fac = pq.sign("K1", d_fac)
    probe = chain.send("factory through A probe", Rel_key, A, "execute(bytes,bytes,bytes)",
                       (p_fac, pq.pub_hex("K1"), s_fac), expect_ok=False, expect_error=None, has_pq_sig=True)
    factory_via_a_gas = probe["gasUsed"]

    chain.set_time(base_ts + 10)
    pod = chain.send("factory createPod", A_key, c["factory"], "createPod(bytes32,bytes32)",
                     (bytes32_word(bid), bytes32_word(com1)))
    log = find_topic(event_topics(chain, pod["txHash"]), "PodCreated(address,address,bytes32,bytes32)")
    c["B"] = "0x" + log["topics"][2][-40:]
    verify_events(chain, pod["txHash"], "PodCreated(address,address,bytes32,bytes32)",
                  [A[2:].lower(), c["B"][2:].lower(), bid.hex()])
    snapshot(chain, "P")

    code_b = rpc("eth_getCode", c["B"], "latest")
    codehash = keccak_hex(bytes.fromhex(code_b[2:]))
    chain.set_time(base_ts + 20)
    mig = chain.send("migrate 100 to B", A_key, c["migration"],
                     "migrate(address,address,bytes32,bytes32,uint256)",
                     (addr_word(c["token"]), addr_word(c["B"]),
                      bytes32_word(bid), bytes32_word(com1), abi_word(UNIT)))
    verify_events(chain, mig["txHash"], "Migrated(address,address,address,uint256,bytes32,bytes32)",
                  [A[2:].lower(), c["B"][2:].lower()])
    T = snapshot(chain, "T")
    if not (T["balances"]["A"] == 0 and T["balances"]["B"] == UNIT and T["balances"]["Bob"] == UNIT):
        raise AssertionError("bad T balances: " + json.dumps(T["balances"]))
    assert T["allowance"]["Bob_A"] == UNIT and T["allowance"]["Bob_B"] == 0

    C_eff = base_ts + 100
    R_ts = chain.set_time(base_ts + 200)
    rpc("anvil_mine") # make R an actual block at R_ts
    R = snapshot(chain, "R")
    ctx = {
        "genesis": genesis.hex(), "bindingId": bid.hex(), "commit1": com1.hex(),
        "sigGenesis": sig_gen, "baseTs": base_ts, "C": C_eff, "R_ts": R_ts,
        "codehashB": codehash, "factoryViaAGas": factory_via_a_gas,
        "P": chain.checkpoints["P"], "T": T, "R": R,
        "anchorTx": anchor["txHash"], "initTx": init["txHash"], "podTx": pod["txHash"],
    }
    return ctx


def claim_payload(chain, ctx, account, binding_id, nonce, expiry, value=0,
                  target=None, call_data=None, key="K1"):
    c = chain.contracts
    if target is None:
        target = c["token"]
    if call_data is None:
        call_data = transfer_from_calldata(chain.addrs[1], c["B"], UNIT)
    payload = encode_payload(account, bytes.fromhex(binding_id), target, value, call_data, nonce, expiry)
    digest = keccak_int(bytes.fromhex(payload[2:])).to_bytes(32, "big")
    sig = chain.pq.sign(key, digest)
    return payload, digest.hex(), sig


def do_claim(chain, ctx, nonce=0, expiry=None, key="K1", binding_id=None,
             account=None, payload=None, sig=None, label="claim 100 from Bob", expect_ok=True,
             expect_error=None):
    c = chain.contracts
    if payload is None:
        payload, dg, sig = claim_payload(chain, ctx, account or c["A"],
                                         binding_id or ctx["bindingId"], nonce,
                                         expiry or ctx["R_ts"] + 1000, key=key)
    return chain.send(label, chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
                      (payload, chain.pq.pub_hex(key), sig),
                      expect_ok=expect_ok, expect_error=expect_error, has_pq_sig=True)


def run_scenarios(chain):
    c = chain.contracts
    A, Bob, S, Fixture, Relayer = chain.addrs[:5]
    A_key, Bob_key, S_key, Fix_key, Rel_key = chain.keys[:5]
    pq = chain.pq
    results = []

    ctx = base_context(chain, pq)
    results.append({"scenario": "baseline setup", "C": ctx["C"], "P": ctx["P"], "T": ctx["T"],
                    "R": ctx["R"], "factoryViaAGas": ctx["factoryViaAGas"]})
    base_snap = chain.snap()

    def restore_R():
        chain.revert(base_snap)

    # ---- baseline settlement ----
    claim = do_claim(chain, ctx, label="baseline execute 100 from Bob into B")
    verify_events(chain, claim["txHash"], "ClaimExecuted(bytes32,uint256,address,bytes32)",
                  [ctx["bindingId"], "0" * 64, c["token"][2:].lower()])
    st = protected_state(chain)
    if not (int(st["balanceBob"], 16) == 0 and int(st["allowBobA"], 16) == 0
            and int(st["balanceB"], 16) == 2 * UNIT and int(st["balanceA"], 16) == 0
            and int(st["allowBobB"], 16) == 0):
        raise AssertionError("bad settlement state: " + json.dumps(st))
    results.append({"scenario": "baseline settlement", "gasUsed": claim["gasUsed"],
                    "room": GAS_LIMIT - claim["gasUsed"], "post": st})
    settle_snap = chain.snap()

    # Restore Bob from Fixture (separate account) for the three-row table.
    chain.send("restore Bob from Fixture", Fix_key, c["token"], "transfer(address,uint256)",
               (addr_word(Bob), abi_word(UNIT)))
    chain.send("Bob re-approves A", Bob_key, c["token"], "approve(address,uint256)",
               (addr_word(c["A"]), abi_word(UNIT)))
    restored_snap = chain.snap()

    # Row 1: original claim byte for byte -> ErrNonceUsed
    p0, d0, s0 = claim_payload(chain, ctx, c["A"], ctx["bindingId"], 0, ctx["R_ts"] + 1000)
    r1 = check_reject(chain, "row1 original claim", lambda: chain.send(
        "row1 original claim", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p0, pq.pub_hex("K1"), s0), expect_ok=False, expect_error="ErrNonceUsed", has_pq_sig=True),
        "ErrNonceUsed")
    results.append({"scenario": "nonce table row1", "gasUsed": r1["gasUsed"], "error": r1["expectedError"]})

    # Row 2: active binding, next nonce -> settle once
    chain.revert(restored_snap)
    restored_snap = chain.snap()
    r2 = do_claim(chain, ctx, nonce=1, label="row2 next nonce")
    assert int(chain.call(c["token"], "balanceOf(address)", addr_word(Bob)), 16) == 0
    assert int(chain.call(c["token"], "balanceOf(address)", addr_word(c["B"])), 16) == 3 * UNIT
    results.append({"scenario": "nonce table row2", "gasUsed": r2["gasUsed"], "room": GAS_LIMIT - r2["gasUsed"]})

    # Row 3: different well-formed binding id, next nonce -> ErrBindingMismatch
    chain.revert(restored_snap)
    other_bid = hashlib.sha256(b"different-binding").hexdigest()
    p3, d3, s3 = claim_payload(chain, ctx, c["A"], other_bid, 1, ctx["R_ts"] + 1000)
    r3 = check_reject(chain, "row3 different binding", lambda: chain.send(
        "row3 different binding", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p3, pq.pub_hex("K1"), s3), expect_ok=False, expect_error="ErrBindingMismatch", has_pq_sig=True),
        "ErrBindingMismatch")
    results.append({"scenario": "nonce table row3", "gasUsed": r3["gasUsed"], "error": r3["expectedError"]})

    # ---- controls from R ----
    p, d, s = claim_payload(chain, ctx, c["A"], ctx["bindingId"], 0, ctx["R_ts"] + 1000)
    changed = transfer_from_calldata(Bob, c["B"], UNIT - 1)
    p_changed = encode_payload(c["A"], bytes.fromhex(ctx["bindingId"]), c["token"], 0,
                               changed, 0, ctx["R_ts"] + 1000)
    chain.revert(base_snap)
    base_snap = chain.snap()
    r = check_reject(chain, "changed calldata", lambda: chain.send(
        "changed calldata", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p_changed, pq.pub_hex("K1"), s), expect_ok=False, expect_error="ErrInvalidSignature", has_pq_sig=True),
        "ErrInvalidSignature")
    results.append({"scenario": "changed calldata", "gasUsed": r["gasUsed"], "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    r = check_reject(chain, "missing signature", lambda: chain.send(
        "missing signature", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p, pq.pub_hex("K1"), "0x"), expect_ok=False, expect_error="ErrInvalidSignature", has_pq_sig=True),
        "ErrInvalidSignature")
    results.append({"scenario": "missing signature", "gasUsed": r["gasUsed"], "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    p_exp, _, s_exp = claim_payload(chain, ctx, c["A"], ctx["bindingId"], 0, ctx["R_ts"] - 1)
    chain.set_time(ctx["R_ts"] + 2)
    r = check_reject(chain, "expired call", lambda: chain.send(
        "expired call", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p_exp, pq.pub_hex("K1"), s_exp), expect_ok=False, expect_error="ErrExpired", has_pq_sig=True),
        "ErrExpired")
    results.append({"scenario": "expired call", "gasUsed": r["gasUsed"], "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    r = check_reject(chain, "second initialize", lambda: chain.send(
        "second initialize", A_key, c["A"],
        "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
        ("0x" + bytes.fromhex(ctx["genesis"]).hex(), bytes32_word(bytes.fromhex(ctx["bindingId"])),
         bytes32_word(bytes.fromhex(ctx["commit1"])), ALGORITHM, pq.pub_hex("K1"), ctx["sigGenesis"]),
        expect_ok=False, expect_error="ErrAlreadyInitialized", has_pq_sig=True),
        "ErrAlreadyInitialized")
    results.append({"scenario": "second initialize", "gasUsed": r["gasUsed"], "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    pB, dB, sB = claim_payload(chain, ctx, c["B"], ctx["bindingId"], 0, ctx["R_ts"] + 1000)
    r = check_reject(chain, "legacy key spending from B", lambda: chain.send(
        "legacy key spending from B", A_key, c["B"], "execute(bytes,bytes,bytes)",
        (pB, pq.pub_hex("K1"), "0x"), expect_ok=False, expect_error="ErrInvalidSignature", has_pq_sig=True),
        "ErrInvalidSignature")
    results.append({"scenario": "legacy key B", "gasUsed": r["gasUsed"], "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    pB2, dB2, sB2 = claim_payload(chain, ctx, c["B"], ctx["bindingId"], 0, ctx["R_ts"] + 1000)
    r = check_reject(chain, "B calls transferFrom itself", lambda: chain.send(
        "B calls transferFrom itself", Rel_key, c["B"], "execute(bytes,bytes,bytes)",
        (pB2, pq.pub_hex("K1"), sB2), expect_ok=False, expect_error="ErrCallFailed", has_pq_sig=True),
        "ErrCallFailed")
    results.append({"scenario": "B calls transferFrom itself", "gasUsed": r["gasUsed"], "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.send("Bob revokes allowance to A", Bob_key, c["token"], "approve(address,uint256)",
               (addr_word(c["A"]), abi_word(0)))
    r = check_reject(chain, "Bob revokes first", lambda: do_claim(
        chain, ctx, label="claim after revoke", expect_ok=False, expect_error="ErrCallFailed"),
        "ErrCallFailed")
    results.append({"scenario": "Bob revokes first", "gasUsed": r["gasUsed"], "error": r["expectedError"]})

    # ---- critical finding 1: approveRotation takeover ----
    pq.generate("KEVIL")
    chain.revert(base_snap)
    base_snap = chain.snap()
    evil_e = chain.now() + 20
    evil = statement_rotation(evil_e, ctx["baseTs"] + 210, pq.pub["KEVIL"],
                              bytes.fromhex(ctx["bindingId"]), A, 1)
    eid = statement_id(evil)
    sig_evil = pq.sign("KEVIL", eid)
    chain.send("attacker approveRotation role=2", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + evil.hex(), bytes32_word(eid), abi_word(2),
                pq.pub_hex("KEVIL"), sig_evil), has_pq_sig=True)
    assert chain.call(c["A"], "activeBindingId()") == "0x" + ctx["bindingId"]
    chain.set_time(evil_e)
    rpc("anvil_mine")
    assert chain.call(c["A"], "activeBindingId()") == "0x" + ctx["bindingId"], "takeover!"
    p_evil, _, s_evil = claim_payload(chain, ctx, c["A"], eid.hex(), 0, evil_e + 1000, key="KEVIL")
    r = check_reject(chain, "attacker execute after E", lambda: chain.send(
        "attacker execute after E", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p_evil, pq.pub_hex("KEVIL"), s_evil), expect_ok=False,
        expect_error="ErrBindingMismatch", has_pq_sig=True), "ErrBindingMismatch")
    results.append({"scenario": "critical takeover refused", "error": r["expectedError"]})

    # ---- mutants M1, M3, M7, M9, M11, M12 + payload strictness ----
    chain.revert(base_snap)
    base_snap = chain.snap()
    r = check_reject(chain, "M1 initialize by other", lambda: chain.send(
        "M1 initialize by other", Rel_key, c["A"],
        "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
        ("0x" + bytes.fromhex(ctx["genesis"]).hex(), bytes32_word(bytes.fromhex(ctx["bindingId"])),
         bytes32_word(bytes.fromhex(ctx["commit1"])), ALGORITHM, pq.pub_hex("K1"), ctx["sigGenesis"]),
        expect_ok=False, expect_error="ErrNotSelf", has_pq_sig=True), "ErrNotSelf")
    results.append({"scenario": "M1 initialize by other", "error": r["expectedError"]})

    for label, op, ver, cid, acc in [
        ("M3 wrong operation", 2, 1, CHAIN_ID, c["A"]),
        ("M3 wrong version", 1, 2, CHAIN_ID, c["A"]),
        ("M3 wrong chain id", 1, 1, CHAIN_ID + 1, c["A"]),
        ("M3 wrong account", 1, 1, CHAIN_ID, c["B"]),
    ]:
        chain.revert(base_snap)
        base_snap = chain.snap()
        base = encode_payload(c["A"], bytes.fromhex(ctx["bindingId"]), c["token"], 0,
                              transfer_from_calldata(Bob, c["B"], UNIT), 0, ctx["R_ts"] + 1000)
        h = base[2:]
        words = [h[i * 64:(i + 1) * 64] for i in range(len(h) // 64)]
        words[0], words[1], words[2], words[3] = abi_word(op), abi_word(ver), abi_word(cid), addr_word(acc)
        bad = "0x" + "".join(words)
        dg = keccak_int(bytes.fromhex(bad[2:])).to_bytes(32, "big")
        sig = pq.sign("K1", dg)
        r = check_reject(chain, label, lambda: chain.send(
            label, Rel_key, c["A"], "execute(bytes,bytes,bytes)",
            (bad, pq.pub_hex("K1"), sig), expect_ok=False,
            expect_error="ErrInvalidFields", has_pq_sig=True), "ErrInvalidFields")
        results.append({"scenario": label, "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    pq.generate("K2")
    p_wrongkey, d_wrongkey, s_wrongkey = claim_payload(
        chain, ctx, c["A"], ctx["bindingId"], 0, ctx["R_ts"] + 1000, key="K2")
    r = check_reject(chain, "M7 valid signature by wrong key", lambda: chain.send(
        "M7 valid signature by wrong key", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p_wrongkey, pq.pub_hex("K2"), s_wrongkey), expect_ok=False,
        expect_error="ErrInvalidKeyCommitment", has_pq_sig=True), "ErrInvalidKeyCommitment")
    results.append({"scenario": "M7 wrong key", "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    past_e = chain.now() - 10
    past_rot = statement_rotation(past_e, ctx["baseTs"] + 210, pq.pub["K2"],
                                  bytes.fromhex(ctx["bindingId"]), A, 1)
    past_id = statement_id(past_rot)
    r = check_reject(chain, "M9 activated_at in past", lambda: chain.send(
        "M9 activated_at in past", Rel_key, c["A"],
        "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
        ("0x" + past_rot.hex(), bytes32_word(past_id), abi_word(2),
         pq.pub_hex("K2"), pq.sign("K2", past_id)),
        expect_ok=False, expect_error="ErrRotationActivationMismatch", has_pq_sig=True),
        "ErrRotationActivationMismatch")
    results.append({"scenario": "M9 past activated_at", "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.deploy("mockPod", A_key, "MockPod",
                 (bytes32_word(bytes.fromhex(ctx["commit1"])),
                  bytes32_word(bytes.fromhex(ctx["bindingId"])), addr_word(c["verifier"])))
    r = check_reject(chain, "M11 migration with mock Pod", lambda: chain.send(
        "M11 migration with mock Pod", A_key, c["migration"],
        "migrate(address,address,bytes32,bytes32,uint256)",
        (addr_word(c["token"]), addr_word(c["mockPod"]),
         bytes32_word(bytes.fromhex(ctx["bindingId"])),
         bytes32_word(bytes.fromhex(ctx["commit1"])), abi_word(UNIT)),
        expect_ok=False, expect_error="ErrWrongPod"), "ErrWrongPod")
    results.append({"scenario": "M11 mock Pod refused", "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.deploy("falseToken", A_key, "MockFalseToken")
    p_false, d_false, s_false = claim_payload(
        chain, ctx, c["A"], ctx["bindingId"], 0, ctx["R_ts"] + 1000,
        target=c["falseToken"], call_data=encode_call("transferFrom(address,address,uint256)",
                                                     (Bob, c["B"], UNIT)))
    r = check_reject(chain, "M12 token returns false", lambda: chain.send(
        "M12 token returns false", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p_false, pq.pub_hex("K1"), s_false), expect_ok=False,
        expect_error="ErrCallReturnedFalse", has_pq_sig=True), "ErrCallReturnedFalse")
    results.append({"scenario": "M12 token returns false", "error": r["expectedError"]})

    # Strict payload decoding: dirty upper bits, trailing byte, empty calldata with value
    chain.revert(base_snap)
    base_snap = chain.snap()
    p_good, d_good, s_good = claim_payload(chain, ctx, c["A"], ctx["bindingId"], 0, ctx["R_ts"] + 1000)
    p_dirty = "0x" + abi_word(0x101) + p_good[2 + 64:]
    dg_dirty = keccak_int(bytes.fromhex(p_dirty[2:])).to_bytes(32, "big")
    r = check_reject(chain, "dirty upper bits", lambda: chain.send(
        "dirty upper bits", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p_dirty, pq.pub_hex("K1"), pq.sign("K1", dg_dirty)), expect_ok=False,
        expect_error="ErrInvalidFields", has_pq_sig=True), "ErrInvalidFields")
    results.append({"scenario": "dirty upper bits", "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    p_trail = p_good + "00"
    r = check_reject(chain, "trailing byte", lambda: chain.send(
        "trailing byte", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
        (p_trail, pq.pub_hex("K1"), s_good), expect_ok=False,
        expect_error="ErrInvalidFields", has_pq_sig=True), "ErrInvalidFields")
    results.append({"scenario": "trailing byte", "error": r["expectedError"]})

    chain.revert(base_snap)
    base_snap = chain.snap()
    p_eth = encode_payload(c["A"], bytes.fromhex(ctx["bindingId"]), Fixture, 1, b"", 0, ctx["R_ts"] + 1000)
    d_eth = keccak_int(bytes.fromhex(p_eth[2:])).to_bytes(32, "big")
    eth_before = int(rpc("eth_getBalance", Fixture, "latest"), 16)
    e_rec = chain.send("empty calldata with value", Rel_key, c["A"], "execute(bytes,bytes,bytes)",
                       (p_eth, pq.pub_hex("K1"), pq.sign("K1", d_eth)), has_pq_sig=True)
    assert int(rpc("eth_getBalance", Fixture, "latest"), 16) == eth_before + 1
    results.append({"scenario": "empty calldata with value", "gasUsed": e_rec["gasUsed"],
                    "room": GAS_LIMIT - e_rec["gasUsed"]})

    # ---- rotation K1 -> K2, second apply, K1 -> K2 -> K3 ----
    E = ctx["R_ts"] + 300
    rot = statement_rotation(E, ctx["baseTs"] + 210, pq.pub["K2"],
                             bytes.fromhex(ctx["bindingId"]), A, 1)
    rid = statement_id(rot)
    sig_old = pq.sign("K1", rid)
    sig_new = pq.sign("K2", rid)
    com2 = commitment(pq.pub["K2"])

    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.set_time(ctx["R_ts"] + 5)
    a1 = chain.send("approveRotation OLD", Rel_key, c["A"],
                    "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
                    ("0x" + rot.hex(), bytes32_word(rid), abi_word(1),
                     pq.pub_hex("K1"), sig_old), has_pq_sig=True)
    assert chain.call(c["A"], "activeBindingId()") == "0x" + ctx["bindingId"]
    r = check_reject(chain, "applyRotation with one approval", lambda: chain.send(
        "applyRotation with one approval", Rel_key, c["A"], "applyRotation(bytes)",
        ("0x" + rot.hex(),), expect_ok=False, expect_error="ErrRotationNotApproved"),
        "ErrRotationNotApproved")
    results.append({"scenario": "rotation one approval", "gasUsed": a1["gasUsed"],
                    "room": GAS_LIMIT - a1["gasUsed"], "error": r["expectedError"]})
    a2 = chain.send("approveRotation NEW", Rel_key, c["A"],
                    "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
                    ("0x" + rot.hex(), bytes32_word(rid), abi_word(2),
                     pq.pub_hex("K2"), sig_new), has_pq_sig=True)
    applied = chain.send("applyRotation", Rel_key, c["A"], "applyRotation(bytes)", ("0x" + rot.hex(),))
    verify_events(chain, applied["txHash"], "BindingRotated(bytes32,bytes32,bytes32)",
                  [ctx["bindingId"], rid.hex()])
    r = check_reject(chain, "second apply before E", lambda: chain.send(
        "second apply before E", Rel_key, c["A"], "applyRotation(bytes)",
        ("0x" + rot.hex(),), expect_ok=False, expect_error="ErrRotationPending"),
        "ErrRotationPending")
    results.append({"scenario": "rotation both approvals", "gasOld": a1["gasUsed"],
                    "gasNew": a2["gasUsed"], "roomOld": GAS_LIMIT - a1["gasUsed"],
                    "roomNew": GAS_LIMIT - a2["gasUsed"], "secondApply": r["expectedError"]})
    rot_snap = chain.snap()

    # Stale approval after another statement
    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.set_time(ctx["R_ts"] + 5)
    rot2 = statement_rotation(E + 1, ctx["baseTs"] + 211, pq.pub["K2"],
                              bytes.fromhex(ctx["bindingId"]), A, 1)
    rid2 = statement_id(rot2)
    chain.send("stale approveRotation OLD for rot1", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot.hex(), bytes32_word(rid), abi_word(1), pq.pub_hex("K1"), sig_old),
               has_pq_sig=True)
    chain.send("approveRotation NEW for rot2", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot2.hex(), bytes32_word(rid2), abi_word(2),
                pq.pub_hex("K2"), pq.sign("K2", rid2)), has_pq_sig=True)
    r = check_reject(chain, "stale approval rejected", lambda: chain.send(
        "stale approval rejected", Rel_key, c["A"], "applyRotation(bytes)",
        ("0x" + rot.hex(),), expect_ok=False, expect_error="ErrRotationNotApproved"),
        "ErrRotationNotApproved")
    results.append({"scenario": "stale approval", "error": r["expectedError"]})

    # E-1 and E table on fresh copies of the rotation-installed branch
    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.set_time(ctx["R_ts"] + 5)
    chain.send("approveRotation OLD for E table", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot.hex(), bytes32_word(rid), abi_word(1), pq.pub_hex("K1"), sig_old),
               has_pq_sig=True)
    chain.send("approveRotation NEW for E table", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot.hex(), bytes32_word(rid), abi_word(2), pq.pub_hex("K2"), sig_new),
               has_pq_sig=True)
    chain.send("applyRotation for E table", Rel_key, c["A"], "applyRotation(bytes)", ("0x" + rot.hex(),))
    rot_snap = chain.snap()
    chain.set_time(E - 1)
    c1 = do_claim(chain, ctx, nonce=0, key="K1", binding_id=ctx["bindingId"],
                  expiry=E + 1000, label="E-1 K1 call")
    results.append({"scenario": "E-1 K1 call", "gasUsed": c1["gasUsed"], "room": GAS_LIMIT - c1["gasUsed"]})

    chain.revert(rot_snap)
    rot_snap = chain.snap()
    chain.set_time(E - 1)
    c2 = check_reject(chain, "E-1 K2 call", lambda: do_claim(
        chain, ctx, nonce=0, key="K2", binding_id=rid.hex(), expiry=E + 1000,
        label="E-1 K2 call", expect_ok=False, expect_error="ErrBindingMismatch"), "ErrBindingMismatch")
    results.append({"scenario": "E-1 K2 call", "gasUsed": c2["gasUsed"], "error": c2["expectedError"]})

    chain.revert(rot_snap)
    rot_snap = chain.snap()
    chain.set_time(E)
    rpc("anvil_mine")
    c3 = check_reject(chain, "E K1 call", lambda: do_claim(
        chain, ctx, nonce=0, key="K1", binding_id=ctx["bindingId"], expiry=E + 1000,
        label="E K1 call", expect_ok=False, expect_error="ErrBindingMismatch"), "ErrBindingMismatch")
    results.append({"scenario": "E K1 call", "gasUsed": c3["gasUsed"], "error": c3["expectedError"]})

    chain.revert(rot_snap)
    rot_snap = chain.snap()
    chain.set_time(E)
    rpc("anvil_mine")
    c4 = do_claim(chain, ctx, nonce=0, key="K2", binding_id=rid.hex(),
                  expiry=E + 1000, label="E K2 call")
    results.append({"scenario": "E K2 call", "gasUsed": c4["gasUsed"], "room": GAS_LIMIT - c4["gasUsed"]})

    # Second rotation K2 -> K3 after settlement (rotation_index 2)
    chain.revert(rot_snap)
    rot_snap = chain.snap()
    chain.set_time(E)
    rpc("anvil_mine")
    pq.generate("K3")
    E3 = E + 300
    rot3 = statement_rotation(E3, ctx["baseTs"] + 310, pq.pub["K3"], rid, A, 2)
    rid3 = statement_id(rot3)
    chain.send("approveRotation OLD K2", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot3.hex(), bytes32_word(rid3), abi_word(1),
                pq.pub_hex("K2"), pq.sign("K2", rid3)), has_pq_sig=True)
    chain.send("approveRotation NEW K3", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot3.hex(), bytes32_word(rid3), abi_word(2),
                pq.pub_hex("K3"), pq.sign("K3", rid3)), has_pq_sig=True)
    ap3 = chain.send("applyRotation K2 to K3", Rel_key, c["A"], "applyRotation(bytes)",
                     ("0x" + rot3.hex(),))
    verify_events(chain, ap3["txHash"], "BindingRotated(bytes32,bytes32,bytes32)", [rid.hex(), rid3.hex()])
    chain.set_time(E3)
    rpc("anvil_mine")
    c5 = do_claim(chain, ctx, nonce=1, key="K3", binding_id=rid3.hex(),
                  expiry=E3 + 1000, label="K3 call after second rotation")
    assert int(chain.call(c["A"], "rotationIndex()"), 0) == 2
    results.append({"scenario": "K2 to K3 rotation", "gasUsed": c5["gasUsed"],
                    "room": GAS_LIMIT - c5["gasUsed"]})

    # Attacker approval spam with own key does not influence state
    chain.revert(rot_snap)
    rot_snap = chain.snap()
    chain.set_time(E)
    rpc("anvil_mine")
    evil2 = statement_rotation(E + 900, ctx["baseTs"] + 320, pq.pub["KEVIL"], rid, A, 2)
    evil2_id = statement_id(evil2)
    chain.send("attacker approval spam", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + evil2.hex(), bytes32_word(evil2_id), abi_word(2),
                pq.pub_hex("KEVIL"), pq.sign("KEVIL", evil2_id)), has_pq_sig=True)
    assert chain.call(c["A"], "activeBindingId()") == "0x" + rid.hex()
    r = check_reject(chain, "second apply with evil approval", lambda: chain.send(
        "second apply with evil approval", Rel_key, c["A"], "applyRotation(bytes)",
        ("0x" + evil2.hex(),), expect_ok=False, expect_error="ErrRotationNotApproved"),
        "ErrRotationNotApproved")
    results.append({"scenario": "attacker approval spam", "error": r["expectedError"]})

    # Revocation after E: only K2 can revoke
    chain.revert(rot_snap)
    rot_snap = chain.snap()
    chain.set_time(E)
    rpc("anvil_mine")
    rev2 = statement_revocation(rid, A)
    rev2_id = statement_id(rev2)
    r = check_reject(chain, "K1 revoke after E", lambda: chain.send(
        "K1 revoke after E", Rel_key, c["A"], "revoke(bytes,bytes32,bytes,bytes)",
        ("0x" + rev2.hex(), bytes32_word(rev2_id), pq.pub_hex("K1"),
         pq.sign("K1", rev2_id)), expect_ok=False, expect_error="ErrInvalidKeyCommitment",
        has_pq_sig=True), "ErrInvalidKeyCommitment")
    rv2 = chain.send("K2 revokes after E", Rel_key, c["A"],
                     "revoke(bytes,bytes32,bytes,bytes)",
                     ("0x" + rev2.hex(), bytes32_word(rev2_id), pq.pub_hex("K2"),
                      pq.sign("K2", rev2_id)), has_pq_sig=True)
    verify_events(chain, rv2["txHash"], "BindingRevoked(bytes32,bytes32)", [rid.hex(), rev2_id.hex()])
    results.append({"scenario": "revoke after E by K2", "gasUsed": rv2["gasUsed"],
                    "room": GAS_LIMIT - rv2["gasUsed"], "K1Error": r["expectedError"]})

    # Revocation before E ends all authority; scheduled K2 must not come alive
    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.set_time(ctx["R_ts"] + 5)
    chain.send("approveRotation OLD before-E revoke", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot.hex(), bytes32_word(rid), abi_word(1), pq.pub_hex("K1"), sig_old),
               has_pq_sig=True)
    chain.send("approveRotation NEW before-E revoke", Rel_key, c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot.hex(), bytes32_word(rid), abi_word(2), pq.pub_hex("K2"), sig_new),
               has_pq_sig=True)
    chain.send("applyRotation before-E revoke", Rel_key, c["A"], "applyRotation(bytes)", ("0x" + rot.hex(),))
    rev1 = statement_revocation(bytes.fromhex(ctx["bindingId"]), A)
    rev1_id = statement_id(rev1)
    rv1 = chain.send("K1 revokes before E", Rel_key, c["A"],
                     "revoke(bytes,bytes32,bytes,bytes)",
                     ("0x" + rev1.hex(), bytes32_word(rev1_id), pq.pub_hex("K1"),
                      pq.sign("K1", rev1_id)), has_pq_sig=True)
    chain.set_time(E)
    rpc("anvil_mine")
    r = check_reject(chain, "scheduled K2 after before-E revoke", lambda: do_claim(
        chain, ctx, nonce=0, key="K2", binding_id=rid.hex(), expiry=E + 1000,
        label="scheduled K2 after before-E revoke", expect_ok=False,
        expect_error="ErrBindingRevoked"), "ErrBindingRevoked")
    results.append({"scenario": "revoke before E", "gasUsed": rv1["gasUsed"],
                    "room": GAS_LIMIT - rv1["gasUsed"], "error": r["expectedError"]})

    # Plain revocation from R (K1)
    chain.revert(base_snap)
    base_snap = chain.snap()
    rev = statement_revocation(bytes.fromhex(ctx["bindingId"]), A)
    revid = statement_id(rev)
    sig_rev = pq.sign("K1", revid)
    chain.set_time(ctx["R_ts"] + 10)
    rv = chain.send("revoke binding", Rel_key, c["A"],
                    "revoke(bytes,bytes32,bytes,bytes)",
                    ("0x" + rev.hex(), bytes32_word(revid), pq.pub_hex("K1"), sig_rev),
                    has_pq_sig=True)
    verify_events(chain, rv["txHash"], "BindingRevoked(bytes32,bytes32)",
                  [ctx["bindingId"], revid.hex()])
    r = check_reject(chain, "claim after revocation", lambda: do_claim(
        chain, ctx, label="claim after revocation", expect_ok=False, expect_error="ErrBindingRevoked"),
        "ErrBindingRevoked")
    results.append({"scenario": "revoke", "gasUsed": rv["gasUsed"], "room": GAS_LIMIT - rv["gasUsed"],
                    "postRevokeError": r["expectedError"]})

    # ---- M15: ErrRotationIndexMismatch (wrong rotation_index in approve and apply) ----
    chain.revert(base_snap)
    base_snap = chain.snap()
    chain.set_time(ctx["R_ts"] + 5)
    rot_badidx = statement_rotation(E, ctx["baseTs"] + 210, pq.pub["K2"],
                                    bytes.fromhex(ctx["bindingId"]), A, 2)
    badidx_id = statement_id(rot_badidx)
    r = check_reject(chain, "M15 applyRotation wrong index", lambda: chain.send(
        "M15 applyRotation wrong index", Rel_key, c["A"], "applyRotation(bytes)",
        ("0x" + rot_badidx.hex(),), expect_ok=False, expect_error="ErrRotationIndexMismatch"),
        "ErrRotationIndexMismatch")
    r2 = check_reject(chain, "M15 approveRotation wrong index", lambda: chain.send(
        "M15 approveRotation wrong index", Rel_key, c["A"],
        "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
        ("0x" + rot_badidx.hex(), bytes32_word(badidx_id), abi_word(2),
         pq.pub_hex("K2"), pq.sign("K2", badidx_id)), expect_ok=False,
        expect_error="ErrRotationIndexMismatch", has_pq_sig=True), "ErrRotationIndexMismatch")
    results.append({"scenario": "M15 rotation index", "error": r["expectedError"],
                    "approveError": r2["expectedError"]})

    # ---- M18: ErrStatementAccount on initialize of a fresh delegated account ----
    A2, Bob2, Attacker, Rel2 = chain.addrs[6], chain.addrs[7], chain.addrs[8], chain.addrs[9]
    A2_key, Bob2_key, Atk_key, Rel2_key = chain.keys[6], chain.keys[7], chain.keys[8], chain.keys[9]
    anonce2 = int(rpc("eth_getTransactionCount", A2, "latest"), 16) + 1
    auth2 = sign_authorization(A2_key, c["walletImpl"], anonce2, CHAIN_ID)
    chain.send("delegate A2", A2_key, A2, "isRevoked()", (), auth=auth2)
    before_init = chain.call(A2, "activeBindingId()")
    assert before_init.startswith("REVERT"), "A2 must be uninitialized before the attack"
    # Statement names A, not A2, although it is presented to A2.
    wrong_acc_st = statement_genesis(ctx["baseTs"] + 3, pq.pub["K1"], A)
    wrong_acc_id = statement_id(wrong_acc_st)
    r = check_reject(chain, "M18 statement account mismatch", lambda: chain.send(
        "M18 statement account mismatch", A2_key, A2,
        "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
        ("0x" + wrong_acc_st.hex(), bytes32_word(wrong_acc_id),
         bytes32_word(bytes.fromhex(ctx["commit1"])), ALGORITHM,
         pq.pub_hex("K1"), pq.sign("K1", wrong_acc_id)), expect_ok=False,
        expect_error="ErrStatementAccount", has_pq_sig=True), "ErrStatementAccount")
    assert chain.call(A2, "activeBindingId()") == before_init, "A2 must stay uninitialized"
    results.append({"scenario": "M18 statement account", "error": r["expectedError"]})

    # ---- Front-running createPod: attacker deploys first, migration still works ----
    pq.generate("K4")
    chain.deploy("token2", A2_key, "TestToken", (abi_word(3 * UNIT),))
    chain.deploy("factory2", A2_key, "PodFactory", (addr_word(c["verifier"]),))
    chain.deploy("migration2", A2_key, "Migration",
                 (addr_word(chain.contracts["factory2"]), addr_word(c["verifier"])))
    chain.send("fund Bob2", A2_key, chain.contracts["token2"], "transfer(address,uint256)",
               (addr_word(Bob2), abi_word(UNIT)))
    chain.send("Bob2 approves A2", Bob2_key, chain.contracts["token2"], "approve(address,uint256)",
               (addr_word(A2), abi_word(UNIT)))
    chain.send("A2 approves Migration2", A2_key, chain.contracts["token2"], "approve(address,uint256)",
               (addr_word(chain.contracts["migration2"]), abi_word(UNIT)))
    genesis2 = statement_genesis(chain.now() + 2, pq.pub["K4"], A2)
    bid2, com4 = statement_id(genesis2), commitment(pq.pub["K4"])
    chain.send("anchor genesis2", A2_key, c["anchor"], "anchor(bytes32)", (bytes32_word(bid2),))
    chain.send("initialize A2", A2_key, A2,
               "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
               ("0x" + genesis2.hex(), bytes32_word(bid2), bytes32_word(com4),
                ALGORITHM, pq.pub_hex("K4"), pq.sign("K4", bid2)), has_pq_sig=True)
    front = chain.send("attacker front-runs createPod", Atk_key, chain.contracts["factory2"],
                       "createPod(bytes32,bytes32)", (bytes32_word(bid2), bytes32_word(com4)))
    log = find_topic(event_topics(chain, front["txHash"]), "PodCreated(address,address,bytes32,bytes32)")
    B2 = "0x" + log["topics"][2][-40:]
    same = chain.send("A2 createPod returns existing", A2_key, chain.contracts["factory2"],
                      "createPod(bytes32,bytes32)", (bytes32_word(bid2), bytes32_word(com4)))
    logs = event_topics(chain, same["txHash"])
    assert not any(l.get("topics") and l["topics"][0].lower() ==
                   ("0x" + keccak_hex(b"PodCreated(address,address,bytes32,bytes32)").removeprefix("0x"))
                   for l in logs), "second PodCreated must not be emitted"
    assert chain.call(B2, "KEY_COMMITMENT()") == "0x" + com4.hex()
    assert chain.call(B2, "BINDING_ID()") == "0x" + bid2.hex()
    mig2 = chain.send("migrate after front-run", A2_key, chain.contracts["migration2"],
                      "migrate(address,address,bytes32,bytes32,uint256)",
                      (addr_word(chain.contracts["token2"]), addr_word(B2),
                       bytes32_word(bid2), bytes32_word(com4), abi_word(UNIT)))
    assert int(chain.call(chain.contracts["token2"], "balanceOf(address)", addr_word(B2)), 16) == UNIT
    results.append({"scenario": "createPod front-run", "attackerTx": front["txHash"],
                    "A2Tx": same["txHash"], "migrateTx": mig2["gasUsed"]})

    return results

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8555)
    ap.add_argument("--work", default="/tmp/opencode/phase2a-work")
    ap.add_argument("--evidence", default="/tmp/opencode/phase2a-evidence.json")
    args = ap.parse_args()

    global ERR_SELECTOR
    for name in ERROR_NAMES:
        ERR_SELECTOR[name] = cast(["sig", name + "()"]).stdout.strip().lower()
    pq = PqKeys(args.work)
    pq.generate("K1")
    chain = Chain(args.port, pq, args.evidence)
    try:
        results = run_scenarios(chain)
    finally:
        chain.stop()

    gas_table = [
        {"label": t["label"], "gasUsed": t["gasUsed"], "status": t["status"],
         "roomUnderCap": GAS_LIMIT - t["gasUsed"] if t["gasUsed"] else None,
         "txHash": t["txHash"], "expectedError": t.get("expectedError")}
        for t in chain.txs if t.get("hasPqSignature") and t["gasUsed"] is not None
    ]
    evidence = {
        "chainId": CHAIN_ID,
        "gasLimit": GAS_LIMIT,
        "tokenDecimals": 18,
        "unitAmount": UNIT,
        "addresses": chain.addrs,
        "contracts": chain.contracts,
        "checkpoints": chain.checkpoints,
        "scenarios": results,
        "gasTable": gas_table,
        "transactions": chain.txs,
        "label": {
            "real": "SLH-DSA-SHA2-192s verification, ERC-8373 anchoring, EIP-7702 delegation, ERC-2612 token",
            "assumedUnverifiable": "Legacy ECDSA key retirement at R; protocol does not enforce it in this fixture",
        },
    }
    Path(args.evidence).write_text(json.dumps(evidence, indent=2))
    print(f"PASS: {len(chain.txs)} transactions, {len(gas_table)} with PQ signature check")
    for g in gas_table:
        if g["status"] == 1:
            print(f"  {g['label']}: gasUsed={g['gasUsed']} room={g['roomUnderCap']}")


if __name__ == "__main__":
    main()

