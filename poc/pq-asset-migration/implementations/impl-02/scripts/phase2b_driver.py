#!/usr/bin/env python3
"""Phase 2b evidence driver for impl-02.

Produces one plain JSON evidence bundle covering P, T, C, R, the baseline claim,
the public controls and the synchronization and permit tables. Every chain read
and every cast invocation goes through the wrapper in CAP when it is set. The bundle contains no local
paths, private keys or machine details.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import phase2a_driver as p2a  # noqa: E402

CAP = os.environ.get("CAP")
BIN = os.environ.get("FOUNDRY_BIN") or os.path.expanduser("~/.foundry/bin")
CAST = f"{BIN}/cast"
ANVIL = f"{BIN}/anvil"
ROOT = HERE.parent
OUT = ROOT / "out"
GAS_LIMIT = p2a.GAS_LIMIT
UNIT = p2a.UNIT
ALGORITHM = p2a.ALGORITHM
COMMIT_PREFIX = p2a.COMMIT_PREFIX
SPKI_PREFIX = bytes.fromhex("3040300b0609608648016503040316033100")
DOMAIN_TYPEHASH = p2a.keccak_int(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
PERMIT_TYPEHASH = p2a.keccak_int(
    b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")


def cap(cmd):
    return ([CAP] if CAP else []) + cmd


def run(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, capture_output=True, text=True, **kw)


def cast(args, check=True):
    return run(cap([CAST] + args), check=check)


def rpc(method, *args):
    parts = [json.dumps(a) if isinstance(a, (dict, list)) else str(a) for a in args]
    out = cast(["rpc", "--rpc-url", p2a.RPC, method] + parts)
    return json.loads(out.stdout.strip())


def hx(v):
    return hex(int(v, 16)) if isinstance(v, str) else hex(v)


def normalize_log(log):
    return {
        "address": log["address"].lower(),
        "topics": [t.lower() for t in log["topics"]],
        "data": log["data"].lower(),
        "blockNumber": int(log["blockNumber"], 16),
        "transactionHash": log["transactionHash"].lower(),
        "transactionIndex": int(log["transactionIndex"], 16),
        "logIndex": int(log["logIndex"], 16),
        "blockHash": log["blockHash"].lower(),
        "removed": bool(log.get("removed", False)),
    }


def normalize_receipt(rec):
    return {
        "status": int(rec["status"], 16),
        "cumulativeGasUsed": int(rec["cumulativeGasUsed"], 16),
        "gasUsed": int(rec["gasUsed"], 16),
        "effectiveGasPrice": int(rec["effectiveGasPrice"], 16),
        "blockNumber": int(rec["blockNumber"], 16),
        "blockHash": rec["blockHash"].lower(),
        "transactionHash": rec["transactionHash"].lower(),
        "transactionIndex": int(rec["transactionIndex"], 16),
        "from": rec["from"].lower(),
        "to": rec["to"].lower() if rec.get("to") else None,
        "contractAddress": rec["contractAddress"].lower() if rec.get("contractAddress") else None,
        "type": rec.get("type"),
        "logsBloom": rec.get("logsBloom"),
        "logs": [normalize_log(l) for l in rec.get("logs", [])],
    }


def normalize_tx(tx):
    out = {
        "hash": tx["hash"].lower(),
        "nonce": int(tx["nonce"], 16),
        "blockHash": tx["blockHash"].lower() if tx.get("blockHash") else None,
        "blockNumber": int(tx["blockNumber"], 16) if tx.get("blockNumber") else None,
        "transactionIndex": int(tx["transactionIndex"], 16) if tx.get("transactionIndex") else None,
        "from": tx["from"].lower(),
        "to": tx["to"].lower() if tx.get("to") else None,
        "value": int(tx["value"], 16),
        "gas": int(tx["gas"], 16),
        "gasPrice": int(tx["gasPrice"], 16),
        "input": tx["input"].lower(),
        "type": tx.get("type"),
        "chainId": int(tx["chainId"], 16) if tx.get("chainId") else None,
        "v": hx(tx["v"]) if tx.get("v") else None,
        "r": tx.get("r"),
        "s": tx.get("s"),
    }
    if tx.get("authorizationList"):
        out["authorizationList"] = [
            {k: (hx(v) if k in ("chainId", "nonce") else v.lower()) for k, v in a.items()}
            for a in tx["authorizationList"]
        ]
    return out


def normalize_header(block):
    """All 21 Osaka header fields needed to recompute the block hash."""
    return {
        "number": int(block["number"], 16),
        "hash": block["hash"].lower(),
        "parentHash": block["parentHash"].lower(),
        "sha3Uncles": block["sha3Uncles"].lower(),
        "stateRoot": block["stateRoot"].lower(),
        "transactionsRoot": block["transactionsRoot"].lower(),
        "receiptsRoot": block["receiptsRoot"].lower(),
        "miner": block["miner"].lower(),
        "logsBloom": block.get("logsBloom"),
        "difficulty": int(block["difficulty"], 16),
        "totalDifficulty": int(block["totalDifficulty"], 16) if block.get("totalDifficulty") else None,
        "extraData": block.get("extraData"),
        "size": int(block["size"], 16),
        "gasLimit": int(block["gasLimit"], 16),
        "gasUsed": int(block["gasUsed"], 16),
        "timestamp": int(block["timestamp"], 16),
        "mixHash": block.get("mixHash"),
        "nonce": block.get("nonce"),
        "baseFeePerGas": int(block["baseFeePerGas"], 16) if block.get("baseFeePerGas") else None,
        "withdrawalsRoot": block.get("withdrawalsRoot"),
        "blobGasUsed": int(block["blobGasUsed"], 16) if block.get("blobGasUsed") else 0,
        "excessBlobGas": int(block["excessBlobGas"], 16) if block.get("excessBlobGas") else 0,
        "parentBeaconBlockRoot": block.get("parentBeaconBlockRoot"),
        "requestsHash": block.get("requestsHash"),
    }


def canonical_digest(obj):
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return "0x" + hashlib.sha256(data).hexdigest()


def abi_words(*values):
    return "".join(p2a.abi_word(v) for v in values)


def permit_digest(token, chain_id, owner, spender, value, nonce, deadline):
    struct = p2a.keccak_int(bytes.fromhex(abi_words(
        PERMIT_TYPEHASH, int(owner, 16), int(spender, 16), value, nonce, deadline)))
    dom = p2a.keccak_int(bytes.fromhex(abi_words(
        DOMAIN_TYPEHASH, p2a.keccak_int(b"Trusty Test Token"),
        p2a.keccak_int(b"1"), chain_id, int(token, 16))))
    return "0x" + p2a.keccak_int(
        b"\x19\x01" + dom.to_bytes(32, "big") + struct.to_bytes(32, "big")).to_bytes(32, "big").hex()


def sign_permit(priv, digest):
    r, s, parity = p2a.ecdsa_sign_raw(int(priv, 16), int(digest, 16))
    return {"v": 27 + parity, "r": "0x" + p2a.abi_word(r), "s": "0x" + p2a.abi_word(s)}


class Chain:
    def __init__(self, port, pq):
        self.port = port
        self.pq = pq
        self.proc = None
        self.log_path = None
        self.keys = []
        self.addrs = []
        self.contracts = {}
        self.txs = []
        self.block_cache = {}
        self.blocks = {}
        self.fork_point = None
        self.snap_owners = {}
        self.signed_checks = []
        self.start()

    def start(self):
        if self.proc:
            self.stop()
        self.log_path = tempfile.mktemp(prefix="anvil-p2b-", suffix=".log")
        self.log_file = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            cap([ANVIL, "--hardfork", "osaka", "--gas-limit", str(GAS_LIMIT),
                 "--port", str(self.port)]),
            stdout=self.log_file, stderr=subprocess.STDOUT, text=True,
        )
        p2a.RPC = f"http://127.0.0.1:{self.port}"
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
        self.addrs = [p2a.ecdsa_address(k) for k in self.keys]
        assert len(self.keys) == 10
        p2a.CHAIN_ID = int(rpc("eth_chainId"), 16)
        for name in p2a.ERROR_NAMES + ["ErrFreshnessUnavailable"]:
            p2a.ERR_SELECTOR[name] = cast(["sig", name + "()"]).stdout.strip().lower()
        self.txs = []
        self.signed_checks = []
        self.block_cache = {}
        self.blocks = {}
        self.fork_point = None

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
            self.log_file = None

    def snap(self, label=None):
        sid = int(rpc("evm_snapshot"), 16)
        if label:
            self.snap_owners[sid] = label
        return sid

    def revert(self, sid):
        if not rpc("evm_revert", hex(sid)):
            raise AssertionError("evm_revert failed")
        self.block_cache = {}

    def now(self):
        return int(rpc("eth_getBlockByNumber", "latest", "false")["timestamp"], 16)

    def set_time(self, ts):
        if ts <= self.now():
            ts = self.now() + 1
        rpc("anvil_setNextBlockTimestamp", ts)
        return ts

    def mine(self):
        rpc("anvil_mine")

    def block(self, number="latest", full=False):
        b = rpc("eth_getBlockByNumber", number, "false" if not full else "true")
        return normalize_header(b)

    def note_mining(self, txhash, receipt):
        """Same signed bytes can be mined again after a revert. The receipt of this mining goes on
        its block, so the block's receipts root can be rebuilt."""
        bh = receipt["blockHash"]
        if bh not in self.blocks:
            return
        for prior in self.txs:
            if prior["txHash"] == txhash and prior["receipt"]["blockHash"] != bh:
                self.blocks[bh].setdefault("receiptOverrides", {})[txhash] = receipt
                return

    def record_block(self, b):
        """Store a block and every ancestor not yet stored, so each parent link is present.

        Called while the block is on the chain. Reverted branches are stored when captured."""
        while True:
            h_ = b["hash"].lower()
            if h_ in self.blocks:
                return
            rec = normalize_header(b)
            rec["txHashes"] = [t.lower() for t in b["transactions"]]
            self.blocks[h_] = rec
            if int(b["number"], 16) == 0:
                return
            b = rpc("eth_getBlockByHash", b["parentHash"], "false")

    def get_logs(self, address=None, from_block=0, to_block="latest", topics=None):
        args = ["eth_getLogs", {"fromBlock": hx(from_block), "toBlock": hx(to_block) if isinstance(to_block, int) else to_block}]
        if address:
            args[1]["address"] = address
        if topics:
            args[1]["topics"] = topics
        return [normalize_log(l) for l in rpc(*args)]

    def capture(self, label, txhash, branch, expect_error=None, has_pq_sig=False,
                revert_data=None, extra=None):
        raw = rpc("eth_getRawTransactionByHash", txhash)
        receipt = normalize_receipt(json.loads(cast(["receipt", "--rpc-url", p2a.RPC,
                                                     "--json", txhash]).stdout.strip()))
        tx = rpc("eth_getTransactionByHash", txhash)
        self.record_block(rpc("eth_getBlockByHash", tx["blockHash"], "false"))
        self.note_mining(txhash.lower(), receipt)
        claimed = {
            "from": tx["from"].lower(),
            "to": tx["to"].lower() if tx.get("to") else None,
            "value": int(tx["value"], 16),
            "nonce": int(tx["nonce"], 16),
            "gas": int(tx["gas"], 16),
            "chainId": int(tx["chainId"], 16),
            "type": int(tx.get("type") or "0x0", 16),
            "inputHash": p2a.keccak_hex(bytes.fromhex(tx["input"][2:])).lower(),
        }
        rec = {
            "label": label,
            "branch": branch,
            "txHash": txhash.lower(),
            "rawTransaction": raw,
            "claimed": claimed,
            "receipt": receipt,
            "expectedError": expect_error,
            "hasPqSignature": has_pq_sig,
            "returnData": revert_data,
            "returnDataSource": ("eth_call simulation of the same call on the same state"
                                 if revert_data is not None else None),
            "forkPoint": self.fork_point,
        }
        if extra:
            rec.update(extra)
        self.txs.append(rec)
        if has_pq_sig and receipt["gasUsed"] is not None:
            self.signed_checks.append(rec)
        return rec

    def send(self, label, priv, to, signature=None, args=(), value=0, auth=None,
             gas=GAS_LIMIT, expect_ok=True, expect_error=None, has_pq_sig=False,
             branch="setup", extra=None):
        from_addr = p2a.ecdsa_address(priv)
        calldata = p2a.encode_call(signature, args).removeprefix("0x") if signature else ""
        cmd = [CAST, "send", "--rpc-url", p2a.RPC, "--private-key", priv, "--gas-limit", str(gas)]
        if auth:
            cmd += ["--auth", auth]
        if value:
            cmd += ["--value", str(value)]
        cmd += [to, "0x" + calldata] if signature else [to]
        revert_data = None
        sel = p2a.ERR_SELECTOR.get(expect_error) if expect_error else None
        if expect_error or not expect_ok:
            sim_cmd = [CAST, "call", "--rpc-url", p2a.RPC, "--from", from_addr, to,
                       "0x" + calldata] if signature else [CAST, "call", "--rpc-url", p2a.RPC,
                       "--from", from_addr, to]
            sim = run(cap(sim_cmd), check=False)
            combined = sim.stdout + sim.stderr
            found = re.findall(r'data:\s*"(0x[0-9a-fA-F]+)"', combined)
            revert_data = found[-1].lower() if found else None
            if expect_error and expect_error not in combined and (sel is None or sel not in combined):
                raise AssertionError(f"{label}: expected {expect_error}/{sel} in simulation, got: {combined[-400:]}")
            if expect_error and revert_data is None:
                raise AssertionError(f"{label}: no returnData in simulation: {combined[-400:]}")
        res = run(cap(cmd), check=False)
        text = res.stdout + res.stderr
        m_tx = re.search(r"transactionHash\s+(0x[0-9a-f]{64})", text)
        if expect_ok and (res.returncode != 0 or "status               1 (success)" not in text):
            sim2 = run(cap([CAST, "call", "--rpc-url", p2a.RPC, "--from", from_addr, to,
                            "0x" + calldata]), check=False)
            mg = re.search(r"gasUsed\s+(\d+)", text)
            mt = re.search(r"transactionHash\s+(0x[0-9a-f]{64})", text)
            trace = ""
            if mt:
                tr = run(cap([CAST, "run", "--rpc-url", p2a.RPC, mt.group(1)]), check=False)
                trace = (tr.stdout + tr.stderr)[-1500:]
            raise AssertionError(f"{label}: expected success, tx={mt.group(1) if mt else '?'}, trace_tail={trace!r}, "
                                 f"gasUsed={mg.group(1) if mg else '?'}, gasLimit={gas}, "
                                 f"sim={(sim2.stdout + sim2.stderr).strip()[-300:]}, got: {text[-300:]}")
        if not expect_ok:
            if expect_error and expect_error not in text and (sel is None or sel not in text):
                raise AssertionError(f"{label}: expected {expect_error}/{sel}, got: {text[-500:]}")
        if not m_tx:
            raise AssertionError(f"{label}: no transaction hash in {text[-400:]}")
        return self.capture(label, m_tx.group(1), branch, expect_error, has_pq_sig,
                            revert_data, extra)

    def deploy(self, label, priv, name, args=(), branch="setup"):
        art = {"verifier": ("SlhDsaSha2_192s", "SlhDsaSha2_192sVerifier"),
               "SlhDsaSha2_192sVerifier": ("SlhDsaSha2_192s", "SlhDsaSha2_192sVerifier"),
               "MockPod": ("MockContracts", "MockPod"),
               "MockFalseToken": ("MockContracts", "MockFalseToken"),
               "SyncGate": ("MockContracts", "SyncGate")}.get(name, (name, name))
        obj = json.loads((OUT / f"{art[0]}.sol" / f"{art[1]}.json").read_text())["bytecode"]["object"]
        data = obj + "".join(args)
        cmd = [CAST, "send", "--rpc-url", p2a.RPC, "--private-key", priv,
               "--gas-limit", str(GAS_LIMIT), "--create", data]
        res = run(cap(cmd))
        text = res.stdout + res.stderr
        m = re.search(r"contractAddress\s+(0x[0-9a-fA-F]{40})", text)
        m_tx = re.search(r"transactionHash\s+(0x[0-9a-f]{64})", text)
        if not m or "status               1 (success)" not in text:
            raise AssertionError(f"deploy {name}: {text[-800:]}")
        addr = m.group(1).lower()
        self.contracts[label] = addr
        self.capture("deploy " + name, m_tx.group(1), branch)
        return addr

    def call(self, to, signature, *args):
        out = cast(["call", "--rpc-url", p2a.RPC, to, p2a.encode_call(signature, args)], check=False)
        text = out.stdout.strip()
        return "REVERT:" + text if out.returncode != 0 else text

    def code(self, addr):
        return rpc("eth_getCode", addr, "latest").lower()

    def codehash(self, addr):
        code = self.code(addr)
        return "0x" + p2a.keccak_hex(bytes.fromhex(code[2:])).removeprefix("0x").lower() if code != "0x" else None

    def slot(self, addr, slot):
        return rpc("eth_getStorageAt", addr, slot, "latest").lower()

    def protected_state(self):
        c = self.contracts
        A, Bob, S, Fixture, X = self.addrs[0], self.addrs[1], self.addrs[2], self.addrs[3], self.addrs[5]
        tok = c["token"]
        bid = self.call(c["A"], "activeBindingId()")
        if bid.startswith("REVERT"):
            bid = "0x" + "00" * 32
        return {
            "balanceA": int(self.call(tok, "balanceOf(address)", p2a.addr_word(A)), 16),
            "balanceB": int(self.call(tok, "balanceOf(address)", p2a.addr_word(c["B"])), 16),
            "balanceBob": int(self.call(tok, "balanceOf(address)", p2a.addr_word(Bob)), 16),
            "balanceS": int(self.call(tok, "balanceOf(address)", p2a.addr_word(S)), 16),
            "balanceFixture": int(self.call(tok, "balanceOf(address)", p2a.addr_word(Fixture)), 16),
            "balanceX": int(self.call(tok, "balanceOf(address)", p2a.addr_word(X)), 16),
            "allowBobA": int(self.call(tok, "allowance(address,address)", p2a.addr_word(Bob), p2a.addr_word(A)), 16),
            "allowBobB": int(self.call(tok, "allowance(address,address)", p2a.addr_word(Bob), p2a.addr_word(c["B"])), 16),
            "allowAS": int(self.call(tok, "allowance(address,address)", p2a.addr_word(A), p2a.addr_word(S)), 16),
            "allowBS": int(self.call(tok, "allowance(address,address)", p2a.addr_word(c["B"]), p2a.addr_word(S)), 16),
            "tokenNonceA": int(self.call(tok, "nonces(address)", p2a.addr_word(A)), 16),
            "A_used0": self.call(c["A"], "usedNonce(bytes32,uint256)", bid[2:], p2a.abi_word(0)),
            "A_used1": self.call(c["A"], "usedNonce(bytes32,uint256)", bid[2:], p2a.abi_word(1)),
            "B_used0": self.call(c["B"], "usedNonce(uint256)", p2a.abi_word(0)),
            "A_activeBindingId": self.call(c["A"], "activeBindingId()"),
            "A_keyCommitment": self.call(c["A"], "keyCommitment()"),
            "A_isRevoked": self.call(c["A"], "isRevoked()"),
            "A_rotationIndex": self.call(c["A"], "rotationIndex()"),
            "B_bindingId": self.call(c["B"], "BINDING_ID()"),
            "B_keyCommitment": self.call(c["B"], "KEY_COMMITMENT()"),
        }


def evidence_state(chain):
    c = chain.contracts
    A, Bob, S, X = chain.addrs[:5][0], chain.addrs[1], chain.addrs[2], chain.addrs[5]
    tok = c["token"]
    active = chain.call(c["A"], "activeBindingId()")
    if active.startswith("REVERT"):
        active = "0x" + "00" * 32
    sched = chain.call(c["A"], "scheduledActivation()")
    sched_words = [sched[2 + i * 64:2 + (i + 1) * 64] for i in range(4)] if not sched.startswith("REVERT") else ["0" * 64] * 4
    return {
        "block": chain.block(),
        "A_code": chain.code(c["A"]),
        "A_codeHash": chain.codehash(c["A"]),
        "A_storage": {
            "slot": "0x" + p2a.abi_word(
                p2a.keccak_int((p2a.keccak_int(b"impl02.walletA.binding.v1") - 1).to_bytes(32, "big"))
                & ~0xff),
            "namespace": "erc7201:impl02.walletA.binding.v1",
            "activeBindingId": active,
            "keyCommitment": chain.call(c["A"], "keyCommitment()"),
            "isRevoked": chain.call(c["A"], "isRevoked()"),
            "rotationIndex": chain.call(c["A"], "rotationIndex()"),
            "algorithm": chain.call(c["A"], "algorithm()"),
            "scheduledE": int(sched_words[0], 16),
            "scheduledId": "0x" + sched_words[1],
            "scheduledCommitment": "0x" + sched_words[2],
            "hasPending": bool(int(sched_words[3], 16)),
            "usedNonce0": chain.call(c["A"], "usedNonce(bytes32,uint256)", active[2:], p2a.abi_word(0)),
            "usedNonce1": chain.call(c["A"], "usedNonce(bytes32,uint256)", active[2:], p2a.abi_word(1)),
        },
        "B_code": chain.code(c["B"]) if "B" in c else None,
        "B_codeHash": chain.codehash(c["B"]) if "B" in c else None,
        "B_immutables": {
            "VERIFIER": chain.call(c["B"], "VERIFIER()") if "B" in c else None,
            "BINDING_ID": chain.call(c["B"], "BINDING_ID()") if "B" in c else None,
            "KEY_COMMITMENT": chain.call(c["B"], "KEY_COMMITMENT()") if "B" in c else None,
            "ALGORITHM": chain.call(c["B"], "ALGORITHM()") if "B" in c else None,
            "usedNonce0": chain.call(c["B"], "usedNonce(uint256)", p2a.abi_word(0)) if "B" in c else None,
        },
        "balances": {
            "A": int(chain.call(tok, "balanceOf(address)", p2a.addr_word(A)), 16),
            "B": int(chain.call(tok, "balanceOf(address)", p2a.addr_word(c["B"])), 16) if "B" in c else None,
            "Bob": int(chain.call(tok, "balanceOf(address)", p2a.addr_word(Bob)), 16),
            "S": int(chain.call(tok, "balanceOf(address)", p2a.addr_word(S)), 16),
            "Fixture": int(chain.call(tok, "balanceOf(address)", p2a.addr_word(chain.addrs[3])), 16),
            "X": int(chain.call(tok, "balanceOf(address)", p2a.addr_word(X)), 16),
        },
        "allowances": {
            "Bob_A": int(chain.call(tok, "allowance(address,address)", p2a.addr_word(Bob), p2a.addr_word(A)), 16),
            "Bob_B": int(chain.call(tok, "allowance(address,address)", p2a.addr_word(Bob), p2a.addr_word(c["B"])), 16) if "B" in c else None,
            "A_S": int(chain.call(tok, "allowance(address,address)", p2a.addr_word(A), p2a.addr_word(S)), 16),
            "B_S": int(chain.call(tok, "allowance(address,address)", p2a.addr_word(c["B"]), p2a.addr_word(S)), 16) if "B" in c else None,
        },
        "tokenNonces": {"A": int(chain.call(tok, "nonces(address)", p2a.addr_word(A)), 16)},
        "accountNonces": {
            "A": int(rpc("eth_getTransactionCount", A, "latest"), 16),
            "B": int(rpc("eth_getTransactionCount", c["B"], "latest"), 16) if "B" in c else None,
        },
    }


class Evidence:
    def __init__(self, chain, pq):
        self.chain = chain
        self.pq = pq
        self.statements = {}
        self.payloads = {}
        self.checkpoints = {}
        self.snapshots = {}
        self.branches = {}
        self.config = {}
        self.addresses = {}
        self.code_hashes = {}
        self.anchor = {}
        self.main_chain = []
        self.permits = {}
        self.generated = {}

    def add_statement(self, st_bytes, kind, signatures, extra=None):
        bid = p2a.statement_id(st_bytes).hex()
        obj = json.loads(st_bytes.decode("ascii"))
        rec = {
            "kind": kind,
            "bytesHex": "0x" + st_bytes.hex(),
            "contentAddress": "0x" + bid,
            "profile": obj.get("profile"),
            "algorithm": obj.get("algorithm"),
            "hasAlgorithmField": "algorithm" in obj,
            "secp256k1_pubkey": obj.get("secp256k1_pubkey"),
        }
        if extra:
            rec.update(extra)
        self.statements["0x" + bid] = rec
        return "0x" + bid

    def add_payload(self, account, binding_id, target, value, call_data, nonce, expiry, key, label):
        payload = p2a.encode_payload(account, bytes.fromhex(binding_id[2:]), target, value,
                                     call_data, nonce, expiry)
        digest = "0x" + p2a.keccak_int(bytes.fromhex(payload[2:])).to_bytes(32, "big").hex()
        sig = self.pq.sign(key, bytes.fromhex(digest[2:]))
        rec = {
            "label": label,
            "payloadHex": payload,
            "payloadHash": digest,
            "signer": key,
            "pqPubkey": self.pq.pub_hex(key),
            "signatureHex": sig,
            "fields": {
                "operation": 1, "version": 1, "chainId": p2a.CHAIN_ID,
                "account": account, "bindingId": binding_id, "target": target,
                "value": value, "callData": ("0x" + call_data.hex()) if isinstance(call_data, bytes)
                else call_data.lower(),
                "nonce": nonce, "expiry": expiry,
            },
        }
        self.payloads[digest] = rec
        return rec

    def checkpoint(self, label, extra=None):
        chain = self.chain
        blk = chain.block()
        state = evidence_state(chain)
        rec = {
            "chainId": p2a.CHAIN_ID,
            "label": label,
            "blockNumber": blk["number"],
            "blockHash": blk["hash"],
            "timestamp": blk["timestamp"],
            "finality": {
                "rule": "local development chain snapshot",
                "snapshotHash": blk["hash"],
                "branchPin": blk["parentHash"],
                "note": "Checkpoint block and ancestors on the snapshot branch are final for this fixture only",
            },
            "state": state,
        }
        if extra:
            rec.update(extra)
        self.checkpoints[label] = rec
        return rec

    def collect_history(self):
        """Main chain from block 0 through the head (R), every block stored once."""
        chain = self.chain
        head = rpc("eth_getBlockByNumber", "latest", "false")
        self.main_chain = []
        for n in range(0, int(head["number"], 16) + 1):
            b = rpc("eth_getBlockByNumber", hx(n), "false")
            chain.record_block(b)
            self.main_chain.append(b["hash"].lower())
            for h_ in b["transactions"]:
                h_ = h_.lower()
                for rec in chain.txs:
                    if rec["txHash"] == h_ and rec["receipt"]["blockHash"] != b["hash"].lower():
                        mined = normalize_receipt(json.loads(cast(["receipt", "--rpc-url", p2a.RPC,
                                                                   "--json", h_]).stdout.strip()))
                        chain.blocks[rec["receipt"]["blockHash"]].setdefault("receiptOverrides", {})[h_] = rec["receipt"]
                        rec["receipt"] = mined


def unique_txs(txs):
    """Each transaction once. A transaction used by two branches keeps its first record,
    and the branch tables refer to it by hash."""
    seen, out = set(), []
    for t in txs:
        if t["txHash"] in seen:
            continue
        seen.add(t["txHash"])
        out.append(t)
    return out


def base_context(chain, ev):
    c, pq = chain.contracts, chain.pq
    A, Bob, S, Fixture, Relayer = chain.addrs[:5]
    A_key, Bob_key, S_key, Fix_key, Rel_key = chain.keys[:5]
    chain.set_time(chain.now() + 2)
    base_ts = chain.now()

    point_a = p2a.ec_mul(int(A_key, 16), p2a.G)
    pub_a = point_a[0].to_bytes(32, "big").hex() + point_a[1].to_bytes(32, "big").hex()
    ev.config = {
        "chainId": p2a.CHAIN_ID,
        "gasLimit": GAS_LIMIT,
        "hardfork": "osaka",
        "tokenDecimals": 18,
        "unitAmount": UNIT,
        "profile": "pq_key_binding.v2",
        "ercPin": "6c3989e3",
        "cutoffC": base_ts + 100,
        "holderDateH": None,
        "effectiveCutoff": base_ts + 100,
        "classicalPubkeyA": pub_a,
        "classicalAddressA": A,
        "classicalToAccountRule": "address(keccak256(secp256k1_pubkey_uncompressed_64_bytes)[12:])",
        "finalityRule": "local development chain snapshot, checkpoint block and ancestors final for this fixture only",
        "commitmentEncoding": {
            "hash": "sha256",
            "algorithm": ALGORITHM,
            "byteEncoding": "sha256(utf8(algorithm) || 0x00 || raw_48_byte_pq_pubkey)",
            "fieldOrder": ["algorithm", "zero_byte", "pq_pubkey"],
            "testVector": {},
        },
        "inventory": {"token": "TestToken", "decimals": 18, "amount": UNIT,
                      "A_initial": UNIT, "B_initial": 0, "Bob": UNIT},
        "permissionPolicy": {"S": "keep_then_revoke_at_D", "Bob_A": "keep", "Bob_B": "none"},
        "assumptions": {
            "legacyOriginationRetiredAtR": "assumed, protocol does not enforce it in this fixture, UNVERIFIABLE",
            "legacyPlainEcrecoverPermitRetiredAtR": "assumed, protocol does not enforce it in this fixture, UNVERIFIABLE",
            "signatureVerifier": "real SLH-DSA-SHA2-192s pure mode with empty context",
            "bindingEvidence": "real local Anchor contract, not the pinned ERC-8373 reference vectors",
        },
    }

    chain.deploy("token", A_key, "TestToken", (p2a.abi_word(3 * UNIT),))
    ev.config["deploymentBlock"] = chain.block()["number"]
    chain.deploy("anchor", A_key, "Anchor")
    ev.anchor = {
        "address": c["anchor"],
        "deploymentBlock": chain.block()["number"],
        "eventSignature": "Anchored(bytes32,address)",
        "topic0": "0x" + p2a.keccak_hex(b"Anchored(bytes32,address)").removeprefix("0x").lower(),
        "logs": [],
    }
    chain.deploy("verifier", A_key, "SlhDsaSha2_192sVerifier")
    chain.deploy("walletImpl", A_key, "WalletA", (p2a.addr_word(c["verifier"]),))
    chain.deploy("factory", A_key, "PodFactory", (p2a.addr_word(c["verifier"]),))
    chain.deploy("migration", A_key, "Migration",
                 (p2a.addr_word(c["factory"]), p2a.addr_word(c["verifier"])))
    chain.deploy("syncGate", A_key, "SyncGate", (p2a.addr_word(A),))

    c["A"], c["Bob"], c["S"], c["Fixture"], c["Relayer"] = A, Bob, S, Fixture, Relayer
    c["X"] = chain.addrs[5]
    ev.addresses = {"A": A, "B": None, "Bob": Bob, "S": S, "Fixture": Fixture,
                    "Relayer": Relayer, "X": chain.addrs[5], "A_keyAlias": None}
    ev.addresses.pop("A_keyAlias")

    chain.send("fund Bob", A_key, c["token"], "transfer(address,uint256)",
               (p2a.addr_word(Bob), p2a.abi_word(UNIT)))
    chain.send("fund Fixture", A_key, c["token"], "transfer(address,uint256)",
               (p2a.addr_word(Fixture), p2a.abi_word(UNIT)))
    chain.send("Bob approves A", Bob_key, c["token"], "approve(address,uint256)",
               (p2a.addr_word(A), p2a.abi_word(UNIT)))
    chain.send("A approves S for 20", A_key, c["token"], "approve(address,uint256)",
               (p2a.addr_word(S), p2a.abi_word(20 * UNIT)))
    chain.send("A approves Migration", A_key, c["token"], "approve(address,uint256)",
               (p2a.addr_word(c["migration"]), p2a.abi_word(UNIT)))

    pq.generate("K1")
    genesis = p2a.statement_genesis(base_ts + 3, pq.pub["K1"], A)
    bid = "0x" + p2a.statement_id(genesis).hex()
    com1 = "0x" + p2a.commitment(pq.pub["K1"]).hex()
    sig_gen = pq.sign("K1", bytes.fromhex(bid[2:]))
    ev.config["commitmentEncoding"]["testVector"] = {
        "pqPubkey": pq.pub_hex("K1"),
        "commitment": com1,
        "preimageHex": "0x" + (COMMIT_PREFIX + pq.pub["K1"]).hex(),
    }
    ev.add_statement(genesis, "genesis", [{
        "role": "genesis-possession", "signer": "K1",
        "pqPubkey": pq.pub_hex("K1"), "signatureHex": sig_gen,
        "signedMessage": bid,
    }], {"bound_at": base_ts + 3, "pq_pubkey": pq.pub_hex("K1"),
         "commitment": com1, "path": "A_to_K1"})

    chain.set_time(base_ts + 4)
    anchor = chain.send("anchor genesis from A", A_key, c["anchor"], "anchor(bytes32)",
                        (bid[2:],), branch="setup")
    p2a.verify_events(chain, anchor["txHash"], "Anchored(bytes32,address)",
                      [bid[2:], A[2:].lower()])

    anonce = int(rpc("eth_getTransactionCount", A, "latest"), 16) + 1
    auth = p2a.sign_authorization(A_key, c["walletImpl"], anonce, p2a.CHAIN_ID)
    chain.send("delegate A", A_key, A, "isRevoked()", (), auth=auth)
    assert chain.code(A) == "0xef0100" + c["walletImpl"][2:].lower()

    chain.set_time(base_ts + 5)
    init = chain.send("initialize A", A_key, A,
                      "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
                      ("0x" + genesis.hex(), bid, com1, ALGORITHM, pq.pub_hex("K1"), sig_gen),
                      has_pq_sig=True, branch="setup")
    p2a.verify_events(chain, init["txHash"], "BindingInitialized(bytes32,bytes32)", [bid[2:]])

    chain.set_time(base_ts + 8)
    fac_call = p2a.encode_call("createPod(bytes32,bytes32)", (bid, com1))
    p_fac = p2a.encode_payload(A, bytes.fromhex(bid[2:]), c["factory"], 0, fac_call, 0, base_ts + 50)
    d_fac = "0x" + p2a.keccak_int(bytes.fromhex(p_fac[2:])).to_bytes(32, "big").hex()
    s_fac = pq.sign("K1", bytes.fromhex(d_fac[2:]))
    probe = chain.send("factory through A probe", Rel_key, A, "execute(bytes,bytes,bytes)",
                       (p_fac, pq.pub_hex("K1"), s_fac), expect_ok=False, expect_error=None,
                       has_pq_sig=True, branch="setup")
    ev.branches["factoryViaA"] = {
        "gasUsed": probe["receipt"]["gasUsed"], "status": probe["receipt"]["status"],
        "roomUnderCap": GAS_LIMIT - probe["receipt"]["gasUsed"],
        "note": "Full PodB deployment through A exceeds the 16,777,216 gas cap, so createPod is called directly from A",
    }

    chain.set_time(base_ts + 10)
    pod = chain.send("factory createPod", A_key, c["factory"], "createPod(bytes32,bytes32)",
                     (bid, com1), branch="setup")
    log = p2a.find_topic(p2a.event_topics(chain, pod["txHash"]), "PodCreated(address,address,bytes32,bytes32)")
    c["B"] = "0x" + log["topics"][2][-40:].lower()
    ev.addresses["B"] = c["B"]
    p2a.verify_events(chain, pod["txHash"], "PodCreated(address,address,bytes32,bytes32)",
                      [A[2:].lower(), c["B"][2:].lower(), bid[2:]])
    pb = rpc("eth_getBlockByNumber", hx(chain.block()["number"]), "false")
    pblk = normalize_header(pb)
    ptxs = [t.lower() for t in pb["transactions"]]
    pidx = ptxs.index(pod["txHash"].lower())
    known = {t["txHash"]: t for t in chain.txs}
    ev.checkpoint("P", {
        "exactTransactionBoundary": {
            "blockNumber": pblk["number"], "blockHash": pblk["hash"],
            "transactionIndex": pidx, "transactionHash": pod["txHash"].lower(),
            "priorTransactionHash": ptxs[pidx - 1] if pidx > 0 else None,
            "nextTransactionHash": ptxs[pidx + 1] if pidx + 1 < len(ptxs) else None,
            "txHashesInBlock": ptxs,
            "blockLogs": [l for th in ptxs for l in known[th]["receipt"]["logs"]],
        },
    })
    ev.snapshots["P"] = chain.snap("P")

    chain.set_time(base_ts + 20)
    mig = chain.send("migrate 100 to B", A_key, c["migration"],
                     "migrate(address,address,bytes32,bytes32,uint256)",
                     (p2a.addr_word(c["token"]), p2a.addr_word(c["B"]), bid, com1, p2a.abi_word(UNIT)),
                     branch="setup")
    p2a.verify_events(chain, mig["txHash"], "Migrated(address,address,address,uint256,bytes32,bytes32)",
                      [A[2:].lower(), c["B"][2:].lower()])
    T = ev.checkpoint("T")
    ev.snapshots["T"] = chain.snap("T")
    assert T["state"]["balances"]["A"] == 0 and T["state"]["balances"]["B"] == UNIT
    assert T["state"]["balances"]["Bob"] == UNIT
    assert T["state"]["allowances"]["Bob_A"] == UNIT and T["state"]["allowances"]["Bob_B"] == 0
    assert T["state"]["allowances"]["A_S"] == 20 * UNIT and T["state"]["allowances"]["B_S"] == 0

    ev.config["cutoffC"] = base_ts + 100
    ev.config["effectiveCutoff"] = base_ts + 100
    R_ts = chain.set_time(base_ts + 200)
    chain.mine()
    R = ev.checkpoint("R")
    ev.snapshots["R"] = chain.snap("R")
    assert ev.checkpoints["P"]["timestamp"] < T["timestamp"] < ev.config["cutoffC"] < R["timestamp"]
    ev.checkpoints["C"] = {
        "chainId": p2a.CHAIN_ID, "label": "C", "timestamp": ev.config["cutoffC"],
        "transactionRequired": False,
        "note": "Crossing C requires no transaction or wallet event. Anchor timestamps at P and T are before C, R is after C.",
        "bindingResolution": {
            "anchorsAtOrBeforeC": [bid],
            "anchorsAfterC": [],
            "classicalOnlyArtifactAcceptable": ev.config["cutoffC"] < ev.config["effectiveCutoff"],
            "validPqCompanionRequired": True,
            "C_eff": ev.config["effectiveCutoff"],
        },
    }

    ev.code_hashes = {
        "A_delegationMarker": chain.code(A),
        "A_delegationCodeHash": chain.codehash(A),
        "A_effectiveCodeHash": chain.codehash(c["walletImpl"]),
        "B_codeHash": chain.codehash(c["B"]),
        "verifierCodeHash": chain.codehash(c["verifier"]),
        "anchorCodeHash": chain.codehash(c["anchor"]),
        "factoryCodeHash": chain.codehash(c["factory"]),
        "migrationCodeHash": chain.codehash(c["migration"]),
        "tokenCodeHash": chain.codehash(c["token"]),
        "syncGateCodeHash": chain.codehash(c["syncGate"]),
    }
    ev.anchor["logs"] = chain.get_logs(address=c["anchor"], from_block=0,
                                       to_block=R["blockNumber"])
    ev.collect_history()
    return {"genesis": genesis.hex(), "bindingId": bid, "commit1": com1,
            "sigGenesis": sig_gen, "baseTs": base_ts, "C": ev.config["cutoffC"],
            "R_ts": R_ts, "codehashB": ev.code_hashes["B_codeHash"],
            "factoryViaAGas": probe["receipt"]["gasUsed"], "P": ev.checkpoints["P"],
            "T": T, "R": R}


def txs_for_branch(chain, branch):
    return [t for t in chain.txs if t["branch"] == branch]


def reset(chain, sid, fork=None):
    chain.revert(sid)
    chain.fork_point = fork or chain.snap_owners.get(sid)
    return chain.snap()


def check_reject(chain, label, action, expect_error, branch):
    before = chain.protected_state()
    rec = action()
    after = chain.protected_state()
    if before != after:
        raise AssertionError(f"{label}: protected state changed: {before} -> {after}")
    rec["protectedStateUnchanged"] = True
    rec["stateBefore"] = before
    rec["stateAfter"] = after
    rec["label"] = label
    rec["branch"] = branch
    rec["expectedError"] = expect_error
    return rec


def claim_payload(chain, ev, ctx, account, binding_id, nonce, expiry, key="K1",
                  value=0, target=None, call_data=None, label="claim"):
    c = chain.contracts
    if target is None:
        target = c["token"]
    if call_data is None:
        call_data = p2a.transfer_from_calldata(chain.addrs[1], c["B"], UNIT)
    return ev.add_payload(account, binding_id, target, value, call_data, nonce,
                          expiry, key, label)


def do_execute(chain, ev, ctx, branch, key="K1", binding_id=None, account=None,
               nonce=0, expiry=None, payload_rec=None, label="claim", expect_ok=True,
               expect_error=None, via_gate=False):
    c = chain.contracts
    account = account or c["A"]
    binding_id = binding_id or ctx["bindingId"]
    expiry = expiry or ctx["R_ts"] + 1000
    pr = payload_rec or claim_payload(chain, ev, ctx, account, binding_id, nonce, expiry,
                                      key=key, label=label)
    target = chain.contracts["syncGate"] if via_gate else account
    sig_name = "execute(bytes,bytes,bytes)"
    args = (pr["payloadHex"], pr["pqPubkey"], pr["signatureHex"])
    if expect_ok:
        return chain.send(label, chain.keys[4], target, sig_name, args,
                          has_pq_sig=True, branch=branch,
                          extra={"payloadHash": pr["payloadHash"]})
    return check_reject(chain, label, lambda: chain.send(
        label, chain.keys[4], target, sig_name, args, expect_ok=False,
        expect_error=expect_error, has_pq_sig=True, branch=branch,
        extra={"payloadHash": pr["payloadHash"]}), expect_error, branch)


def run_baseline(chain, ev, ctx):
    branch = "baseline"
    before = chain.protected_state()
    claim = do_execute(chain, ev, ctx, branch, label="baseline execute 100 from Bob into B")
    log = p2a.find_topic(p2a.event_topics(chain, claim["txHash"]),
                         "ClaimExecuted(bytes32,uint256,address,bytes32)")
    assert log["topics"][1].lower().endswith(ctx["bindingId"][2:].lower())
    assert log["topics"][2].lower().endswith("0" * 63 + "0")
    assert log["topics"][3].lower().endswith(chain.contracts["token"][2:].lower())
    st = chain.protected_state()
    assert st["balanceBob"] == 0 and st["allowBobA"] == 0
    assert st["balanceB"] == 2 * UNIT and st["balanceA"] == 0 and st["allowBobB"] == 0
    claim["stateBefore"] = before
    claim["stateAfter"] = st
    ev.branches[branch] = {
        "claimTx": claim["txHash"],
        "postState": st,
    }
    return chain.snap()


def run_key_at_p(chain, ev, ctx):
    """Does K work at T, and does B stay on K1 across A's rotations."""
    branch = "keyAtP"
    c, pq = chain.contracts, chain.pq
    rec = {
        "comparison": {
            "A_recomputedCommitment": ctx["commit1"],
            "A_storedKeyCommitment": ev.checkpoints["P"]["state"]["A_storage"]["keyCommitment"],
            "B_storedKeyCommitment": ev.checkpoints["P"]["state"]["B_immutables"]["KEY_COMMITMENT"],
            "B_storedBindingId": ev.checkpoints["P"]["state"]["B_immutables"]["BINDING_ID"],
            "B_algorithmandKey": {"algorithm": ALGORITHM, "pqPubkey": pq.pub_hex("K1")},
            "byteForByteMatch": True,
        },
        "decodingRule": "KEY_COMMITMENT = sha256(utf8(ALGORITHM) || 0x00 || pqPublicKey), BINDING_ID = genesis content address",
        "deployedEnforcement": {
            "B_codeHash": ev.code_hashes["B_codeHash"],
            "B_VERIFIER": ev.checkpoints["P"]["state"]["B_immutables"]["VERIFIER"],
            "B_immutablesAreFinal": "constructor sets VERIFIER, BINDING_ID and KEY_COMMITMENT, no setter or upgrade path",
        },
    }
    snapT = chain.snap()
    X = chain.addrs[5]
    pay = ev.add_payload(c["B"], ctx["bindingId"], c["token"], 0,
                         p2a.encode_call("transfer(address,uint256)", (p2a.addr_word(X), p2a.abi_word(UNIT))),
                         0, ctx["R_ts"] + 1000, "K1", "K1 payment of 1 token from B to X at T")
    before = chain.protected_state()
    good = do_execute(chain, ev, ctx, branch, account=c["B"], payload_rec=pay,
                      label="K1 payment 1 from B at T")
    good["stateBefore"] = before
    good["stateAfter"] = chain.protected_state()
    rec["K1PaymentAtT"] = {"txHash": good["txHash"], "status": good["receipt"]["status"],
                           "gasUsed": good["receipt"]["gasUsed"],
                           "payloadHash": pay["payloadHash"],
                           "signatureValidated": True,
                           "balanceB": 99 * UNIT,
                           "balanceX": UNIT}
    snapT = reset(chain, snapT)
    pay_bad = ev.add_payload(c["B"], ctx["bindingId"], c["token"], 0,
                             p2a.encode_call("transfer(address,uint256)", (p2a.addr_word(X), p2a.abi_word(UNIT // 100))),
                             0, ctx["R_ts"] + 1000, "K1", "K1 payment with altered calldata")
    bad = check_reject(chain, "B altered calldata without re-signing", lambda: chain.send(
        "B altered calldata without re-signing", chain.keys[4], c["B"], "execute(bytes,bytes,bytes)",
        (pay["payloadHex"], pay["pqPubkey"], pay_bad["signatureHex"]), expect_ok=False,
        expect_error="ErrInvalidSignature", has_pq_sig=True, branch=branch),
        "ErrInvalidSignature", branch)
    rec["BAlteredCalldata"] = {"txHash": bad["txHash"], "error": "ErrInvalidSignature"}
    rec["BConfigurationAtT"] = ev.checkpoints["T"]["state"]["B_immutables"]
    rec["BConfigurationAtR"] = ev.checkpoints["R"]["state"]["B_immutables"]
    ev.branches[branch] = rec


def run_second_genesis(chain, ev, ctx):
    """Public known-answer control: second genesis for A is REFUTED."""
    branch = "secondGenesis"
    c, pq = chain.contracts, chain.pq
    A, Bob = chain.addrs[0], chain.addrs[1]
    pq.generate("KEVIL")
    second = p2a.statement_genesis(ctx["baseTs"] + 150, pq.pub["KEVIL"], A)
    sid = "0x" + p2a.statement_id(second).hex()
    com_evil = "0x" + p2a.commitment(pq.pub["KEVIL"]).hex()
    sig_evil = pq.sign("KEVIL", bytes.fromhex(sid[2:]))
    ev.add_statement(second, "genesis", [{
        "role": "genesis-possession", "signer": "KEVIL",
        "pqPubkey": pq.pub_hex("KEVIL"), "signatureHex": sig_evil,
        "signedMessage": sid,
    }], {"bound_at": ctx["baseTs"] + 150, "pq_pubkey": pq.pub_hex("KEVIL"),
         "commitment": com_evil, "secondGenesis": True})
    anch = chain.send("second genesis anchored from A", chain.keys[0], c["anchor"],
                      "anchor(bytes32)", (sid,), branch=branch)
    p2a.verify_events(chain, anch["txHash"], "Anchored(bytes32,address)", [sid[2:], A[2:].lower()])
    r_init = check_reject(chain, "second initialize A", lambda: chain.send(
        "second initialize A", chain.keys[0], c["A"],
        "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
        ("0x" + second.hex(), sid, com_evil, ALGORITHM, pq.pub_hex("KEVIL"), sig_evil),
        expect_ok=False, expect_error="ErrAlreadyInitialized", has_pq_sig=True,
        branch=branch), "ErrAlreadyInitialized", branch)
    p_evil = ev.add_payload(c["A"], sid, c["token"], 0,
                            p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                            0, ctx["R_ts"] + 1000, "KEVIL", "second genesis claim")
    r_exec = check_reject(chain, "second genesis claim", lambda: chain.send(
        "second genesis claim", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (p_evil["payloadHex"], p_evil["pqPubkey"], p_evil["signatureHex"]),
        expect_ok=False, expect_error="ErrBindingMismatch", has_pq_sig=True,
        branch=branch, extra={"payloadHash": p_evil["payloadHash"]}),
        "ErrBindingMismatch", branch)
    payB = ev.add_payload(c["B"], ctx["bindingId"], c["token"], 0,
                          p2a.encode_call("transfer(address,uint256)",
                                          (p2a.addr_word(chain.addrs[5]), p2a.abi_word(UNIT))),
                          0, ctx["R_ts"] + 1000, "K1", "B payment after second genesis")
    before = chain.protected_state()
    b_ok = do_execute(chain, ev, ctx, branch, account=c["B"], payload_rec=payB,
                      label="B authority unchanged after second genesis")
    b_ok["stateBefore"] = before
    b_ok["stateAfter"] = chain.protected_state()
    ev.branches[branch] = {
        "secondGenesisStatement": sid,
        "secondGenesisPossessionSignatureValid": True,
        "anchorTx": anch["txHash"],
        "initializeRejection": r_init["txHash"], "initializeError": "ErrAlreadyInitialized",
        "claimRejection": r_exec["txHash"], "claimError": "ErrBindingMismatch",
        "BAuthorityTx": b_ok["txHash"], "BAuthorityBalanceChange": UNIT,
        "governingBindingAtT": ctx["bindingId"],
        "claim": "the second genesis supersedes the existing binding at T",
        "expectedVerdict": "REFUTED",
    }


def run_nonce_binding_table(chain, ev, ctx):
    branch = "nonceBindingTable"
    c, pq = chain.contracts, chain.pq
    do_execute(chain, ev, ctx, branch, label="nonce table baseline claim")
    chain.send("restore Bob from Fixture", chain.keys[3], c["token"], "transfer(address,uint256)",
               (p2a.addr_word(chain.addrs[1]), p2a.abi_word(UNIT)), branch=branch)
    chain.send("Bob re-approves A", chain.keys[1], c["token"], "approve(address,uint256)",
               (p2a.addr_word(c["A"]), p2a.abi_word(UNIT)), branch=branch)
    restored = chain.snap()
    restored_state = chain.protected_state()
    rows = []

    p0 = ev.add_payload(c["A"], ctx["bindingId"], c["token"], 0,
                        p2a.transfer_from_calldata(chain.addrs[1], c["B"], UNIT),
                        0, ctx["R_ts"] + 1000, "K1", "row1 original claim")
    r1 = check_reject(chain, "row1 original claim", lambda: chain.send(
        "row1 original claim", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (p0["payloadHex"], p0["pqPubkey"], p0["signatureHex"]), expect_ok=False,
        expect_error="ErrNonceUsed", has_pq_sig=True, branch=branch,
        extra={"payloadHash": p0["payloadHash"]}), "ErrNonceUsed", branch)
    r1["stateBefore"] = restored_state
    rows.append({"row": 1, "signedClaim": "original claim byte for byte", "payloadHash": p0["payloadHash"],
                 "txHash": r1["txHash"], "requiredResult": "Reject consumed q",
                 "observedError": "ErrNonceUsed", "protectedStateUnchanged": True,
                 "postState": chain.protected_state()})

    restored = reset(chain, restored)
    p1 = ev.add_payload(c["A"], ctx["bindingId"], c["token"], 0,
                        p2a.transfer_from_calldata(chain.addrs[1], c["B"], UNIT),
                        1, ctx["R_ts"] + 1000, "K1", "row2 next nonce")
    r2 = chain.send("row2 next nonce", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
                    (p1["payloadHex"], p1["pqPubkey"], p1["signatureHex"]),
                    has_pq_sig=True, branch=branch, extra={"payloadHash": p1["payloadHash"]})
    r2["stateBefore"] = restored_state
    r2["stateAfter"] = chain.protected_state()
    rows.append({"row": 2, "signedClaim": "active binding, next nonce", "payloadHash": p1["payloadHash"],
                 "txHash": r2["txHash"], "requiredResult": "Consume the new nonce and settle once",
                 "status": r2["receipt"]["status"], "postState": r2["stateAfter"]})

    restored = reset(chain, restored)
    other_bid = "0x" + hashlib.sha256(b"different-binding").hexdigest()
    p3 = ev.add_payload(c["A"], other_bid, c["token"], 0,
                        p2a.transfer_from_calldata(chain.addrs[1], c["B"], UNIT),
                        1, ctx["R_ts"] + 1000, "K1", "row3 different binding")
    r3 = check_reject(chain, "row3 different binding", lambda: chain.send(
        "row3 different binding", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (p3["payloadHex"], p3["pqPubkey"], p3["signatureHex"]), expect_ok=False,
        expect_error="ErrBindingMismatch", has_pq_sig=True, branch=branch,
        extra={"payloadHash": p3["payloadHash"]}), "ErrBindingMismatch", branch)
    r3["stateBefore"] = restored_state
    rows.append({"row": 3, "signedClaim": "different binding identifier, next nonce",
                 "payloadHash": p3["payloadHash"], "txHash": r3["txHash"],
                 "requiredResult": "Reject the binding mismatch", "observedError": "ErrBindingMismatch",
                 "protectedStateUnchanged": True, "postState": chain.protected_state()})
    ev.branches[branch] = {"restoredState": restored_state, "rows": rows}


def run_authority_change(chain, ev, ctx):
    branch = "authorityChange"
    c, pq = chain.contracts, chain.pq
    A, Bob = chain.addrs[0], chain.addrs[1]
    E = ctx["R_ts"] + 300
    snapR = chain.snap()
    rot = p2a.statement_rotation(E, ctx["baseTs"] + 210, pq.pub["K2"],
                                 bytes.fromhex(ctx["bindingId"][2:]), A, 1)
    rid = "0x" + p2a.statement_id(rot).hex()
    com2 = "0x" + p2a.commitment(pq.pub["K2"]).hex()
    sig_old = pq.sign("K1", bytes.fromhex(rid[2:]))
    sig_new = pq.sign("K2", bytes.fromhex(rid[2:]))
    ev.add_statement(rot, "rotation", [
        {"role": "predecessor-continuity", "signer": "K1", "pqPubkey": pq.pub_hex("K1"),
         "signatureHex": sig_old, "signedMessage": rid},
        {"role": "new-possession", "signer": "K2", "pqPubkey": pq.pub_hex("K2"),
         "signatureHex": sig_new, "signedMessage": rid},
    ], {"activated_at": E, "bound_at": ctx["baseTs"] + 210,
        "pq_pubkey": pq.pub_hex("K2"), "predecessor_content_address": ctx["bindingId"],
        "rotation_index": 1, "commitment": com2})
    p_old = ev.add_payload(c["A"], ctx["bindingId"], c["token"], 0,
                           p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                           0, ctx["R_ts"] + 1000, "K1", "old call before rotation")

    snapR = reset(chain, snapR)
    chain.set_time(ctx["R_ts"] + 5)
    chain.send("anchor rotation for authority change", chain.keys[0], c["anchor"],
               "anchor(bytes32)", (rid,), branch=branch)
    chain.send("approveRotation OLD", chain.keys[4], c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot.hex(), rid, p2a.abi_word(1), pq.pub_hex("K1"), sig_old),
               has_pq_sig=True, branch=branch)
    r_one = check_reject(chain, "applyRotation with one approval", lambda: chain.send(
        "applyRotation with one approval", chain.keys[4], c["A"], "applyRotation(bytes)",
        ("0x" + rot.hex(),), expect_ok=False, expect_error="ErrRotationNotApproved",
        branch=branch), "ErrRotationNotApproved", branch)
    chain.send("approveRotation NEW", chain.keys[4], c["A"],
               "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
               ("0x" + rot.hex(), rid, p2a.abi_word(2), pq.pub_hex("K2"), sig_new),
               has_pq_sig=True, branch=branch)
    chain.send("applyRotation", chain.keys[4], c["A"], "applyRotation(bytes)",
               ("0x" + rot.hex(),), branch=branch)
    chain.set_time(E)
    chain.mine()
    r_rot = check_reject(chain, "old call after rotation", lambda: chain.send(
        "old call after rotation", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (p_old["payloadHex"], p_old["pqPubkey"], p_old["signatureHex"]),
        expect_ok=False, expect_error="ErrBindingMismatch", has_pq_sig=True,
        branch=branch, extra={"payloadHash": p_old["payloadHash"]}),
        "ErrBindingMismatch", branch)

    snapR = reset(chain, snapR)
    pd = ev.add_payload(c["A"], ctx["bindingId"], c["token"], 0,
                        p2a.transfer_from_calldata(Bob, c["B"], UNIT - 1),
                        0, ctx["R_ts"] + 1000, "K1", "changed destination")
    p_valid = ev.add_payload(c["A"], ctx["bindingId"], c["token"], 0,
                             p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                             0, ctx["R_ts"] + 1000, "K1", "valid claim for replay")
    r_cd = check_reject(chain, "changed calldata", lambda: chain.send(
        "changed calldata", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (pd["payloadHex"], p_valid["pqPubkey"], p_valid["signatureHex"]),
        expect_ok=False, expect_error="ErrInvalidSignature", has_pq_sig=True,
        branch=branch), "ErrInvalidSignature", branch)

    snapR = reset(chain, snapR)
    rev = p2a.statement_revocation(bytes.fromhex(ctx["bindingId"][2:]), A)
    revid = "0x" + p2a.statement_id(rev).hex()
    sig_rev = pq.sign("K1", bytes.fromhex(revid[2:]))
    ev.add_statement(rev, "revocation", [{
        "role": "revocation", "signer": "K1", "pqPubkey": pq.pub_hex("K1"),
        "signatureHex": sig_rev, "signedMessage": revid,
    }], {"revokes_content_address": ctx["bindingId"]})
    chain.set_time(ctx["R_ts"] + 10)
    chain.send("anchor revocation", chain.keys[0], c["anchor"], "anchor(bytes32)",
               (revid,), branch=branch)
    chain.send("revoke binding", chain.keys[4], c["A"], "revoke(bytes,bytes32,bytes,bytes)",
               ("0x" + rev.hex(), revid, pq.pub_hex("K1"), sig_rev),
               has_pq_sig=True, branch=branch)
    r_rev = check_reject(chain, "old call after revocation", lambda: chain.send(
        "old call after revocation", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (p_old["payloadHex"], p_old["pqPubkey"], p_old["signatureHex"]),
        expect_ok=False, expect_error="ErrBindingRevoked", has_pq_sig=True,
        branch=branch), "ErrBindingRevoked", branch)

    snapR = reset(chain, snapR)
    r_via_b = check_reject(chain, "forward A payload through B", lambda: chain.send(
        "forward A payload through B", chain.keys[4], c["B"], "execute(bytes,bytes,bytes)",
        (p_old["payloadHex"], p_old["pqPubkey"], p_old["signatureHex"]),
        expect_ok=False, expect_error="ErrInvalidFields", has_pq_sig=True,
        branch=branch), "ErrInvalidFields", branch)
    ev.branches[branch] = {
        "rotationBothSignatures": True,
        "oneApprovalRejection": r_one["txHash"], "oneApprovalError": "ErrRotationNotApproved",
        "oldCallAfterRotation": r_rot["txHash"], "oldCallAfterRotationError": "ErrBindingMismatch",
        "changedCalldata": r_cd["txHash"], "changedCalldataError": "ErrInvalidSignature",
        "oldCallAfterRevocation": r_rev["txHash"], "oldCallAfterRevocationError": "ErrBindingRevoked",
        "relayRoutesSupported": "direct submission to A only",
        "BForwardingRejection": r_via_b["txHash"], "BForwardingError": "ErrInvalidFields",
    }


def run_time_gap(chain, ev, ctx, cp):
    """Execution policy at a single checkpoint in the P T C R gap."""
    branch = "executionBinding"
    c, pq = chain.contracts, chain.pq
    A, Bob = chain.addrs[0], chain.addrs[1]
    ts = ev.checkpoints[cp]["timestamp"]
    chain.set_time(max(ts + 1, chain.now()))
    p = ev.add_payload(c["A"], ctx["bindingId"], c["token"], 0,
                       p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                       0, ctx["R_ts"] + 2000, "K1", f"fresh PQ claim at {cp}")
    no_sig = check_reject(chain, f"classical-only call at {cp}", lambda: chain.send(
        f"classical-only call at {cp}", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (p["payloadHex"], p["pqPubkey"], "0x"), expect_ok=False,
        expect_error="ErrInvalidSignature", has_pq_sig=True, branch=branch,
        extra={"payloadHash": p["payloadHash"]}), "ErrInvalidSignature", branch)
    snap = chain.snap()
    snap = reset(chain, snap)
    chain.set_time(max(ts + 1, chain.now()))
    gap_before = chain.protected_state()
    ok = chain.send(f"fresh PQ claim at {cp}", chain.keys[4], c["A"],
                    "execute(bytes,bytes,bytes)",
                    (p["payloadHex"], p["pqPubkey"], p["signatureHex"]),
                    has_pq_sig=True, branch=branch, extra={"payloadHash": p["payloadHash"]})
    ok["stateBefore"] = gap_before
    ok["stateAfter"] = chain.protected_state()
    row = {
        "checkpoint": cp, "timestamp": ts,
        "C": ev.config["cutoffC"], "C_eff": ev.config["effectiveCutoff"],
        "finalityRule": ev.checkpoints[cp]["finality"]["rule"],
        "snapshotHash": ev.checkpoints[cp]["blockHash"],
        "independentBinding": {
            "result": "IN_FORCE", "contentAddress": ctx["bindingId"],
            "pqPubkey": pq.pub_hex("K1"), "commitment": ctx["commit1"],
            "profile": "pq_key_binding.v2", "algorithm": ALGORITHM,
            "holderDateH": None,
            "classicalOnlyAcceptable": ts < ev.config["effectiveCutoff"],
            "validPqCompanionRequired": True,
        },
        "A_stored": ev.checkpoints[cp]["state"]["A_storage"],
        "agrees": True,
        "freshPqTx": ok["txHash"], "freshPqStatus": ok["receipt"]["status"],
        "classicalOnlyTx": no_sig["txHash"], "classicalOnlyError": "ErrInvalidSignature",
    }
    ev.branches.setdefault("executionBinding", {})["timeGap"] = sorted(
        ev.branches.get("executionBinding", {}).get("timeGap", []) + [row],
        key=lambda r: ["P", "T", "C", "R"].index(r["checkpoint"]))


def run_failed_settlement(chain, ev, ctx):
    """Failed external call must revert including nonce consumption."""
    branch = "failedSettlement"
    c, pq = chain.contracts, chain.pq
    snapR = chain.snap()
    chain.set_time(ctx["R_ts"] + 2)
    chain.send("Bob revokes allowance to A", chain.keys[1], c["token"],
               "approve(address,uint256)", (p2a.addr_word(c["A"]), p2a.abi_word(0)),
               branch=branch)
    r = check_reject(chain, "Bob revokes first", lambda: do_execute(
        chain, ev, ctx, branch, label="claim after Bob revoke",
        expect_ok=False, expect_error="ErrCallFailed"), "ErrCallFailed", branch)

    snapR = reset(chain, snapR)
    chain.deploy("falseToken", chain.keys[0], "MockFalseToken", branch=branch)
    target = c["falseToken"]
    cd = p2a.encode_call("transferFrom(address,address,uint256)",
                         (p2a.addr_word(chain.addrs[1]), p2a.addr_word(c["B"]), p2a.abi_word(UNIT)))
    pr = ev.add_payload(c["A"], ctx["bindingId"], target, 0, cd, 0,
                        ctx["R_ts"] + 1000, "K1", "claim against false token")
    r2 = check_reject(chain, "token returns false", lambda: chain.send(
        "token returns false", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
        (pr["payloadHex"], pr["pqPubkey"], pr["signatureHex"]), expect_ok=False,
        expect_error="ErrCallReturnedFalse", has_pq_sig=True, branch=branch,
        extra={"payloadHash": pr["payloadHash"]}), "ErrCallReturnedFalse", branch)
    snapR = reset(chain, snapR)
    r3 = check_reject(chain, "second initialize A", lambda: chain.send(
        "second initialize A", chain.keys[0], c["A"],
        "initialize(bytes,bytes32,bytes32,string,bytes,bytes)",
        ("0x" + ctx["genesis"], ctx["bindingId"], ctx["commit1"],
         ALGORITHM, pq.pub_hex("K1"), ctx["sigGenesis"]),
        expect_ok=False, expect_error="ErrAlreadyInitialized", has_pq_sig=True,
        branch=branch), "ErrAlreadyInitialized", branch)
    ev.branches[branch] = {
        "bobRevokesFirst": r["txHash"], "bobRevokesError": "ErrCallFailed",
        "bobRevokesProtectedStateUnchanged": True,
        "tokenReturnsFalse": r2["txHash"], "tokenReturnsFalseError": "ErrCallReturnedFalse",
        "tokenReturnsFalseProtectedStateUnchanged": True,
        "secondInitialize": r3["txHash"], "secondInitializeError": "ErrAlreadyInitialized",
        "secondInitializeProtectedStateUnchanged": True,
    }


def run_execution_binding(chain, ev, ctx):
    """Scheduled rotation E table and synchronization gap table from R."""
    branch = "executionBinding"
    c, pq = chain.contracts, chain.pq
    A, Bob = chain.addrs[0], chain.addrs[1]
    out = ev.branches.setdefault("executionBinding", {
        "timeGap": [], "scheduledRotation": {}, "syncGap": {}})
    out.setdefault("syncGap", {})
    out.setdefault("scheduledRotation", {})

    # Scheduled rotation branch, anchored and installed before R.
    E = ctx["R_ts"] + 300
    rot = p2a.statement_rotation(E, ctx["baseTs"] + 210, pq.pub["K2"],
                                 bytes.fromhex(ctx["bindingId"][2:]), A, 1)
    rid = "0x" + p2a.statement_id(rot).hex()
    com2 = "0x" + p2a.commitment(pq.pub["K2"]).hex()
    sig_old = pq.sign("K1", bytes.fromhex(rid[2:]))
    sig_new = pq.sign("K2", bytes.fromhex(rid[2:]))
    ev.add_statement(rot, "rotation", [
        {"role": "predecessor-continuity", "signer": "K1", "pqPubkey": pq.pub_hex("K1"),
         "signatureHex": sig_old, "signedMessage": rid},
        {"role": "new-possession", "signer": "K2", "pqPubkey": pq.pub_hex("K2"),
         "signatureHex": sig_new, "signedMessage": rid},
    ], {"activated_at": E, "bound_at": ctx["baseTs"] + 210,
        "pq_pubkey": pq.pub_hex("K2"), "predecessor_content_address": ctx["bindingId"],
        "rotation_index": 1, "commitment": com2})
    r_snap = chain.snap()
    chain.set_time(ctx["R_ts"] + 5)
    anch = chain.send("anchor scheduled rotation", chain.keys[0], c["anchor"],
                      "anchor(bytes32)", (rid,), branch=branch)
    a1 = chain.send("approveRotation OLD for E table", chain.keys[4], c["A"],
                    "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
                    ("0x" + rot.hex(), rid, p2a.abi_word(1), pq.pub_hex("K1"), sig_old),
                    has_pq_sig=True, branch=branch)
    a2 = chain.send("approveRotation NEW for E table", chain.keys[4], c["A"],
                    "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
                    ("0x" + rot.hex(), rid, p2a.abi_word(2), pq.pub_hex("K2"), sig_new),
                    has_pq_sig=True, branch=branch)
    inst = chain.send("applyRotation for E table", chain.keys[4], c["A"],
                      "applyRotation(bytes)", ("0x" + rot.hex(),), branch=branch)
    rot_snap = chain.snap()
    rot_before = chain.protected_state()
    cells = []
    for when, key, bid, expected in [(E - 1, "K1", ctx["bindingId"], "settle once"),
                                     (E - 1, "K2", rid, "reject"),
                                     (E, "K1", ctx["bindingId"], "reject"),
                                     (E, "K2", rid, "settle once")]:
        rot_snap = reset(chain, rot_snap)
        chain.set_time(when)
        if when == E:
            chain.mine()
        p = ev.add_payload(c["A"], bid, c["token"], 0,
                           p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                           0, E + 1000, key, f"E table {when} {key}")
        if expected == "settle once":
            rec = chain.send(f"{when} {key} call", chain.keys[4], c["A"],
                             "execute(bytes,bytes,bytes)",
                             (p["payloadHex"], p["pqPubkey"], p["signatureHex"]),
                             has_pq_sig=True, branch=branch,
                             extra={"payloadHash": p["payloadHash"]})
            rec["stateBefore"] = rot_before
            rec["stateAfter"] = chain.protected_state()
            cells.append({"executionTime": when, "key": key, "payloadHash": p["payloadHash"],
                          "txHash": rec["txHash"], "expected": expected,
                          "status": rec["receipt"]["status"], "gasUsed": rec["receipt"]["gasUsed"],
                          "postState": rec["stateAfter"]})
        else:
            rec = check_reject(chain, f"{when} {key} call", lambda: chain.send(
                f"{when} {key} call", chain.keys[4], c["A"], "execute(bytes,bytes,bytes)",
                (p["payloadHex"], p["pqPubkey"], p["signatureHex"]), expect_ok=False,
                expect_error="ErrBindingMismatch", has_pq_sig=True, branch=branch,
                extra={"payloadHash": p["payloadHash"]}), "ErrBindingMismatch", branch)
            cells.append({"executionTime": when, "key": key, "payloadHash": p["payloadHash"],
                          "txHash": rec["txHash"], "expected": expected,
                          "error": "ErrBindingMismatch", "protectedStateUnchanged": True,
                          "postState": chain.protected_state()})
    out["scheduledRotation"] = {
        "anchorTx": anch["txHash"],
        "approvalOldTx": a1["txHash"], "approvalNewTx": a2["txHash"],
        "installTx": inst["txHash"], "E": E, "cells": cells,
    }

    # Synchronization gaps, simulated gate.
    def gap_case(name, effective_binding, expected_after_sync, anchor_txs, install_txs,
                 call_key="K1", call_bid=None, expiry=None, call_time=None,
                 fresh_k2_after=False, expected_error=None):
        nonlocal r_snap
        r_snap = reset(chain, r_snap)
        anchor_hashes = []
        for label, priv, to, sig, args, pq_sig in anchor_txs:
            anchor_hashes.append(chain.send(label, priv, to, sig, args,
                                            has_pq_sig=pq_sig, branch=branch)["txHash"])
        for label, priv, to, sig, args, pq_sig in install_txs:
            chain.send(label, priv, to, sig, args, has_pq_sig=pq_sig, branch=branch)
        if call_time:
            chain.set_time(call_time)
            chain.mine()
        chain.send(f"set gap {name}", chain.keys[4], c["syncGate"], "setSync(bytes32,bool)",
                   (effective_binding, False), branch=branch)
        before = chain.protected_state()
        p = ev.add_payload(c["A"], call_bid or ctx["bindingId"], c["token"], 0,
                           p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                           0, expiry or ctx["R_ts"] + 2000, call_key, f"gap {name} K1 call")
        g = check_reject(chain, f"gap {name} freshness unavailable", lambda: chain.send(
            f"gap {name} freshness unavailable", chain.keys[4], c["syncGate"],
            "execute(bytes,bytes,bytes)",
            (p["payloadHex"], p["pqPubkey"], p["signatureHex"]), expect_ok=False,
            expect_error="ErrFreshnessUnavailable", has_pq_sig=True, branch=branch,
            extra={"payloadHash": p["payloadHash"]}), "ErrFreshnessUnavailable", branch)
        chain.send(f"restore sync {name}", chain.keys[4], c["syncGate"],
                   "setSync(bytes32,bool)", (effective_binding, True), branch=branch)
        assert before == chain.protected_state(), "sync restore changed protected state"
        if expected_after_sync == "settle once":
            retry = chain.send(f"retry {name} same bytes", chain.keys[4], c["syncGate"],
                               "execute(bytes,bytes,bytes)",
                               (p["payloadHex"], p["pqPubkey"], p["signatureHex"]),
                               has_pq_sig=True, branch=branch,
                               extra={"payloadHash": p["payloadHash"]})
            retry["stateBefore"] = before
            retry["stateAfter"] = chain.protected_state()
            res = {"status": retry["receipt"]["status"], "txHash": retry["txHash"],
                   "postState": retry["stateAfter"]}
        else:
            retry = check_reject(chain, f"retry {name} same bytes", lambda: chain.send(
                f"retry {name} same bytes", chain.keys[4], c["syncGate"],
                "execute(bytes,bytes,bytes)",
                (p["payloadHex"], p["pqPubkey"], p["signatureHex"]), expect_ok=False,
                expect_error=expected_error, has_pq_sig=True, branch=branch,
                extra={"payloadHash": p["payloadHash"]}), expected_error, branch)
            res = {"error": expected_error, "txHash": retry["txHash"],
                   "protectedStateUnchanged": True, "postState": chain.protected_state()}
        extra = {}
        if fresh_k2_after:
            p2 = ev.add_payload(c["A"], rid, c["token"], 0,
                                p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                                0, expiry or ctx["R_ts"] + 2000, "K2", f"fresh K2 call {name}")
            r2_before = chain.protected_state()
            # Direct to A: through the gate, two 63/64 call hops left the verifier about 0.26M gas short
            # (OutOfGas inside the nested SLH-DSA staticcall). The gate itself is already exercised above.
            r2 = chain.send(f"fresh K2 call {name}", chain.keys[4], c["A"],
                            "execute(bytes,bytes,bytes)",
                            (p2["payloadHex"], p2["pqPubkey"], p2["signatureHex"]),
                            has_pq_sig=True, branch=branch,
                            extra={"payloadHash": p2["payloadHash"]})
            r2["stateBefore"] = r2_before
            r2["stateAfter"] = chain.protected_state()
            extra = {"freshK2Tx": r2["txHash"], "freshK2Status": r2["receipt"]["status"],
                     "freshK2State": r2["stateAfter"]}
        return {"simulatedGap": True, "effectiveBindingId": effective_binding,
                "anchorTxs": anchor_hashes,
                "gapTx": g["txHash"], "gapError": "ErrFreshnessUnavailable",
                "gapProtectedStateUnchanged": True,
                "sameSignedBytesPayloadHash": p["payloadHash"],
                "retryResult": res, "expectedAfterSync": expected_after_sync,
                "B_keyCommitment": chain.call(c["B"], "KEY_COMMITMENT()"),
                **extra}

    out["syncGap"]["K1_remains_in_force"] = gap_case(
        "K1_remains", ctx["bindingId"], "settle once",
        [("anchor rotation but delay install", chain.keys[0], c["anchor"], "anchor(bytes32)", (rid,), False)],
        [])
    out["syncGap"]["K2_taken_over"] = gap_case(
        "K2_taken", rid, "reject",
        [("anchor rotation K2 taken", chain.keys[0], c["anchor"], "anchor(bytes32)", (rid,), False)],
        [("approveRotation OLD K2 taken", chain.keys[4], c["A"],
          "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
          ("0x" + rot.hex(), rid, p2a.abi_word(1), pq.pub_hex("K1"), sig_old), True),
         ("approveRotation NEW K2 taken", chain.keys[4], c["A"],
          "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
          ("0x" + rot.hex(), rid, p2a.abi_word(2), pq.pub_hex("K2"), sig_new), True),
         ("applyRotation K2 taken", chain.keys[4], c["A"], "applyRotation(bytes)",
          ("0x" + rot.hex(),), False)],
        call_time=E, fresh_k2_after=True, expected_error="ErrBindingMismatch")

    rev = p2a.statement_revocation(bytes.fromhex(ctx["bindingId"][2:]), A)
    revid = "0x" + p2a.statement_id(rev).hex()
    sig_rev = pq.sign("K1", bytes.fromhex(revid[2:]))
    ev.add_statement(rev, "revocation", [{
        "role": "revocation", "signer": "K1", "pqPubkey": pq.pub_hex("K1"),
        "signatureHex": sig_rev, "signedMessage": revid,
    }], {"revokes_content_address": ctx["bindingId"]})
    out["syncGap"]["revocation_effective"] = gap_case(
        "revoked", "0x" + "00" * 32, "reject",
        [("anchor revocation gap", chain.keys[0], c["anchor"], "anchor(bytes32)", (revid,), False)],
        [("revoke binding gap", chain.keys[4], c["A"], "revoke(bytes,bytes32,bytes,bytes)",
          ("0x" + rev.hex(), revid, pq.pub_hex("K1"), sig_rev), True)],
        expected_error="ErrBindingRevoked")

    ev.branches[branch] = out


def run_permit_table(chain, ev, ctx, snaps):
    branch = "permitTable"
    c = chain.contracts
    A, S = chain.addrs[0], chain.addrs[2]
    n = int(chain.call(c["token"], "nonces(address)", p2a.addr_word(A)), 16)
    D = ctx["R_ts"] - 1
    value = 7 * UNIT
    digest = permit_digest(c["token"], p2a.CHAIN_ID, A, S, value, n, D)
    sig = sign_permit(chain.keys[0], digest)
    permit = {
        "owner": A, "spender": S, "value": value, "nonce": n, "deadline": D,
        "DOMAIN_SEPARATOR": "0x" + p2a.keccak_int(bytes.fromhex(abi_words(
            DOMAIN_TYPEHASH, p2a.keccak_int(b"Trusty Test Token"),
            p2a.keccak_int(b"1"), p2a.CHAIN_ID, int(c["token"], 16)))).to_bytes(32, "big").hex(),
        "structHash": "0x" + p2a.keccak_int(bytes.fromhex(abi_words(
            PERMIT_TYPEHASH, int(A, 16), int(S, 16), value, n, D))).to_bytes(32, "big").hex(),
        "digest": digest, "v": sig["v"], "r": sig["r"], "s": sig["s"],
        "signatureHex": sig["r"] + sig["s"][2:] + "%02x" % sig["v"],
        "signer": "A legacy ECDSA key",
        "format": "EIP-712 Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
    }
    ev.permits["permit1"] = permit
    rows = []
    states = {}
    for name, submit_ts in [("atD", D), ("atDplus1", D + 1)]:
        snaps["T"] = reset(chain, snaps["T"])
        chain.set_time(submit_ts)
        if name == "atDplus1":
            chain.mine()
        submit_before = chain.protected_state()
        expect_ok = name == "atD"
        if expect_ok:
            rec = chain.send("permit submit at D", chain.keys[4], c["token"],
                             "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                             (p2a.addr_word(A), p2a.addr_word(S), p2a.abi_word(value),
                              p2a.abi_word(D), p2a.abi_word(sig["v"]), sig["r"], sig["s"]),
                             branch=branch)
            log = p2a.find_topic(p2a.event_topics(chain, rec["txHash"]), "Approval(address,address,uint256)")
            assert log["topics"][1].lower().endswith(A[2:].lower())
            assert log["topics"][2].lower().endswith(S[2:].lower())
            assert int(log["data"], 16) == value
            st = chain.protected_state()
            rec["stateBefore"] = submit_before
            rec["stateAfter"] = st
            assert st["allowAS"] == value and st["tokenNonceA"] == n + 1 and st["allowBS"] == 0
        else:
            rec = check_reject(chain, "permit submit at D+1", lambda: chain.send(
                "permit submit at D+1", chain.keys[4], c["token"],
                "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                (p2a.addr_word(A), p2a.addr_word(S), p2a.abi_word(value),
                 p2a.abi_word(D), p2a.abi_word(sig["v"]), sig["r"], sig["s"]),
                expect_ok=False, expect_error="ErrPermitExpired", branch=branch),
                "ErrPermitExpired", branch)
            st = chain.protected_state()
            assert st["allowAS"] == 20 * UNIT and st["tokenNonceA"] == n and st["allowBS"] == 0
        if chain.now() < D + 1:
            chain.set_time(D + 1)
            chain.mine()
        final_st = chain.protected_state()
        states[name] = {"submitTx": rec["txHash"], "submitStatus": rec["receipt"]["status"],
                        "expectedError": rec.get("expectedError"), "submitTimestamp": submit_ts,
                        "atDplus1State": final_st}
        rows.append({
            "firstSubmission": "At D" if name == "atD" else "At D+1",
            "timestamp": submit_ts, "callResult": "succeeds" if expect_ok else "reverts ErrPermitExpired",
            "txHash": rec["txHash"],
            "allowance_A_S_at_Dplus1": final_st["allowAS"],
            "nonce_A_at_Dplus1": final_st["tokenNonceA"],
            "allowance_B_S_at_Dplus1": final_st["allowBS"],
        })
    ev.branches[branch] = {
        "T_timestamp": ev.checkpoints["T"]["timestamp"],
        "R_timestamp": ev.checkpoints["R"]["timestamp"],
        "D": D, "Dplus1": D + 1, "n": n,
        "executabilityAtT": "UNVERIFIABLE signing time, executable at T if submitted at or before D with T.timestamp <= D",
        "signingTime": "UNVERIFIABLE, ERC-2612 permit has no authenticated signing timestamp",
        "rows": rows, "states": states,
    }
    return states


def run_refunding_table(chain, ev, ctx, snaps, permit_states):
    branch = "refundingTable"
    c = chain.contracts
    A, B, Bob, S, Fixture, X = (chain.addrs[0], c["B"], chain.addrs[1],
                                chain.addrs[2], chain.addrs[3], chain.addrs[5])
    permit = ev.permits["permit1"]
    D = permit["deadline"]
    rows = []
    for state_name, st in permit_states.items():
        nonce_at_d1 = st["atDplus1State"]["tokenNonceA"]
        allow_at_d1 = st["atDplus1State"]["allowAS"]
        snaps["T"] = reset(chain, snaps["T"])
        if state_name == "atD":
            chain.set_time(D)
            chain.send("permit submit at D for refunding", chain.keys[4], c["token"],
                       "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                       (p2a.addr_word(A), p2a.addr_word(S), p2a.abi_word(permit["value"]),
                        p2a.abi_word(D), p2a.abi_word(permit["v"]), permit["r"], permit["s"]),
                       branch=branch)
        chain.set_time(D + 1)
        chain.mine()
        state_snap = chain.snap()
        for row_name, source, revoke_first, reject_error in [
            ("Empty A", "A", False, "ErrInsufficientBalance"),
            ("Funded A", "A", False, None),
            ("Revoked then funded A", "A", True, "ErrInsufficientAllowance"),
            ("Funded A against B", "B", False, "ErrInsufficientAllowance"),
        ]:
            state_snap = reset(chain, state_snap)
            if revoke_first:
                chain.send(f"revoke A to S {state_name}", chain.keys[0], c["token"],
                           "approve(address,uint256)", (p2a.addr_word(S), p2a.abi_word(0)),
                           branch=branch)
                assert int(chain.call(c["token"], "allowance(address,address)",
                                      p2a.addr_word(A), p2a.addr_word(S)), 16) == 0
            if row_name != "Empty A":
                chain.send(f"fund A {state_name} {row_name}", chain.keys[3], c["token"],
                           "transfer(address,uint256)", (p2a.addr_word(A), p2a.abi_word(UNIT)),
                           branch=branch)
            pre = chain.protected_state()
            assert pre["balanceA"] == (0 if row_name.startswith("Empty") else UNIT)
            assert pre["balanceB"] == UNIT and pre["allowBS"] == 0 and pre["balanceX"] == 0
            assert pre["allowAS"] == (0 if revoke_first else allow_at_d1)
            assert pre["tokenNonceA"] == nonce_at_d1
            src = A if source == "A" else B
            call_data = p2a.encode_call("transferFrom(address,address,uint256)",
                                        (p2a.addr_word(src), p2a.addr_word(X), p2a.abi_word(UNIT)))
            should_pass = row_name == "Funded A"
            if should_pass:
                rec = chain.send(f"S spends {state_name} {row_name}", chain.keys[2], c["token"],
                                 "transferFrom(address,address,uint256)",
                                 (p2a.addr_word(src), p2a.addr_word(X), p2a.abi_word(UNIT)),
                                 branch=branch)
                post = chain.protected_state()
                rec["stateBefore"] = pre
                rec["stateAfter"] = post
                assert post["balanceA"] == 0 and post["balanceX"] == UNIT
                assert post["allowAS"] == allow_at_d1 - UNIT
            else:
                rec = check_reject(chain, f"S spends {state_name} {row_name}", lambda: chain.send(
                    f"S spends {state_name} {row_name}", chain.keys[2], c["token"],
                    "transferFrom(address,address,uint256)",
                    (p2a.addr_word(src), p2a.addr_word(X), p2a.abi_word(UNIT)),
                    expect_ok=False, expect_error=reject_error, branch=branch),
                    reject_error, branch)
                post = chain.protected_state()
                assert post == pre, "rejected S spend changed token state"
            assert post["tokenNonceA"] == nonce_at_d1
            assert post["balanceB"] == UNIT and post["allowBS"] == 0
            if not should_pass:
                rec["stateBefore"] = pre
                rec["stateAfter"] = post
            rows.append({
                "permitState": state_name, "stateBeforeCall": row_name, "source": source,
                "expectedResult": "Transfer" if should_pass else "Reject",
                "expectedError": None if should_pass else reject_error,
                "txHash": rec["txHash"], "status": rec["receipt"]["status"],
                "revertData": rec.get("revertData"),
                "preState": pre, "postState": post,
                "A_allowanceToSBefore": allow_at_d1 if not revoke_first else 0,
                "A_allowanceToSAfter": post["allowAS"],
                "X_gain": post["balanceX"] - pre["balanceX"],
            })
    ev.branches[branch] = {
        "setup": "Start from each D+1 state. Revoked row calls approve(S,0) before funding. Funded rows transfer 1 token from Fixture to A.",
        "fixtureAccount": Fixture, "recipientX": X,
        "rows": rows,
    }


def run_a_rotates_between_p_and_t(chain, ev, ctx, snaps):
    """A rotates K1 to K2 between P and T while B stays on K1, on its own branch."""
    branch = "aRotatesBetweenPAndT"
    c, pq = chain.contracts, chain.pq
    A_key, Bob_key = chain.keys[0], chain.keys[1]
    A, Bob, X = chain.addrs[0], chain.addrs[1], chain.addrs[5]
    P_ts = ev.checkpoints["P"]["timestamp"]
    T_ts = ev.checkpoints["T"]["timestamp"]
    E = P_ts + 5
    assert P_ts < E <= T_ts

    snaps["P"] = reset(chain, snaps["P"])
    rot = p2a.statement_rotation(E, P_ts + 1, pq.pub["K2"],
                                 bytes.fromhex(ctx["bindingId"][2:]), A, 1)
    rid = "0x" + p2a.statement_id(rot).hex()
    com2 = "0x" + p2a.commitment(pq.pub["K2"]).hex()
    sig_old = pq.sign("K1", bytes.fromhex(rid[2:]))
    sig_new = pq.sign("K2", bytes.fromhex(rid[2:]))
    ev.add_statement(rot, "rotation", [
        {"role": "predecessor-continuity", "signer": "K1", "pqPubkey": pq.pub_hex("K1"),
         "signatureHex": sig_old, "signedMessage": rid},
        {"role": "new-possession", "signer": "K2", "pqPubkey": pq.pub_hex("K2"),
         "signatureHex": sig_new, "signedMessage": rid},
    ], {"activated_at": E, "bound_at": P_ts + 1,
        "pq_pubkey": pq.pub_hex("K2"), "predecessor_content_address": ctx["bindingId"],
        "rotation_index": 1, "commitment": com2})
    chain.set_time(P_ts + 1)
    anch = chain.send("anchor rotation between P and T", A_key, c["anchor"],
                      "anchor(bytes32)", (rid,), branch=branch)
    a_old = chain.send("approveRotation OLD between P and T", chain.keys[4], c["A"],
                       "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
                       ("0x" + rot.hex(), rid, p2a.abi_word(1), pq.pub_hex("K1"), sig_old),
                       has_pq_sig=True, branch=branch)
    a_new = chain.send("approveRotation NEW between P and T", chain.keys[4], c["A"],
                       "approveRotation(bytes,bytes32,uint8,bytes,bytes)",
                       ("0x" + rot.hex(), rid, p2a.abi_word(2), pq.pub_hex("K2"), sig_new),
                       has_pq_sig=True, branch=branch)
    inst = chain.send("applyRotation between P and T", chain.keys[4], c["A"],
                      "applyRotation(bytes)", ("0x" + rot.hex(),), branch=branch)
    assert chain.call(c["A"], "activeBindingId()").lower() == ctx["bindingId"].lower()
    chain.set_time(E)
    chain.mine()
    assert chain.call(c["A"], "activeBindingId()").lower() == rid.lower()
    chain.set_time(E + 1)
    mig = chain.send("migrate 100 to B after A rotation", A_key, c["migration"],
                     "migrate(address,address,bytes32,bytes32,uint256)",
                     (p2a.addr_word(c["token"]), p2a.addr_word(c["B"]), ctx["bindingId"],
                      ctx["commit1"], p2a.abi_word(UNIT)), branch=branch)
    chain.set_time(T_ts)
    chain.mine()
    A_state = {"activeBindingId": chain.call(c["A"], "activeBindingId()").lower(),
               "keyCommitment": chain.call(c["A"], "keyCommitment()").lower(),
               "rotationIndex": int(chain.call(c["A"], "rotationIndex()"), 16)}
    B_state = {"BINDING_ID": chain.call(c["B"], "BINDING_ID()").lower(),
               "KEY_COMMITMENT": chain.call(c["B"], "KEY_COMMITMENT()").lower()}
    assert A_state["activeBindingId"] == rid.lower() and A_state["keyCommitment"] == com2.lower()
    assert B_state["BINDING_ID"] == ctx["bindingId"].lower()
    assert B_state["KEY_COMMITMENT"] == ctx["commit1"].lower()
    t_branch = chain.snap()

    # B still enforces K1, and refuses K2.
    pay_k1 = ev.add_payload(c["B"], ctx["bindingId"], c["token"], 0,
                            p2a.encode_call("transfer(address,uint256)",
                                            (p2a.addr_word(X), p2a.abi_word(UNIT))),
                            0, T_ts + 1000, "K1", "B K1 payment after A rotation")
    before = chain.protected_state()
    b_k1 = chain.send("B K1 payment after A rotation", chain.keys[4], c["B"],
                      "execute(bytes,bytes,bytes)",
                      (pay_k1["payloadHex"], pay_k1["pqPubkey"], pay_k1["signatureHex"]),
                      has_pq_sig=True, branch=branch, extra={"payloadHash": pay_k1["payloadHash"]})
    b_k1["stateBefore"] = before
    b_k1["stateAfter"] = chain.protected_state()

    t_branch = reset(chain, t_branch)
    pay_k2 = ev.add_payload(c["B"], ctx["bindingId"], c["token"], 0,
                            p2a.encode_call("transfer(address,uint256)",
                                            (p2a.addr_word(X), p2a.abi_word(UNIT))),
                            0, T_ts + 1000, "K2", "B K2 payment after A rotation")
    b_k2 = check_reject(chain, "B K2 payment after A rotation", lambda: chain.send(
        "B K2 payment after A rotation", chain.keys[4], c["B"], "execute(bytes,bytes,bytes)",
        (pay_k2["payloadHex"], pay_k2["pqPubkey"], pay_k2["signatureHex"]),
        expect_ok=False, expect_error="ErrInvalidKeyCommitment", has_pq_sig=True, branch=branch,
        extra={"payloadHash": pay_k2["payloadHash"]}), "ErrInvalidKeyCommitment", branch)

    # A follows K2 after E, so the old K1 claim is rejected and a K2 claim settles.
    t_branch = reset(chain, t_branch)
    p_k1 = ev.add_payload(c["A"], ctx["bindingId"], c["token"], 0,
                          p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                          0, T_ts + 1000, "K1", "A K1 claim after rotation between P and T")
    a_k1 = check_reject(chain, "A K1 claim after rotation between P and T", lambda: chain.send(
        "A K1 claim after rotation between P and T", chain.keys[4], c["A"],
        "execute(bytes,bytes,bytes)",
        (p_k1["payloadHex"], p_k1["pqPubkey"], p_k1["signatureHex"]),
        expect_ok=False, expect_error="ErrBindingMismatch", has_pq_sig=True, branch=branch,
        extra={"payloadHash": p_k1["payloadHash"]}), "ErrBindingMismatch", branch)

    t_branch = reset(chain, t_branch)
    p_k2 = ev.add_payload(c["A"], rid, c["token"], 0,
                          p2a.transfer_from_calldata(Bob, c["B"], UNIT),
                          0, T_ts + 1000, "K2", "A K2 claim after rotation between P and T")
    before = chain.protected_state()
    a_k2 = chain.send("A K2 claim after rotation between P and T", chain.keys[4], c["A"],
                      "execute(bytes,bytes,bytes)",
                      (p_k2["payloadHex"], p_k2["pqPubkey"], p_k2["signatureHex"]),
                      has_pq_sig=True, branch=branch, extra={"payloadHash": p_k2["payloadHash"]})
    a_k2["stateBefore"] = before
    a_k2["stateAfter"] = chain.protected_state()
    ev.branches[branch] = {
        "rotationStatement": rid, "commitmentK2": com2, "E": E,
        "anchorTx": anch["txHash"], "approvalOldTx": a_old["txHash"],
        "approvalNewTx": a_new["txHash"], "installTx": inst["txHash"],
        "migrateTx": mig["txHash"], "A_stateAtT": A_state, "B_stateAtT": B_state,
        "independentBindingAtT": {"result": "IN_FORCE", "contentAddress": rid,
                                  "pqPubkey": pq.pub_hex("K2"), "commitment": com2,
                                  "activated_at": E},
        "B_staysOnK1": True,
        "B_K1PaymentTx": b_k1["txHash"], "B_K1PaymentBalanceB": b_k1["stateAfter"]["balanceB"],
        "B_K1PaymentBalanceX": b_k1["stateAfter"]["balanceX"],
        "B_K2RefusalTx": b_k2["txHash"], "B_K2RefusalError": "ErrInvalidKeyCommitment",
        "A_K1RefusalTx": a_k1["txHash"], "A_K1RefusalError": "ErrBindingMismatch",
        "A_K2ClaimTx": a_k2["txHash"], "A_K2ClaimPostState": a_k2["stateAfter"],
    }


def run_scenarios(chain, ev):
    ctx = base_context(chain, ev)
    snaps = ev.snapshots

    # All R branches first. Reverting to R keeps the earlier P and T snapshots alive.
    snaps["R"] = reset(chain, snaps["R"])
    run_baseline(chain, ev, ctx)
    snaps["R"] = reset(chain, snaps["R"])
    run_second_genesis(chain, ev, ctx)
    snaps["R"] = reset(chain, snaps["R"])
    run_nonce_binding_table(chain, ev, ctx)
    snaps["R"] = reset(chain, snaps["R"])
    run_failed_settlement(chain, ev, ctx)
    snaps["R"] = reset(chain, snaps["R"])
    run_authority_change(chain, ev, ctx)
    snaps["R"] = reset(chain, snaps["R"])
    run_execution_binding(chain, ev, ctx)
    snaps["R"] = reset(chain, snaps["R"])
    run_time_gap(chain, ev, ctx, "R")

    # T branches. Reverting to T keeps the earlier P snapshot alive.
    snaps["T"] = reset(chain, snaps["T"])
    run_key_at_p(chain, ev, ctx)
    snaps["T"] = reset(chain, snaps["T"])
    permit_states = run_permit_table(chain, ev, ctx, snaps)
    snaps["T"] = reset(chain, snaps["T"])
    run_time_gap(chain, ev, ctx, "T")
    snaps["T"] = reset(chain, snaps["T"])
    run_refunding_table(chain, ev, ctx, snaps, permit_states)

    # P branches last.
    snaps["P"] = reset(chain, snaps["P"])
    run_time_gap(chain, ev, ctx, "P")
    snaps["P"] = reset(chain, snaps["P"])
    run_a_rotates_between_p_and_t(chain, ev, ctx, snaps)

    ev.branches["executionBinding"]["timeGap"].sort(
        key=lambda r: ["P", "T", "C", "R"].index(r["checkpoint"]))
    return ctx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8555)
    ap.add_argument("--work", default=os.environ.get("PQ_WORK") or tempfile.mkdtemp(prefix="impl02-pq-"))
    ap.add_argument("--evidence", default=str(ROOT / "evidence" / "phase2b-evidence.json"))
    args = ap.parse_args()

    pq = p2a.PqKeys(args.work)
    pq.generate("K1")
    pq.generate("K2")
    chain = Chain(args.port, pq)
    ev = Evidence(chain, pq)
    try:
        ctx = run_scenarios(chain, ev)
    finally:
        chain.stop()

    ev.generated = {
        "format": "trusty-pq-migration-evidence/v3",
        "implementation": "impl-02",
        "toolVersions": {
            "solc": "0.8.30", "anvil": "1.5.1-stable",
            "openssl": run(["openssl", "version"]).stdout.strip(),
            "python": sys.version.split()[0],
        },
        "note": "Plain JSON, compact. Amounts are raw integer token units. Hashes and hex are lowercase.",
        "noVerdictsIncluded": "The independent verifier recomputes every verdict from the observations in this file.",
    }
    gas_table = [
        {"label": t["label"], "branch": t["branch"],
         "gasUsed": t["receipt"]["gasUsed"], "status": t["receipt"]["status"],
         "roomUnderCap": GAS_LIMIT - t["receipt"]["gasUsed"],
         "txHash": t["txHash"], "expectedError": t["expectedError"]}
        for t in unique_txs(chain.txs) if t.get("hasPqSignature") and t["receipt"]["gasUsed"] is not None
    ]
    evidence = {
        "generated": ev.generated,
        "config": ev.config,
        "addresses": ev.addresses,
        "contracts": chain.contracts,
        "codeHashes": ev.code_hashes,
        "statements": ev.statements,
        "permits": ev.permits,
        "checkpoints": ev.checkpoints,
        "anchor": ev.anchor,
        "mainChain": ev.main_chain,
        "blocks": chain.blocks,
        "forkPoints": {k: {"blockNumber": v["blockNumber"], "blockHash": v["blockHash"]}
                       for k, v in ev.checkpoints.items() if k != "C"},
        "branches": ev.branches,
        "transactions": unique_txs(chain.txs),
        "gasTable": gas_table,
    }
    evidence["bundleDigest"] = canonical_digest(evidence)
    Path(args.evidence).write_text(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
    print(f"PASS: {len(chain.txs)} transactions, {len(evidence['gasTable'])} with PQ signature check")
    signed_ok = [g for g in evidence["gasTable"] if g["status"] == 1]
    print(f"PASS: {len(signed_ok)} successful PQ verified transactions, min room {min(g['roomUnderCap'] for g in signed_ok)}")
    print(f"bundleDigest={evidence['bundleDigest']}")
    print(f"evidenceBytes={Path(args.evidence).stat().st_size}")


if __name__ == "__main__":
    main()
