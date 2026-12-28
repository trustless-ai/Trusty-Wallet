#!/usr/bin/env python3
"""Create SLH-DSA-SHA2-192s test fixtures with the local OpenSSL 4.1.1.

Usage: python3 scripts/gen_slh_fixtures.py <work_dir> <fixtures_dir>

TEST KEYS ONLY. These keys are generated fresh into <work_dir>, which is never
committed. Only public keys and signatures are written to the fixtures folder.
Every fixture is checked with OpenSSL's own verifier before it is written.
"""
import hashlib
import subprocess
import sys
from pathlib import Path

work = Path(sys.argv[1])
fix = Path(sys.argv[2])
work.mkdir(parents=True, exist_ok=True)
fix.mkdir(parents=True, exist_ok=True)


def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, **kw)


def new_key(name):
    sk = work / f"{name}.pem"
    run(["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-192s", "-out", str(sk)])
    der = run(["openssl", "pkey", "-in", str(sk), "-pubout", "-outform", "DER"]).stdout
    assert len(der) == 66, len(der)                 # SPKI wrapper 18 bytes + 48 bytes raw
    pub_pem = run(["openssl", "pkey", "-in", str(sk), "-pubout"]).stdout
    (work / f"{name}.pub.pem").write_bytes(pub_pem)
    return sk, der[-48:], work / f"{name}.pub.pem"


def sign_pure(sk, msg_path, out_path):
    run(["openssl", "pkeyutl", "-sign", "-inkey", str(sk), "-rawin", "-in", str(msg_path), "-out", str(out_path)])
    return out_path.read_bytes()


def verify_pure(pub, msg_path, sig_path):
    r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin",
                        "-in", str(msg_path), "-sigfile", str(sig_path)], capture_output=True, text=True)
    return r.returncode == 0


def hexfile(name, data):
    (fix / name).write_text("0x" + data.hex())


def pattern(n, salt):
    return bytes((i * 91 + salt) % 256 for i in range(n))


sk_a, pk_a, pub_a = new_key("testkey_a")
sk_b, pk_b, pub_b = new_key("testkey_b")
hexfile("pk_a.hex", pk_a)
hexfile("pk_b.hex", pk_b)

messages = {
    "msg_empty": b"",
    "msg_one": b"\x00",
    "msg_hello": b"hello, slh-dsa",
    "msg_32": pattern(32, 7),
    "msg_200": pattern(200, 3),
    "msg_1000": pattern(1000, 5),
}
for name, data in messages.items():
    hexfile(name + ".hex", data)
    (work / name).write_bytes(data)

report = []
for name, data in messages.items():
    sig = sign_pure(sk_a, work / name, work / f"sig_{name}.bin")
    assert len(sig) == 16224, len(sig)
    assert verify_pure(pub_a, work / name, work / f"sig_{name}.bin"), f"openssl rejects its own {name}"
    hexfile(f"sig_{name}.hex", sig)
    report.append(f"valid {name}: {len(data)} byte message, openssl verify ok")

# Signature from key B over msg_hello, used as a wrong-key control
sig_b = sign_pure(sk_b, work / "msg_hello", work / "sig_keyb.bin")
assert verify_pure(pub_b, work / "msg_hello", work / "sig_keyb.bin")
hexfile("sig_keyb_msg_hello.hex", sig_b)
report.append("wrong key: key B signature over msg_hello, openssl verify ok")

# Non-empty context: OpenSSL signs with context string "abc" (pure mode with ctx)
(work / "msg_ctx").write_bytes(messages["msg_hello"])
run(["openssl", "pkeyutl", "-sign", "-inkey", str(sk_a), "-in", str(work / "msg_ctx"),
     "-out", str(work / "sig_ctx.bin"), "-pkeyopt", "context-string:abc"])
sig_ctx = (work / "sig_ctx.bin").read_bytes()
assert len(sig_ctx) == 16224
ctx_ok_with_ctx = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_a),
                                  "-in", str(work / "msg_ctx"), "-sigfile", str(work / "sig_ctx.bin"),
                                  "-pkeyopt", "context-string:abc"], capture_output=True).returncode == 0
ctx_ok_pure = verify_pure(pub_a, work / "msg_ctx", work / "sig_ctx.bin")
assert ctx_ok_with_ctx and not ctx_ok_pure, "context signature check"
hexfile("sig_ctx_abc_msg_hello.hex", sig_ctx)
report.append("context: signed with context abc, openssl accepts with the context, rejects in pure mode")

# Prehash-style framing: pure signature over 0x01 || 0x00 || OID(SHA-512) || SHA-512(msg_hello).
# OpenSSL 4.1.1 refuses -digest for SLH-DSA, so a real HashSLH-DSA signature cannot be made here.
oid_sha512 = bytes.fromhex("0609608648016503040203")
framed = b"\x01\x00" + oid_sha512 + hashlib.sha512(messages["msg_hello"]).digest()
(work / "prehash_framed").write_bytes(framed)
sig_ph = sign_pure(sk_a, work / "prehash_framed", work / "sig_prehash.bin")
assert verify_pure(pub_a, work / "prehash_framed", work / "sig_prehash.bin")
hexfile("sig_prehash_framed.hex", sig_ph)
hexfile("prehash_framed_msg.hex", framed)
report.append("prehash-style: pure signature over the 0x01 framing of msg_hello, openssl verify ok over the framed bytes")

print("\n".join(report))
print("fixtures written to", fix)
