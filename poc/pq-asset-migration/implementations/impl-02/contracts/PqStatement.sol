// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title ERC-8373 pq_key_binding.v2 fixed statement templates, payload codec and PQ call
/// @notice Statements are canonical JCS JSON with sorted keys, compact separators,
///         10-digit Unix seconds and lowercase hex for pq_pubkey and content addresses.
///         secp256k1_pubkey follows ERC-8373 member format ("0x" + 40 hex digits, either
///         letter case) and is checked against the executing account. No chainId is
///         invented in statements; chainId is bound in the execution payload.
interface ISlhDsaVerifier {
    function verify(bytes calldata pk, bytes calldata msg, bytes calldata sig) external returns (bool);
}

library PqStatement {
    string internal constant ALGORITHM = "SLH-DSA-SHA2-192s";
    uint256 internal constant PQ_LEN = 48;

    // Genesis (296 bytes), pq_key_binding.v2 profile:
    // {"algorithm":"SLH-DSA-SHA2-192s","bound_at":<10>,"pq_pubkey":"<96>",
    //  "profile":"pq_key_binding.v2","schema":"impl02.pq_key_binding.v2",
    //  "secp256k1_pubkey":"0x<40>"}
    uint256 internal constant G_LEN = 296;
    uint256 internal constant G_PQ = 68;

    // Rotation (438 bytes with a one-digit rotation_index):
    // {"activated_at":<10>,"algorithm":"SLH-DSA-SHA2-192s","bound_at":<10>,
    //  "pq_pubkey":"<96>","predecessor_content_address":"<64>",
    //  "profile":"pq_key_binding.v2","rotation_index":<idx>,
    //  "schema":"impl02.pq_key_binding.v2","secp256k1_pubkey":"0x<40>"}
    uint256 internal constant R_E = 16;
    uint256 internal constant R_BOUND = 70;
    uint256 internal constant R_PQ = 94;
    uint256 internal constant R_PRED = 223;
    uint256 internal constant R_IDX = 336;
    uint256 internal constant R_MAIN_SUFFIX = 287; // through "rotation_index":

    // Revocation (216 bytes):
    // {"profile":"pq_key_binding.v2","revokes_content_address":"<64>",
    //  "schema":"impl02.revoke.v2","secp256k1_pubkey":"0x<40>"}
    uint256 internal constant V_LEN = 216;
    uint256 internal constant V_REV = 58;

    /// Algorithm-aware key commitment: sha256("SLH-DSA-SHA2-192s" || 0x00 || pqPublicKey).
    function keyCommitment(bytes memory pqPublicKey) internal pure returns (bytes32) {
        if (pqPublicKey.length != PQ_LEN) revert ErrPqKeyLength();
        return sha256(abi.encodePacked(bytes(ALGORITHM), bytes1(0x00), pqPublicKey));
    }

    /// The 32 raw bytes of sha256(JCS(statement)) are the signed message.
    function id(bytes calldata statement) internal pure returns (bytes32) {
        return sha256(statement);
    }

    function genesisPqKey(bytes calldata st) internal pure returns (bytes memory pqKey, address statedAccount) {
        if (st.length != G_LEN) revert ErrStatementFields();
        if (!_eq(st, 0, '{"algorithm":"SLH-DSA-SHA2-192s","bound_at":')) revert ErrStatementFields();
        if (!_eq(st, 54, ',"pq_pubkey":"')) revert ErrStatementFields();
        if (!_eq(st, 164, '","profile":"pq_key_binding.v2","schema":"impl02.pq_key_binding.v2",'
                         '"secp256k1_pubkey":"0x')) revert ErrStatementFields();
        if (!_eq(st, 294, '"}')) revert ErrStatementFields();
        _dec10(st[44:54]); // bound_at must be 10 decimal digits (canonical JCS integer)
        pqKey = _hexDecode(st[G_PQ:G_PQ + 96]);
        statedAccount = address(uint160(bytes20(_hexDecodeAddr(st[254:294]))));
    }

    struct Rotation {
        uint256 activatedAt;
        uint256 boundAt;
        uint256 index;
        bytes pqKey;
        bytes32 predecessor;
        bytes32 commitment;
        address statedAccount;
    }

    function rotationFields(bytes calldata st) internal pure returns (Rotation memory r) {
        if (st.length < 438 || st.length > 440) revert ErrStatementFields();
        if (!_eq(st, 0, '{"activated_at":')) revert ErrStatementFields();
        if (!_eq(st, 26, ',"algorithm":"SLH-DSA-SHA2-192s","bound_at":')) revert ErrStatementFields();
        if (!_eq(st, 80, ',"pq_pubkey":"')) revert ErrStatementFields();
        if (!_eq(st, 190, '","predecessor_content_address":"')) revert ErrStatementFields();
        if (!_eq(st, R_MAIN_SUFFIX, '","profile":"pq_key_binding.v2","rotation_index":'))
            revert ErrStatementFields();
        if (!_eq(st, st.length - 101, ',"schema":"impl02.pq_key_binding.v2","secp256k1_pubkey":"0x'))
            revert ErrStatementFields();
        if (!_eq(st, st.length - 2, '"}')) revert ErrStatementFields();

        r.activatedAt = _dec10(st[R_E:R_E + 10]);
        r.boundAt = _dec10(st[R_BOUND:R_BOUND + 10]);
        r.pqKey = _hexDecode(st[R_PQ:R_PQ + 96]);
        r.predecessor = bytes32(_hexDecode(st[R_PRED:R_PRED + 64]));
        uint256 idxLen = st.length - 101 - R_IDX;
        if (idxLen < 1 || idxLen > 3) revert ErrStatementFields();
        r.index = _decVar(st[R_IDX:R_IDX + idxLen]);
        r.statedAccount = address(uint160(bytes20(_hexDecodeAddr(st[st.length - 42:st.length - 2]))));
        r.commitment = keyCommitment(r.pqKey);
    }

    function revocationTarget(bytes calldata st)
        internal
        pure
        returns (bytes32 target, address statedAccount)
    {
        if (st.length != V_LEN) revert ErrStatementFields();
        if (!_eq(st, 0, '{"profile":"pq_key_binding.v2","revokes_content_address":"'))
            revert ErrStatementFields();
        if (!_eq(st, 122, '","schema":"impl02.revoke.v2","secp256k1_pubkey":"0x'))
            revert ErrStatementFields();
        if (!_eq(st, 214, '"}')) revert ErrStatementFields();
        target = bytes32(_hexDecode(st[V_REV:V_REV + 64]));
        statedAccount = address(uint160(bytes20(_hexDecodeAddr(st[174:214]))));
    }

    /// Fixed payload encoding: abi.encode of the 10 fields in struct order.
    /// Strict decode: re-encode and require keccak256 to match, so dirty upper bits,
    /// non-canonical offsets, trailing bytes and malformed padding are rejected.
    struct Payload {
        uint8 operation;
        uint8 version;
        uint256 chainId;
        address account;
        bytes32 bindingId;
        address target;
        uint256 value;
        bytes callData;
        uint256 nonce;
        uint256 expiry;
    }

    function decodePayload(bytes memory payload)
        internal
        pure
        returns (Payload memory p, bytes32 digest)
    {
        digest = keccak256(payload);
        p = _strictDecode(payload);
    }

    function _strictDecode(bytes memory b) private pure returns (Payload memory p) {
        if (b.length < 352) revert ErrInvalidFields();
        uint256 off = _word(b, 224);
        if (off != 320) revert ErrInvalidFields();
        uint256 clen = _word(b, off);
        uint256 pad = (32 - (clen % 32)) % 32;
        if (b.length != off + 32 + clen + pad) revert ErrInvalidFields();
        uint256 nonce = _word(b, 256);
        uint256 expiry = _word(b, 288);
        p.callData = _slice(b, off + 32, clen);
        p.operation = uint8(_word(b, 0));
        p.version = uint8(_word(b, 32));
        p.chainId = _word(b, 64);
        p.account = address(uint160(_word(b, 96)));
        p.bindingId = bytes32(_word(b, 128));
        p.target = address(uint160(_word(b, 160)));
        p.value = _word(b, 192);
        p.nonce = nonce;
        p.expiry = expiry;
        bytes memory re = abi.encode(
            p.operation, p.version, p.chainId, p.account, p.bindingId,
            p.target, p.value, p.callData, p.nonce, p.expiry
        );
        if (keccak256(re) != keccak256(b)) revert ErrInvalidFields();
    }

    function _word(bytes memory b, uint256 at) private pure returns (uint256 v) {
        assembly { v := mload(add(add(b, 32), at)) }
    }

    function _slice(bytes memory b, uint256 at, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = b[at + i];
    }

    /// Pure SLH-DSA over the 32 raw bytes of `digest`, as ERC-8373 direct route requires.
    function verifyPQ(
        ISlhDsaVerifier verifier,
        bytes32 digest,
        bytes calldata pqPublicKey,
        bytes calldata signature
    ) internal returns (bool) {
        bytes memory msgBytes = new bytes(32);
        assembly { mstore(add(msgBytes, 32), digest) }
        return verifier.verify(pqPublicKey, msgBytes, signature);
    }

    function _eq(bytes calldata st, uint256 at, string memory lit) private pure returns (bool) {
        bytes memory b = bytes(lit);
        if (at + b.length > st.length) return false;
        for (uint256 i = 0; i < b.length; i++) {
            if (st[at + i] != b[i]) return false;
        }
        return true;
    }

    function _hexDecode(bytes calldata hexChars) private pure returns (bytes memory out) {
        out = new bytes(hexChars.length / 2);
        for (uint256 i = 0; i < out.length; i++) {
            out[i] = bytes1((_nibble(uint8(hexChars[2 * i]), false) << 4)
                | _nibble(uint8(hexChars[2 * i + 1]), false));
        }
    }

    function _hexDecodeAddr(bytes calldata hexChars) private pure returns (bytes memory out) {
        out = new bytes(hexChars.length / 2);
        for (uint256 i = 0; i < out.length; i++) {
            out[i] = bytes1((_nibble(uint8(hexChars[2 * i]), true) << 4)
                | _nibble(uint8(hexChars[2 * i + 1]), true));
        }
    }

    function _nibble(uint8 c, bool upperOk) private pure returns (uint8) {
        if (c >= 48 && c <= 57) return c - 48;
        if (c >= 97 && c <= 102) return c - 87;
        if (upperOk && c >= 65 && c <= 70) return c - 55;
        revert ErrStatementHex();
    }

    function _dec10(bytes calldata s) private pure returns (uint256 n) {
        for (uint256 i = 0; i < 10; i++) {
            uint8 c = uint8(s[i]);
            if (c < 48 || c > 57) revert ErrStatementFields();
            n = n * 10 + (c - 48);
        }
    }

    function _decVar(bytes calldata s) private pure returns (uint256 n) {
        if (s.length > 1 && s[0] == "0") revert ErrStatementFields();
        for (uint256 i = 0; i < s.length; i++) {
            uint8 c = uint8(s[i]);
            if (c < 48 || c > 57) revert ErrStatementFields();
            n = n * 10 + (c - 48);
        }
    }
}

error ErrPqKeyLength();
error ErrStatementFields();
error ErrStatementHex();
error ErrInvalidFields();
