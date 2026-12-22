import assert from 'node:assert/strict';
import { Transaction, sha256, toUtf8Bytes, getBytes } from 'ethers';
import { ml_dsa65 as pq } from '@noble/post-quantum/ml-dsa.js';

// Independently declare the expected tree. A label alone is not a test.
// Each entry describes direct transactions in order, ! denotes a revert.
const spending = {
  empty: 'transferFrom!',
  funded: 'transfer transferFrom',
  revoked: 'approve transfer transferFrom!',
  'against B': 'transfer transferFrom!',
};
const required = {
  'separate outgoing allowance fixture': [
    'approve approve bind initialize createPod migrate',
    {
      'permit at D': ['permit mine', spending],
      'permit at D+1': ['permit!', spending],
    },
  ],
  'no reinitialization or early migration': 'initialize! migrate!',
  'K1 stays installed on B across pre-funding rotation': 'rotate migrate',
  'second genesis refused': 'bind!',
  'B rejects legacy key and pays with K1': 'execute! execute',
  'ERC-721 transferFrom via A and B': 'deploy:Collectible execute execute',
  'scheduled rotation before R': [
    'rotate! rotate! rotate! rotate mine fault execute! restore execute! execute',
    {
      'E-1 K1': 'execute',
      'E-1 K2': 'execute!',
      'E K1': 'execute!',
      'E K2': 'execute',
    },
  ],
  'changed calldata, missing proof and expiry': 'execute! execute! execute!',
  'Bob revokes, failed CALL rolls back nonce': 'approve execute!',
  'B has no incoming approval': 'execute!',
  'anchor unavailable, same bytes succeed on recovery': 'fault execute! restore execute',
  'anchor unavailable, then revocation': 'fault execute! restore revoke execute!',
  'rotation after signing': 'rotate execute!',
  'restore Bob without resetting the consumed nonce': [
    'transfer approve',
    {
      'original bytes': 'execute!',
      'different signed binding': 'execute!',
      'fresh nonce': 'execute',
    },
  ],
};

export function checkCoverage(history) {
  const root = { children: {}, steps: [] };
  const stack = [root];
  for (const row of history) {
    const parent = stack.at(-1);
    const entries = ['branch', 'end', 'mine', 'fault', 'restore', 'raw'].filter((k) =>
      Object.hasOwn(row, k),
    );
    assert.equal(entries.length, 1, 'ambiguous history entry');
    if (row.branch) {
      assert(!(row.branch in parent.children), 'duplicate branch');
      const child = { name: row.branch, children: {}, steps: [] };
      parent.children[row.branch] = child;
      stack.push(child);
    } else if (row.end) {
      assert.equal(stack.pop().name, row.end, 'branch mismatch');
    } else
      parent.steps.push(
        row.raw ? row.label.replace(' ', ':') + (+row.receipt.status ? '' : '!') : entries[0],
      );
  }
  assert.equal(stack.length, 1, 'unclosed branch');
  function check(node, steps, children = {}) {
    assert.equal(node.steps.join(' '), steps, 'control coverage: ' + (node.name ?? 'baseline'));
    assert.deepEqual(Object.keys(node.children), Object.keys(children), 'control coverage');
    for (const [name, spec] of Object.entries(children)) {
      const [calls, sub] = Array.isArray(spec) ? spec : [spec];
      check(node.children[name], calls, sub);
    }
  }
  check(
    root,
    'deploy:MockKeys deploy:Token deploy:GenesisAnchor deploy:Factory deploy:Account approve bind initialize createPod migrate mine execute',
    required,
  );
}

// This fixture has one predecessor (K1). Reconstruct each accepted update from
// the transaction, not from the purported proof's choice of key or statement.
export function checkUpdates({ history, statements, account, id, pub, A }) {
  for (const row of history) {
    if (!row.raw || !+row.receipt.status) continue;
    const tx = Transaction.from(row.raw);
    if (tx.to !== A) continue;
    const decoded = account.interface.parseTransaction(tx);
    if (!['rotate', 'revoke'].includes(decoded?.name)) continue;
    const rotation = decoded.name === 'rotate';
    const [newPub, at] = decoded.args;
    const fields = rotation
      ? {
          activated_at: Number(at),
          algorithm: 'ML-DSA-65',
          pq_pubkey: newPub,
          predecessor_content_address: id.slice(2),
          rotation_index: 1,
          schema: 'trusty.pq_key_binding.v1',
        }
      : { revokes_content_address: id.slice(2), schema: 'trusty.pq_key_revocation.v1' };
    const jcs = JSON.stringify({ ...fields, secp256k1_pubkey: A.toLowerCase() });
    const hash = sha256(toUtf8Bytes(jcs));
    const records = statements.filter((s) => s.id === hash);
    assert.equal(records.length, 1, 'missing statement or duplicate update');
    const [record] = records;
    assert.equal(record.jcs, jcs);
    const keys = rotation ? [pub, newPub] : [pub];
    assert.equal(record.proofs.length, keys.length, 'missing proof');
    keys.forEach((key, i) => {
      const proof = record.proofs[i];
      assert.equal(proof.mock, decoded.args[(rotation ? 2 : 0) + i]);
      assert.equal(proof.commitment, sha256(toUtf8Bytes('ML-DSA-65:' + key)));
      assert(
        pq.verify(getBytes(proof.signature), getBytes(hash), getBytes('0x' + key)),
        'invalid PQ proof',
      );
    });
    const logs = row.receipt.logs.filter(
      (l) =>
        l.address.toLowerCase() === A.toLowerCase() &&
        l.topics[0] === account.interface.getEvent('UpdateAnchored').topicHash,
    );
    assert.deepEqual(
      logs.map((l) => l.topics[1]),
      [hash],
    );
  }
}
