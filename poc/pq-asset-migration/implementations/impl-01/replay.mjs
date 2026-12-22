// Replay the recorded branches and canonical path, without the builder's private signing operations.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { Contract, Transaction, getBytes, sha256, keccak256, toUtf8Bytes, AbiCoder } from 'ethers';
import { ml_dsa65 as pq } from '@noble/post-quantum/ml-dsa.js';
import { launch, chainId } from './chain.mjs';

const read = (file) => JSON.parse(readFileSync('evidence/' + file + '.json', 'utf8'));
const { addresses, checkpoints, C, history, statements, signed, settlement } = read('run');
const abi = read('abi');
const { A, B, Bob, token, anchor, logic } = addresses;
const { rpc, provider, block, close, url } = await launch();
const asset = new Contract(token, abi.Token, provider);
const a = new Contract(A, abi.Account, provider);
const b = new Contract(B, abi.Pod, provider);
const registry = new Contract(anchor, abi.GenesisAnchor, provider);
const { P, T, R } = checkpoints;
assert(+P.header.timestamp < +T.header.timestamp && +T.header.timestamp < C && C < +R.header.timestamp);

let depth = 0;
const path = history.filter((row) => {
  if (row.branch) depth++;
  if (row.end) depth--;
  return depth === 0 && row.raw;
});
const genesis = path.find((row) => row.label === 'bind');
const tx = Transaction.from(genesis.raw);
assert.equal(tx.from, A);
assert.equal(tx.to, anchor);
const [pub] = registry.interface.decodeFunctionData('bind', tx.data);
const jcs = JSON.stringify({
  algorithm: 'ML-DSA-65',
  pq_pubkey: pub,
  schema: 'trusty.pq_key_binding.v1',
  secp256k1_pubkey: A.toLowerCase(),
});
const id = sha256(toUtf8Bytes(jcs));
const key = sha256(toUtf8Bytes('ML-DSA-65:' + pub));
const record = statements.find((s) => s.id === id);
assert.equal(record.jcs, jcs);
const verify = (sig, hash) => assert(pq.verify(getBytes(sig), getBytes(hash), getBytes('0x' + pub)));
verify(record.proofs[0].signature, id);
async function observe(name, expected) {
  const cp = checkpoints[name];
  const header = await block();
  assert.equal(cp.chainId, chainId);
  assert.equal(header.timestamp, cp.header.timestamp);
  assert.equal(header.number, cp.header.number);
  assert.equal(header.stateRoot, cp.header.stateRoot);
  assert.equal(sha256(readFileSync('evidence/' + name + '.json')), cp.snapshotSha256);
  assert.equal(await provider.getCode(A), '0xef0100' + logic.slice(2).toLowerCase());
  assert.equal(keccak256(await provider.getCode(B)), cp.podHash);
  assert.equal(await registry.genesis(A), id);
  assert.deepEqual([...(await a.active())], [id, key]);
  assert.deepEqual([...(await b.active())], [id, key]);
  assert.equal(await a.next(id), 0n);
  assert.deepEqual(await balances(), expected);
  console.log(
    'Replayed',
    name,
    'state root matches, profile pq_key_binding.v2, C =',
    C,
    +header.timestamp < C ? 'classical-only permitted' : 'PQ companion required',
  );
}
async function balances() {
  return Promise.all([
    asset.balanceOf(A),
    asset.balanceOf(B),
    asset.balanceOf(Bob),
    asset.allowance(Bob, A),
    asset.allowance(Bob, B),
  ]);
}
async function replay(row) {
  await rpc('evm_setNextBlockTimestamp', +row.header.timestamp);
  const hash = await rpc('eth_sendRawTransaction', row.raw);
  assert.equal(hash, row.receipt.transactionHash);
  const receipt = await provider.waitForTransaction(hash, 1, 10000);
  const h = await block();
  assert.equal(h.hash, row.header.hash, row.label);
  assert.equal(receipt.status, +row.receipt.status);
  assert.deepEqual(
    receipt.logs.map((l) => [l.address.toLowerCase(), l.topics, l.data]),
    row.receipt.logs.map((l) => [l.address.toLowerCase(), l.topics, l.data]),
  );
}
const last = path.pop();
assert.equal(last.receipt.transactionHash, settlement.transactionHash);
const claim = Transaction.from(last.raw);
assert.equal(claim.to, A);
const [c, mock] = a.interface.decodeFunctionData('execute', claim.data);
assert.equal(c.data, asset.interface.encodeFunctionData('transferFrom', [Bob, B, 100]));
assert.equal(c.target, token);
assert.equal(c.id, id);
assert.equal(c.value, 0n);
assert.equal(c.nonce, 0n);
const bytes = AbiCoder.defaultAbiCoder().encode(
  ['string', 'uint256', 'address', 'bytes32', 'address', 'uint256', 'bytes', 'uint256', 'uint256'],
  ['Trusty.Call.v1', chainId, A, id, token, 0, c.data, 0, c.expiry],
);
const digest = keccak256(bytes);
const proof = signed.find((s) => s.payload === bytes && s.mock === mock);
verify(proof.signature, digest);
const snapshots = [];
const seen = [];
for (const row of history) {
  if (row.branch) {
    assert.equal((await block()).hash, row.from);
    snapshots.push(await rpc('evm_snapshot'));
  } else if (row.end) {
    assert(await rpc('evm_revert', snapshots.pop()));
  } else if (row.mine) {
    await rpc('evm_setNextBlockTimestamp', row.mine);
    await rpc('evm_mine');
    if (!snapshots.length) {
      await observe('R', [0n, 100n, 100n, 100n, 0n]);
      seen.push('R');
      if (process.argv.includes('--inspect')) {
        console.log('Paused before settlement. Ctrl+C stops this local chain.', url, addresses);
        await once(process, 'SIGINT');
        close();
        process.exit(0);
      }
    }
  } else if (row.fault) await rpc('anvil_setCode', anchor, '0x');
  else if (row.restore) await rpc('anvil_setCode', anchor, row.code);
  else if (row.raw) {
    await replay(row);
    if (!snapshots.length) {
      if (row.header.number === P.header.number) {
        await observe('P', [100n, 0n, 100n, 100n, 0n]);
        seen.push('P');
      }
      if (row.header.number === T.header.number) {
        await observe('T', [0n, 100n, 100n, 100n, 0n]);
        seen.push('T');
      }
    }
  } else throw Error('Unknown history entry');
}
assert.deepEqual(seen, ['P', 'T', 'R']);
assert.equal(snapshots.length, 0);
assert.deepEqual(await balances(), [0n, 200n, 0n, 0n, 0n]);
assert.equal(await a.next(id), 1n);
console.log('PASS signed claim and settlement', settlement.transactionHash);
close();
