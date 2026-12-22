// Replay the recorded branches and canonical path, without the builder's private signing operations.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { Contract, Transaction, getBytes, sha256, keccak256, toUtf8Bytes, AbiCoder } from 'ethers';
import { ml_dsa65 as pq } from '@noble/post-quantum/ml-dsa.js';
import { checkCoverage, checkUpdates } from './controls.mjs';
import { launch, chainId } from './chain.mjs';

const read = (file) => JSON.parse(readFileSync('evidence/' + file + '.json', 'utf8'));
const { addresses, checkpoints, C, history, statements, signed, settlement, abiSha256 } = read('run');
checkCoverage(history);
assert.equal(sha256(readFileSync('evidence/abi.json')), abiSha256, 'ABI file hash');
const inspect = process.argv[2] === '--inspect' ? (process.argv[3] ?? 'R') : null;
assert([null, 'P', 'T', 'R', 'settled'].includes(inspect), 'Choose P, T, R or settled');
const abi = read('abi');
const { A, B, Bob, token, anchor, logic } = addresses;
const { rpc, provider, block, close, url, chainReceipt } = await launch();
async function pause(stage) {
  if (inspect !== stage) return;
  console.log('Paused at', stage, 'Ctrl+C stops this local chain.', url, addresses);
  await once(process, 'SIGINT');
  close();
  process.exit(0);
}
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
const [pub, genesisMock] = registry.interface.decodeFunctionData('bind', tx.data);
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
assert.equal(record.proofs[0].mock, genesisMock);
assert.equal(record.proofs[0].commitment, key);
verify(record.proofs[0].signature, id);
checkUpdates({ history, statements, account: a, id, pub, A });
async function observe(name, expected) {
  const cp = checkpoints[name];
  const header = await block();
  assert.equal(cp.chainId, chainId);
  assert.deepEqual(header, cp.header, name + ' header');
  assert.equal(cp.C, C);
  assert.equal(cp.effectiveCutoff, C);
  assert.equal(cp.classicalOnly, +header.timestamp < C);
  assert.equal(cp.profile, 'pq_key_binding.v2');
  assert.deepEqual(cp.a, [id, key]);
  assert.deepEqual(cp.b, [id, key]);
  assert.deepEqual(cp.balances.map(BigInt), [...expected, 0n]);
  if (name !== 'R') assert.equal(cp.txIndex, '0x0');
  assert.equal(await provider.getCode(A), cp.code);
  assert.equal(keccak256(await provider.getCode(logic)), cp.logicHash);
  assert.equal(await b.token(), token);
  assert.equal(await a.token(), token);
  assert.equal(sha256(readFileSync('evidence/' + name + '.json')), cp.snapshotSha256);
  assert.equal(await provider.getCode(A), '0xef0100' + logic.slice(2).toLowerCase());
  assert.equal(keccak256(await provider.getCode(B)), cp.podHash);
  const logs = await provider.getLogs({ address: anchor, fromBlock: 0, toBlock: header.number });
  assert.deepEqual(
    logs.map((l) => l.toJSON()),
    cp.anchorLogs,
  );
  assert.equal(await registry.genesis(A), id);
  assert.deepEqual([...(await a.active())], [id, key]);
  assert.deepEqual([...(await b.active())], [id, key]);
  assert.equal(await a.next(id), 0n);
  assert.deepEqual(await balances(), expected);
  await pause(name);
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
  const receipt = await chainReceipt(hash);
  assert.deepEqual(await block(), row.header, row.label + ' header');
  assert.deepEqual(receipt, row.receipt, row.label + ' receipt');
  if (!+receipt.status) {
    assert.deepEqual(
      await rpc('debug_traceTransaction', hash, { tracer: 'callTracer' }),
      row.trace,
      row.label + ' trace',
    );
  }
}
const last = path.pop();
assert.equal(+settlement.status, 1, 'settlement receipt must succeed');
assert.deepEqual(last.receipt, settlement, 'settlement receipt mismatch');
const claim = Transaction.from(last.raw);
assert.equal(claim.to, A);
const [c, mock] = a.interface.decodeFunctionData('execute', claim.data);
assert.equal(c.data, asset.interface.encodeFunctionData('transferFrom', [Bob, B, 100]));
assert.equal(c.target, token);
assert.equal(c.id, id);
assert.equal(c.value, 0n);
assert.equal(c.nonce, 0n);
function verifyClaim(c, mock) {
  const bytes = AbiCoder.defaultAbiCoder().encode(
    ['string', 'uint256', 'address', 'bytes32', 'address', 'uint256', 'bytes', 'uint256', 'uint256'],
    ['Trusty.Call.v1', chainId, A, c.id, token, 0, c.data, c.nonce, c.expiry],
  );
  const digest = keccak256(bytes);
  const proof = signed.find((s) => s.payload === bytes && s.mock === mock);
  assert(proof, 'missing signed claim');
  assert.equal(proof.digest, digest);
  assert.equal(proof.commitment, key);
  verify(proof.signature, digest);
}
verifyClaim(c, mock);
const nonceCases = ['original bytes', 'different signed binding', 'fresh nonce'];
let retryTime;
async function nonceControl(name, row) {
  const retry = Transaction.from(row.raw);
  assert.equal(retry.to, A);
  const [msg, sig] = a.interface.decodeFunctionData('execute', retry.data);
  retryTime ??= row.header.timestamp;
  assert.equal(row.header.timestamp, retryTime);
  assert(BigInt(retryTime) < c.expiry);
  for (const field of ['target', 'value', 'data', 'expiry']) assert.equal(msg[field], c[field]);
  if (name === 'original bytes') assert.equal(retry.data, claim.data);
  else assert.equal(msg.nonce, 1n);
  if (name === 'different signed binding') assert.notEqual(msg.id, id);
  else assert.equal(msg.id, id);
  verifyClaim(msg, sig);
  const success = name === 'fresh nonce';
  if (!success) assert.equal(row.trace.revertReason, name === 'original bytes' ? 'nonce' : 'binding');
  assert.equal(await a.next(id), success ? 2n : 1n);
  assert.deepEqual(await balances(), success ? [0n, 300n, 0n, 0n, 0n] : [0n, 200n, 100n, 100n, 0n]);
}
const snapshots = [];
const seen = [];
for (const row of history) {
  if (row.branch) {
    assert.equal((await block()).hash, row.from);
    if (nonceCases.includes(row.branch)) {
      assert.equal(await a.next(id), 1n);
      assert.deepEqual(await balances(), [0n, 200n, 100n, 100n, 0n]);
    }
    snapshots.push({ name: row.branch, snapshot: await rpc('evm_snapshot') });
  } else if (row.end) {
    assert(await rpc('evm_revert', snapshots.pop().snapshot));
  } else if (row.mine) {
    await rpc('evm_setNextBlockTimestamp', row.mine);
    await rpc('evm_mine');
    if (!snapshots.length) {
      await observe('R', [0n, 100n, 100n, 100n, 0n]);
      seen.push('R');
    }
  } else if (row.fault) await rpc('anvil_setCode', anchor, '0x');
  else if (row.restore) await rpc('anvil_setCode', anchor, row.code);
  else if (row.raw) {
    await replay(row);
    const name = snapshots.at(-1)?.name;
    if (nonceCases.includes(name)) await nonceControl(name, row);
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
await pause('settled');
console.log('PASS signed claim and settlement', settlement.transactionHash);
close();
