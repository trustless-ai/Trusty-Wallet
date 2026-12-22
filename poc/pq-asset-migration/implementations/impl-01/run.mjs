import assert from 'node:assert/strict';
import {
  AbiCoder,
  Contract,
  HDNodeWallet,
  Transaction,
  getBytes,
  hexlify,
  keccak256,
  sha256,
  toUtf8Bytes,
  Signature,
  ZeroHash,
} from 'ethers';
import { ml_dsa65 as pq } from '@noble/post-quantum/ml-dsa.js';
import { launch, compile, save, start, chainId } from './chain.mjs';
import { once } from 'node:events';

const artifacts = compile();
const chain = await launch(artifacts);
const { rpc, provider, deploy, call, block, branch, mine, history } = chain;
const C = start + 10000,
  R = C + 1000,
  E = R + 500,
  expiry = R + 5000;
// Disposable public Anvil accounts only. No environment keys or external RPCs.
const [owner, alice, bob, relay, spender, x, s1, s2] = Array.from({ length: 8 }, (_, i) =>
  HDNodeWallet.fromPhrase(
    'test test test test test test test test test test test junk',
    '',
    "m/44'/60'/0'/0/" + i,
  ),
);
const A = alice.address,
  S = spender.address,
  X = x.address;
const statements = [],
  signed = [],
  checkpoints = {};
const makeKey = (mock, n) => {
  const { publicKey, secretKey } = pq.keygen(new Uint8Array(32).fill(n));
  const pub = hexlify(publicKey).slice(2);
  const commitment = sha256(toUtf8Bytes('ML-DSA-65:' + pub));
  function sign(digest) {
    const msg = getBytes(digest);
    const signature = pq.sign(msg, secretKey, { extraEntropy: false });
    assert(pq.verify(signature, msg, publicKey));
    return { commitment, signature: hexlify(signature), mock: mock.signingKey.sign(digest).serialized };
  }
  return { pub, commitment, sign };
};
const k1 = makeKey(s1, 1),
  k2 = makeKey(s2, 2);
function statement(key, fields = {}, signers = [key]) {
  const json = {
    secp256k1_pubkey: A.toLowerCase(),
    ...(key ? { algorithm: 'ML-DSA-65', pq_pubkey: key.pub, schema: 'trusty.pq_key_binding.v1' } : {}),
    ...fields,
  };
  const jcs = JSON.stringify(json, Object.keys(json).sort());
  const id = sha256(toUtf8Bytes(jcs));
  const proofs = signers.map((k) => k.sign(id));
  statements.push({ id, jcs, proofs });
  return { id, proofs };
}
const genesis = statement(k1),
  id = genesis.id;
const proof = genesis.proofs[0].mock;
const keys = await deploy(owner, 'MockKeys', k1.commitment, k2.commitment, s1.address, s2.address);
const token = await deploy(owner, 'Token', A, bob.address);
const anchor = await deploy(owner, 'GenesisAnchor', keys.target);
const factory = await deploy(owner, 'Factory');
const logic = await deploy(owner, 'Account', anchor.target, factory.target, token.target);
const a = new Contract(A, artifacts.Account.abi, provider);
let b, B;
const tokenData = (fn, args) => token.interface.encodeFunctionData(fn, args);
function authorization(account, key, binding, data, nonce = 0, until = expiry, target = token.target) {
  const c = { id: binding, target, value: 0, data, nonce, expiry: until };
  const payload = AbiCoder.defaultAbiCoder().encode(
    ['string', 'uint256', 'address', 'bytes32', 'address', 'uint256', 'bytes', 'uint256', 'uint256'],
    ['Trusty.Call.v1', chainId, account, binding, c.target, c.value, data, nonce, until],
  );
  const digest = keccak256(payload);
  const signature = key.sign(digest);
  signed.push({ account, c, payload, digest, ...signature });
  return [c, signature.mock];
}
const claim = (key = k1, binding = id, q = 0, until = expiry) =>
  authorization(A, key, binding, tokenData('transferFrom', [bob.address, B, 100]), q, until);
const active = async (account, binding, key) =>
  assert.deepEqual(Array.from(await account.active()), [binding, key.commitment]);
async function state() {
  return Promise.all([
    token.balanceOf(A),
    token.balanceOf(B),
    token.balanceOf(bob.address),
    token.allowance(bob.address, A),
    token.allowance(bob.address, B),
    a.next(id),
  ]);
}
async function balances(...expected) {
  assert.deepEqual(await state(), expected.map(BigInt));
}
function event(receipt, contract, name) {
  const logs = receipt.logs.filter(
    (l) =>
      l.address.toLowerCase() === contract.target.toLowerCase() &&
      l.topics[0] === contract.interface.getEvent(name).topicHash,
  );
  assert.equal(logs.length, 1, name);
  return Array.from(contract.interface.parseLog(logs[0]).args);
}
async function checkpoint(name, receipt) {
  const header = await block();
  const time = Number(header.timestamp);
  assert(name === 'R' ? time > C : time < C);
  if (receipt) assert.equal(header.hash, receipt.blockHash);
  const code = await provider.getCode(A);
  assert.equal(code, '0xef0100' + logic.target.slice(2).toLowerCase());
  await active(a, id, k1);
  await active(b, id, k1);
  assert.equal(await b.keys(), keys.target);
  assert.equal(await b.token(), token.target);
  assert.equal(await anchor.genesis(A), id);
  assert.equal(await anchor.commitment(A), k1.commitment);
  const logs = await provider.getLogs({ address: anchor.target, fromBlock: 0, toBlock: header.number });
  assert.equal(logs.length, 1);
  assert.equal(logs[0].topics[2], id);
  const dump = await rpc('anvil_dumpState');
  checkpoints[name] = {
    chainId,
    header,
    txIndex: receipt?.transactionIndex,
    code,
    logicHash: keccak256(await provider.getCode(logic.target)),
    podHash: keccak256(await provider.getCode(B)),
    a: await a.active(),
    b: await b.active(),
    balances: await state(),
    anchorLogs: logs,
    snapshotSha256: save(name + '.json', { dump }),
    C,
    profile: 'pq_key_binding.v2',
    effectiveCutoff: C,
    classicalOnly: time < C,
  };
  console.log(
    name,
    'block',
    Number(header.number),
    'time',
    time,
    'A/B/Bob',
    (await state()).slice(0, 3).join('/'),
  );
}
async function reject(args, reason, opts = {}) {
  const before = await state();
  await call(relay, a, 'execute', args, { ...opts, fail: reason });
  assert.deepEqual(await state(), before);
}
async function setup(outgoing = false) {
  await call(bob, token, 'approve', [A, 100]);
  if (outgoing) await call(alice, token, 'approve', [S, 20]);
  assert.equal(await token.allowance(bob.address, A), 100n);
  const bound = await call(alice, anchor, 'bind', [k1.pub, proof]);
  assert.equal(Transaction.from(history.at(-1).raw).from, A);
  assert.deepEqual(event(bound, anchor, 'Anchored'), [A, id]);
  assert.equal(await anchor.genesis(A), id);
  assert.equal(await anchor.commitment(A), k1.commitment);
  const nonce = await provider.getTransactionCount(A);
  const auth = await alice.authorize({ address: logic.target, chainId, nonce: nonce + 1 });
  const init = await call(alice, a, 'initialize', [], { authorizationList: [auth] });
  assert.deepEqual(event(init, a, 'BindingInitialized'), [id, k1.commitment]);
  await active(a, id, k1);
  if (!outgoing)
    await branch('no reinitialization or early migration', async () => {
      await call(alice, a, 'initialize', [], { fail: /initialized/ });
      await call(relay, a, 'migrate', [], { fail: /not ready/ });
      assert.equal(await token.balanceOf(A), 100n);
      assert.equal(await a.migrated(), false);
    });
  const creation = await call(relay, a, 'createPod');
  B = await a.pod();
  b = new Contract(B, artifacts.Pod.abi, provider);
  assert.notEqual(A, B);
  assert.deepEqual(event(creation, factory, 'PodCreated'), [A, B, id, k1.commitment]);
  await balances(100, 0, 100, 100, 0, 0);
  await active(b, id, k1);
  // Compare deployed runtime to compiler output outside constructor immutable slots.
  const runtime = artifacts.Pod.evm.deployedBytecode;
  let actual = (await provider.getCode(B)).slice(2);
  for (const { start, length } of Object.values(runtime.immutableReferences).flat())
    actual = actual.slice(0, start * 2) + '0'.repeat(length * 2) + actual.slice((start + length) * 2);
  assert.equal(actual, runtime.object);
  assert.equal(await b.keys(), keys.target);
  assert.equal(await b.token(), token.target);
  if (!outgoing) {
    await checkpoint('P', creation);
    await branch('K1 stays installed on B across pre-funding rotation', async () => {
      const early = C - 10;
      const update = statement(
        k2,
        { predecessor_content_address: id.slice(2), activated_at: early, rotation_index: 1 },
        [k1, k2],
      );
      await call(relay, a, 'rotate', [k2.pub, early, ...update.proofs.map((p) => p.mock)], {
        at: early,
      });
      await active(a, update.id, k2);
      await call(relay, a, 'migrate');
      await active(b, id, k1);
      await balances(0, 100, 100, 100, 0, 0);
    });
  }
  const migration = await call(relay, a, 'migrate');
  assert.deepEqual(event(migration, token, 'Transfer'), [A, B, 100n]);
  await balances(0, 100, 100, 100, 0, 0);
  if (!outgoing) await checkpoint('T', migration);
}

async function outgoingControl() {
  await setup(true);
  const D = C - 100;
  const permit = { owner: A, spender: S, value: 7, nonce: 0, deadline: D };
  const sig = Signature.from(
    await alice.signTypedData(
      { name: 'Fixture', version: '1', chainId, verifyingContract: token.target },
      {
        Permit: [
          'address owner',
          'address spender',
          'uint256 value',
          'uint256 nonce',
          'uint256 deadline',
        ].map((field) => {
          const [type, name] = field.split(' ');
          return { type, name };
        }),
      },
      permit,
    ),
  );
  const args = [A, S, 7, D, sig.v, sig.r, sig.s];
  await token.permit.staticCall(...args);
  for (const onTime of [true, false])
    await branch(onTime ? 'permit at D' : 'permit at D+1', async () => {
      if (onTime) {
        const result = await call(relay, token, 'permit', args, { at: D });
        assert.deepEqual(event(result, token, 'Approval'), [A, S, 7n]);
        await mine(D + 1);
      } else {
        await call(relay, token, 'permit', args, { at: D + 1, fail: /revert/i });
        assert.equal(
          history.at(-1).trace.output.slice(0, 10),
          token.interface.getError('ERC2612ExpiredSignature').selector,
        );
      }
      const grant = onTime ? 7n : 20n;
      async function check(amount) {
        assert.equal(await token.allowance(A, S), amount);
        assert.equal(await token.allowance(B, S), 0n);
        assert.equal(await token.nonces(A), onTime ? 1n : 0n);
        assert.equal(await token.balanceOf(B), 100n);
      }
      await check(grant);
      for (const mode of ['empty', 'funded', 'revoked', 'against B'])
        await branch(mode, async () => {
          const allowed = mode === 'revoked' ? 0n : grant;
          if (mode === 'revoked') await call(alice, token, 'approve', [S, 0]);
          await check(allowed);
          if (mode !== 'empty') await call(owner, token, 'transfer', [A, 1]);
          await check(allowed);
          assert.equal(await token.balanceOf(A), mode === 'empty' ? 0n : 1n);
          const success = mode === 'funded';
          const receipt = await call(
            spender,
            token,
            'transferFrom',
            [mode === 'against B' ? B : A, X, 1],
            success ? {} : { fail: /revert/i },
          );
          if (success) assert.deepEqual(event(receipt, token, 'Transfer'), [A, X, 1n]);
          else
            assert.equal(
              history.at(-1).trace.output.slice(0, 10),
              token.interface.getError(
                mode === 'empty' ? 'ERC20InsufficientBalance' : 'ERC20InsufficientAllowance',
              ).selector,
            );
          assert.equal(await token.balanceOf(A), mode === 'empty' || success ? 0n : 1n);
          assert.equal(await token.balanceOf(X), success ? 1n : 0n);
          await check(success ? grant - 1n : allowed);
        });
    });
}
await branch('separate outgoing allowance fixture', outgoingControl);

await setup();
await branch('second genesis refused', async () => {
  const other = statement(k2);
  await call(alice, anchor, 'bind', [k2.pub, other.proofs[0].mock], { fail: /second genesis/ });
  assert.equal(await anchor.genesis(A), id);
  await active(b, id, k1);
});
await branch('B rejects legacy key and pays with K1', async () => {
  const pay = authorization(B, k1, id, tokenData('transfer', [X, 1]));
  const bad = alice.signingKey.sign(signed.at(-1).digest).serialized;
  await call(alice, b, 'execute', [pay[0], bad], { fail: /signature/ });
  assert.equal(await b.next(id), 0n);
  await call(relay, b, 'execute', pay);
  assert.equal(await token.balanceOf(X), 1n);
  assert.equal(await token.balanceOf(B), 99n);
});
await branch('ERC-721 transferFrom via A and B', async () => {
  const nft = await deploy(owner, 'Collectible', A);
  for (const [wallet, to] of [
    [a, B],
    [b, X],
  ]) {
    const from = wallet.target;
    const data = nft.interface.encodeFunctionData('transferFrom', [from, to, 42]);
    await call(relay, wallet, 'execute', authorization(from, k1, id, data, 0, expiry, nft.target));
    assert.equal(await nft.ownerOf(42), to);
    assert.equal(await wallet.next(id), 1n);
  }
});
const original = claim();
const digest = signed.at(-1).digest;
const rotation = statement(
  k2,
  { predecessor_content_address: id.slice(2), activated_at: E, rotation_index: 1 },
  [k1, k2],
);
const [continuity, possession] = rotation.proofs.map((p) => p.mock);
const rotated = claim(k2, rotation.id);
const revocation = statement(
  null,
  { schema: 'trusty.pq_key_revocation.v1', revokes_content_address: id.slice(2) },
  [k1],
);
async function rotate(at) {
  const receipt = await call(relay, a, 'rotate', [k2.pub, E, continuity, possession], { at });
  assert.deepEqual(event(receipt, a, 'BindingRotated'), [id, rotation.id, k2.commitment]);
  assert.equal(await a.rotatedId(), rotation.id);
}
async function revoke(at) {
  const receipt = await call(relay, a, 'revoke', [revocation.proofs[0].mock], { at });
  assert.deepEqual(event(receipt, a, 'BindingRevoked'), [id, revocation.id]);
  assert(await a.revoked());
}
async function gap() {
  // Local fault injection only. Simulate an unavailable anchor read.
  const code = await provider.getCode(anchor.target);
  history.push({ fault: 'remove anchor runtime', address: anchor.target });
  await rpc('anvil_setCode', anchor.target, '0x');
  await reject(original, /revert/i, { at: R + 1 });
  await rpc('anvil_setCode', anchor.target, code);
  history.push({ restore: anchor.target, code });
}
await branch('scheduled rotation before R', async () => {
  for (const [oldProof, newProof] of [
    ['0x', possession],
    [continuity, '0x'],
    [possession, continuity],
  ]) {
    await call(relay, a, 'rotate', [k2.pub, E, oldProof, newProof], { fail: /revert|signature/i });
    assert.equal(await a.rotatedId(), ZeroHash);
    await active(a, id, k1);
  }
  await rotate(C - 1);
  await mine(R);
  for (const time of [E - 1, E])
    for (const useNew of [false, true]) {
      await branch((time === E ? 'E' : 'E-1') + (useNew ? ' K2' : ' K1'), async () => {
        const args = useNew ? rotated : original;
        if (useNew === (time === E)) {
          await call(relay, a, 'execute', args, { at: time });
          await balances(0, 200, 0, 0, 0, useNew ? 0 : 1);
        } else await reject(args, /binding/, { at: time });
        await active(b, id, k1);
        assert.equal(await a.next(rotation.id), time === E && useNew ? 1n : 0n);
      });
    }
  await gap();
  await reject(original, /binding/, { at: E });
  await call(relay, a, 'execute', rotated, { at: E + 1 });
  await balances(0, 200, 0, 0, 0, 0);
  await active(b, id, k1);
});

await mine(R);
await checkpoint('R');
assert.deepEqual(claim(), original);
await balances(0, 100, 100, 100, 0, 0);
await branch('changed calldata, missing proof and expiry', async () => {
  await reject(
    [{ ...original[0], data: tokenData('transferFrom', [bob.address, X, 100]) }, original[1]],
    /signature/,
  );
  await reject([original[0], '0x'], /revert/i);
  await reject(claim(k1, id, 0, R - 1), /expired/);
});
await branch('Bob revokes, failed CALL rolls back nonce', async () => {
  await call(bob, token, 'approve', [A, 0]);
  await reject(original, /call failed/);
  await balances(0, 100, 100, 0, 0, 0);
});
await branch('B has no incoming approval', async () => {
  await call(relay, b, 'execute', authorization(B, k1, id, original[0].data), { fail: /call failed/ });
  assert.equal(await b.next(id), 0n);
  await balances(0, 100, 100, 100, 0, 0);
});
await branch('anchor unavailable, same bytes succeed on recovery', async () => {
  await gap();
  await call(relay, a, 'execute', original, { at: R + 2 });
  await balances(0, 200, 0, 0, 0, 1);
});
await branch('anchor unavailable, then revocation', async () => {
  await gap();
  await revoke(R + 2);
  await reject(original, /inactive/, { at: R + 3 });
  await active(b, id, k1);
});
await branch('rotation after signing', async () => {
  await rotate(E);
  await reject(original, /binding/, { at: E + 1 });
  await active(b, id, k1);
});

const settlement = await call(relay, a, 'execute', original, { at: R + 1 });
assert.deepEqual(event(settlement, a, 'ClaimExecuted'), [id, 0n, token.target, digest]);
assert.deepEqual(event(settlement, token, 'Transfer'), [bob.address, B, 100n]);
await balances(0, 200, 0, 0, 0, 1);
console.log('PASS settlement A/B/Bob 0/200/0');
await branch('restore Bob without resetting the consumed nonce', async () => {
  await call(owner, token, 'transfer', [bob.address, 100]);
  await call(bob, token, 'approve', [A, 100]);
  await balances(0, 200, 100, 100, 0, 1);
  const fresh = claim(k1, id, 1);
  const wrong = claim(k1, rotation.id, 1);
  const at = R + 100;
  await branch('original bytes', () => reject(original, /nonce/, { at }));
  await branch('different signed binding', () => reject(wrong, /binding/, { at }));
  await branch('fresh nonce', async () => {
    await call(relay, a, 'execute', fresh, { at });
    await balances(0, 300, 0, 0, 0, 2);
  });
});
await balances(0, 200, 0, 0, 0, 1);
const abiSha256 = save(
  'abi.json',
  Object.fromEntries(Object.entries(artifacts).map(([name, x]) => [name, x.abi])),
);

const bundleHash = save('run.json', {
  abiSha256,
  chainId,
  C,
  client: await rpc('web3_clientVersion'),
  revision: '6c3989e32c3ece7ba84730363a2611f4c25c0f16',
  profile: 'pq_key_binding.v2',
  mode: 'local only: real detached ML-DSA-65, mocked EVM verification, assumed ECDSA retirement',
  addresses: {
    A,
    B,
    Bob: bob.address,
    token: token.target,
    keys: keys.target,
    anchor: anchor.target,
    factory: factory.target,
    logic: logic.target,
  },
  checkpoints,
  statements,
  signed,
  history,
  settlement,
});
console.log('evidence/run.json SHA-256', bundleHash);
if (process.argv.includes('--keep')) {
  console.log(
    'Local RPC',
    chain.url,
    { A, B, Bob: bob.address, token: token.target },
    'Press Ctrl+C to stop',
  );
  await once(process, 'SIGINT');
}
chain.close();
