import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { strict as assert } from 'node:assert';
import { Contract, ContractFactory, JsonRpcProvider, getAddress, sha256 } from 'ethers';
import solc from 'solc';

export const chainId = 31337;
export const start = 1800000000;
export const out = 'evidence';
export function save(name, data) {
  mkdirSync(out, { recursive: true });
  const bytes = Buffer.from(
    JSON.stringify(data, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2) + '\n',
  );
  writeFileSync(out + '/' + name, bytes);
  return sha256(bytes);
}

export function compile() {
  const input = {
    language: 'Solidity',
    sources: { 'Fixture.sol': { content: readFileSync('contracts/Fixture.sol', 'utf8') } },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: 'prague',
      viaIR: true,
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode'] } },
    },
  };
  const result = JSON.parse(
    solc.compile(JSON.stringify(input), {
      import: (path) => ({ contents: readFileSync('node_modules/' + path, 'utf8') }),
    }),
  );
  for (const e of result.errors ?? []) if (e.severity === 'error') throw Error(e.formattedMessage);
  return result.contracts['Fixture.sol'];
}

export async function launch(artifacts = {}) {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  const url = 'http://127.0.0.1:' + port;
  const child = spawn(
    'anvil',
    [
      '--host',
      '127.0.0.1',
      '--port',
      String(port),
      '--hardfork',
      'prague',
      '--chain-id',
      String(chainId),
      '--timestamp',
      String(start),
      '--silent',
    ],
    { stdio: ['ignore', 'ignore', 'inherit'] },
  );
  let error;
  child.on('error', (e) => (error = e));
  const provider = new JsonRpcProvider(url, chainId, {
    staticNetwork: true,
    cacheTimeout: -1,
    batchMaxCount: 1,
  });
  function close() {
    provider.destroy();
    child.kill();
  }
  process.once('exit', close);
  process.once('SIGTERM', () => {
    close();
    process.exit(143);
  });
  for (let i = 0; i < 100; i++) {
    if (error) throw error;
    if (child.exitCode !== null) throw Error('Anvil stopped');
    try {
      if ((await fetch(url)).status) break;
    } catch {
      await sleep(40);
    }
  }
  const rpc = (method, ...params) => provider.send(method, params);
  assert.equal(Number(await rpc('eth_chainId')), chainId);
  const block = async (tag = 'latest') => rpc('eth_getBlockByNumber', tag, false);
  assert.equal(Number((await block()).timestamp), start);
  const history = [];
  async function chainReceipt(hash) {
    let receipt;
    for (let i = 0; i < 100 && !receipt; i++) {
      receipt = await rpc('eth_getTransactionReceipt', hash);
      if (!receipt) await sleep(10);
    }
    assert(receipt, hash);
    return receipt;
  }
  async function send(w, tx, label, { at, fail, authorizationList } = {}) {
    const nonce = Number(await rpc('eth_getTransactionCount', w.address, 'latest'));
    const raw = await w.signTransaction({
      ...tx,
      nonce,
      chainId,
      gasLimit: 12000000n,
      type: authorizationList ? 4 : 2,
      authorizationList,
      maxFeePerGas: 3000000000n,
      maxPriorityFeePerGas: 1000000000n,
    });
    at ??= Number((await block()).timestamp) + 1;
    await rpc('evm_setNextBlockTimestamp', at);
    const hash = await rpc('eth_sendRawTransaction', raw);
    const receipt = await chainReceipt(hash);
    const header = await block(receipt.blockNumber);
    assert.equal(Number(header.timestamp), at);
    const row = { label, raw, receipt, header };
    history.push(row);
    if (receipt.status === '0x0') {
      row.trace = await rpc('debug_traceTransaction', hash, { tracer: 'callTracer' });
      assert(fail, label + ': ' + JSON.stringify(row.trace).slice(-600));
      assert.match(JSON.stringify(row.trace), fail, label);
    } else assert(!fail, label + ': unexpected success');
    return receipt;
  }
  const call = async (w, c, fn, args = [], opts = {}) =>
    send(w, await c[fn].populateTransaction(...args), opts.label ?? fn, opts);
  async function deploy(w, name, ...args) {
    const { abi, evm } = artifacts[name];
    const factory = new ContractFactory(abi, evm.bytecode.object);
    const receipt = await send(w, await factory.getDeployTransaction(...args), 'deploy ' + name);
    return new Contract(getAddress(receipt.contractAddress), abi, provider);
  }
  async function branch(name, fn) {
    const id = await rpc('evm_snapshot');
    const parent = await block();
    history.push({ branch: name, from: parent.hash });
    try {
      await fn();
    } finally {
      assert(await rpc('evm_revert', id));
      assert.equal((await block()).hash, parent.hash);
      history.push({ end: name });
    }
    console.log('PASS', name);
  }
  async function mine(at) {
    await rpc('evm_setNextBlockTimestamp', at);
    await rpc('evm_mine');
    history.push({ mine: at });
    assert.equal(Number((await block()).timestamp), at);
  }
  return { url, close, chainReceipt, provider, rpc, block, history, send, call, deploy, branch, mine };
}
