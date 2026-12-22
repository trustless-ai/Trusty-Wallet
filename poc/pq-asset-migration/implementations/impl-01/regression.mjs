// Mutate copies only. A failed replay must name the relevant check.
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const dir = mkdtempSync(join(tmpdir(), 'pod-review-'));
const source = readFileSync('evidence/run.json');
function negative(name, edit, reason) {
  const run = JSON.parse(source);
  edit(run);
  writeFileSync(join(dir, 'evidence/run.json'), JSON.stringify(run));
  const result = spawnSync(process.execPath, [fileURLToPath(new URL('./replay.mjs', import.meta.url))], {
    cwd: dir,
    encoding: 'utf8',
    timeout: 60000,
  });
  assert.equal(result.status, 1, name + ' should fail replay');
  assert.match(result.stderr, reason);
  console.log('PASS rejected', name);
}
try {
  cpSync('evidence', join(dir, 'evidence'), { recursive: true });
  negative(
    'missing nonce controls',
    (r) => {
      r.history.splice(r.history.findIndex((h) => h.branch?.startsWith('restore Bob')));
    },
    /control coverage/,
  );
  negative(
    'wrong R hash',
    (r) => {
      r.checkpoints.R.header.hash = '0x' + '00'.repeat(32);
    },
    /R header/,
  );
  negative(
    'missing updates',
    (r) => {
      r.statements = r.statements.filter((s) => s.id === r.checkpoints.P.a[0]);
    },
    /missing statement/,
  );
  negative(
    'invalid rotation proof',
    (r) => {
      r.statements.find((s) => s.proofs.length === 2).proofs[1].signature =
        r.statements[0].proofs[0].signature;
    },
    /invalid PQ proof/,
  );
  negative(
    'failed receipt with same transaction hash',
    (r) => {
      r.settlement = r.history.find(
        (h) => h.receipt?.transactionHash === r.settlement.transactionHash && h.receipt.status === '0x0',
      ).receipt;
    },
    /settlement receipt/,
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}
