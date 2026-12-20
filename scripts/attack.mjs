// Attacks Hermes with a hostile database and a hostile mailbox, and prints what
// was tried and how it answered. Everything stays on this computer: the attacks
// are tests in src/attacks.rs, against a local server with made-up accounts.
//
//   node scripts/attack.mjs
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const run = spawnSync('cargo', ['test', '--quiet', 'attacks::', '--', '--nocapture', '--test-threads=1'], {
  cwd: fileURLToPath(new URL('..', import.meta.url)), encoding: 'utf8', maxBuffer: 1 << 28,
});
if (run.error) throw run.error;
const lines = run.stdout.split(/\r?\n/);
const found = { HELD: [], LIMIT: [] };
lines.forEach((line, at) => {
  // The test runner may print its own marks in front.
  const match = line.match(/(HELD|LIMIT) {2,3}(.+)$/);
  if (match) found[match[1]].push([match[2], (lines[at + 1] ?? '').trim()]);
});
const list = entries => entries.forEach(([attack, answer]) => console.log(`- ${attack}\n    ${answer}`));
console.log(`Held (${found.HELD.length}):`);
list(found.HELD);
console.log(`\nKnown limits (${found.LIMIT.length}), see docs/encryption.md:`);
list(found.LIMIT);
if (run.status !== 0) {
  console.log(`\nAN ATTACK SUCCEEDED, or the tests did not run:\n${run.stdout}\n${run.stderr}`);
  process.exit(1);
}
console.log('\nNo other attack succeeded.');
