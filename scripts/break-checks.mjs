// Removes one security check at a time and runs the tests, which must notice.
// A check whose loss goes unnoticed has no test. Works on a copy of the source,
// so the repository is not touched. Takes about a minute for each check.
//
//   node scripts/break-checks.mjs [word in the name of a check]
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const checks = [
  ['the ML-KEM secret', 'src/seal.rs', 'own.as_bytes(), kem].concat()', 'own.as_bytes(), &kem[..0]].concat()'],
  ['the secret that proves the sender', 'src/seal.rs', 'one_time.as_bytes().as_slice(), own.as_bytes()', 'one_time.as_bytes().as_slice(), one_time.as_bytes()'],
  ['the secret made for one message', 'src/seal.rs', 'one_time.as_bytes().as_slice(), own.as_bytes()', 'own.as_bytes().as_slice(), own.as_bytes()'],
  ['refusing weak X25519 keys', 'src/seal.rs', 'if !one_time.was_contributory() || !own.was_contributory()', 'if false'],
  ['the message ID in the context', 'src/seal.rs', 'add(self.id);', ''],
  ['the sender in the context', 'src/seal.rs', 'add(&base_address(self.from));', ''],
  ['the recipients in the context', 'src/seal.rs', 'self.to.iter().for_each(|address| add(&base_address(address)));', ''],
  ['the user ID in the context', 'src/cloud.rs', 'format!("{uid}/{id}")', '{ let _ = uid; id.to_owned() }'],
  ['dropping what a message says about itself', 'src/cloud.rs', 'envelope.protection = None;', ''],
  ['marking readable messages', 'src/cloud.rs', 'envelope.protection = Some(Protection::Plain);', ''],
  ['stopping at a changed key', 'src/cloud.rs', 'crate::unix_now())? == Trust::Changed {', 'crate::unix_now())? == Trust::Outdated {'],
  ['waiting for a new key to be confirmed', 'src/cloud.rs', 'self.keys.see(&envelope.from_email, &now, crate::unix_now())?;', 'self.keys.confirm(&envelope.from_email, &now)?;'],
  ['keeping the key of another computer', 'src/cloud.rs', '(_, None) => {', '(_, None) | (None, Some(_)) => {'],
  ['refusing chat as readable text', 'src/cloud.rs', 'if message.kind == Kind::Chat && !message.plain {', 'if false {'],
  ['encrypting by default', 'src/carrier.rs', 'let sealed = message.kind == Kind::Chat && !message.plain;', 'let sealed = false;'],
  ['checking mail before anything goes out', 'src/carrier.rs', 'self.check_mail(gmail, &by_gmail).await?;', ''],
  ['stopping at a changed key in mail', 'src/keys.rs', 'Some(Known { offered: Some(_), .. }) => return Err(changed(&address)),', ''],
  ['the date inside an encrypted mail', 'src/keys.rs', 'mail.date = DATES', 'let _ = DATES'],
  ['listing a repeated mail once', 'src/watch.rs', 'messages.retain(|message| repeats.is_new(message));', 'messages.retain(|message| repeats.is_new(message) || true);'],
  ['history: what a message belongs to', 'src/history_key.rs', 'for part in [self.account, self.sender, self.id] {', 'for part in [self.account] {'],
  ['history: no new key for an encrypted file', 'src/history.rs', 'let Some(key) = HistoryKey::load(entry)? else {', 'let Some(key) = HistoryKey::ensure(entry).map(Some)? else {'],
  ['history: noticing another key', 'src/history.rs', 'key.id() == key_id(&setup)?,', 'true || key.id() == key_id(&setup)?,'],
  ['history: dropping the readable messages', 'src/history.rs', 'db.execute_batch("DROP TABLE messages")?;', ''],
  ['history: importing only the right key', 'src/history.rs', 'Some(id) => ensure!(id == key.id(),', 'Some(id) => ensure!(id == key.id() || true,'],
  ['history: keeping a key that is there', 'src/history.rs', 'is_none_or(|saved| saved.id() == key.id())', 'is_none_or(|_| true)'],
  ['sender check: ignoring comments in Gmail results', 'src/message.rs', '.map(without_comments).find(', '.map(str::to_owned).find('],
  ['sender check: DMARC for the domain shown', 'src/message.rs', '.is_none_or(|from| from == domain)', '.is_none_or(|_| true)'],
  ['sender check: DKIM signed by the domain shown', 'src/message.rs', '.is_some_and(|signer| aligned(&signer))', '.is_some_and(|_| true)'],
  ['sender check: marking mail', 'src/message.rs', 'let sender_unverified = !gmail_confirmed_sender(results, &from);', 'let sender_unverified = { drop(results); false };'],
  ['sender check: the warning on screen', 'src/view.rs', 'let unverified = message.sender_unverified.then(', 'let unverified = false.then('],
  ['password: twelve characters', 'src/firebase.rs', 'new.chars().count() < MIN_PASSWORD_CHARS', 'false'],
  ['password: a new one differs', 'src/firebase.rs', 'if current == Some(new) {', 'if false {'],
  ['password: checked before Firebase is asked', 'src/cloud.rs', 'firebase::check_new_password(new, Some(current))?;', ''],
  ['wizard: app passwords without spaces', 'src/wizard.rs', '.split_whitespace().collect();', '.to_string();'],
  ['wizard: nothing saved when Gmail alone fails', 'src/wizard.rs', 'if !firebase {', 'if false {'],
  ['wizard: the filter skips the inbox', 'src/wizard.rs', 'property("shouldArchive", "true"),', ''],
  ['wizard: the filter is for the +hermes address', 'src/wizard.rs', 'let to = config::plus_address(&config::base_address(account))?;', 'let to = config::base_address(account);'],
  ['wizard: quotes escaped in the filter', 'src/wizard.rs', `.replace('\\'', "&apos;")`, ''],
];

const root = fileURLToPath(new URL('..', import.meta.url));
const wanted = checks.filter(([name]) => name.includes(process.argv[2] ?? ''));
const copy = mkdtempSync(join(tmpdir(), 'hermes-break-'));
let missed = 0;
try {
  for (const part of ['src', 'firebase', 'Cargo.toml', 'Cargo.lock']) cpSync(join(root, part), join(copy, part), { recursive: true });
  const test = () => spawnSync('cargo', ['test', '--quiet'], {
    cwd: copy, encoding: 'utf8', maxBuffer: 1 << 28,
    env: { ...process.env, CARGO_TARGET_DIR: join(process.env.CARGO_TARGET_DIR ?? join(root, 'target'), 'break-checks') },
  });
  if (test().status !== 0) throw new Error('the tests fail before anything is removed');
  for (const [name, file, from, to] of wanted) {
    const path = join(copy, file);
    const original = readFileSync(path, 'utf8');
    if (original.split(from).length !== 2) {
      missed++;
      console.log(`NOT FOUND  ${name}: update this script`);
      continue;
    }
    writeFileSync(path, original.replace(from, () => to));
    const run = test();
    writeFileSync(path, original);
    const failed = (run.stdout.match(/^ {4}\S+::\S+$/gm) ?? []).length;
    if (/^error(\[|: could not compile)/m.test(run.stderr)) {
      missed++;
      console.log(`BROKEN     ${name}: does not compile without it`);
    } else if (run.status === 0) {
      missed++;
      console.log(`UNNOTICED  ${name}`);
    } else {
      console.log(`noticed    ${name} (${failed} tests)`);
    }
  }
} finally {
  rmSync(copy, { recursive: true, force: true });
}
console.log(missed ? `\n${missed} of ${wanted.length} need attention.` : `\nAll ${wanted.length} are covered.`);
process.exit(missed ? 1 : 0);
