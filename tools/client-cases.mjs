import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

const payloadPath = new URL('../client-cases/content.json', import.meta.url);
const [command, draftPath] = process.argv.slice(2);

if (!['encrypt', 'decrypt'].includes(command) || !draftPath || process.stdin.isTTY) {
  console.error('Usage: pipe the password to node tools/client-cases.mjs encrypt|decrypt path/to/draft.json');
  process.exit(1);
}

process.stdin.setEncoding('utf8');
let phrase = '';
for await (const chunk of process.stdin) phrase += chunk;
phrase = phrase.replace(/\r?\n$/, '');
if (!phrase) throw new Error('A password is required.');

const deriveKey = salt => pbkdf2Sync(phrase, salt, 600_000, 32, 'sha256');

if (command === 'encrypt') {
  const draft = JSON.parse(await readFile(draftPath, 'utf8'));
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', deriveKey(salt), iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(draft), 'utf8'), cipher.final(), cipher.getAuthTag(),
  ]);

  const payload = { salt, iv, ciphertext };
  for (const key of Object.keys(payload)) payload[key] = payload[key].toString('base64');
  await writeFile(payloadPath, JSON.stringify(payload, null, 2) + '\n');
} else {
  const payload = JSON.parse(await readFile(payloadPath, 'utf8'));
  const ciphertext = Buffer.from(payload.ciphertext, 'base64');
  const salt = Buffer.from(payload.salt, 'base64');
  const iv = Buffer.from(payload.iv, 'base64');
  const decipher = createDecipheriv('aes-256-gcm', deriveKey(salt), iv);
  decipher.setAuthTag(ciphertext.subarray(-16));
  const plaintext = Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
  await writeFile(draftPath, JSON.stringify(JSON.parse(plaintext), null, 2) + '\n', { mode: 0o600 });
}
