// Verifies the same message with each version. Reports the median of 15 rounds, in random order.
import { createHmac, createSecretKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { verify } from '../src/webhook.ts';
import * as reference from '../test/reference.ts';

const NOW = 1_800_000_000;
const ROUNDS = 15;
const secret = reference.generateSecret();
const key = Buffer.from(secret.slice(6), 'base64');
const prepared = createSecretKey(key);
const encoder = new TextEncoder();

function cases(body: string) {
  const signature = reference.sign([secret], 'evt_1', NOW, body)['webhook-signature'];
  const headers = { id: 'evt_1', timestamp: String(NOW), signature };
  const plain = { 'webhook-id': 'evt_1', 'webhook-timestamp': String(NOW), 'webhook-signature': signature };
  return {
    'TypeScript, node:crypto': () => reference.verify(secret, plain, body, { now: NOW }).id === 'evt_1',
    'Blood, WebAssembly': () => verify(secret, headers, body, NOW) === 'accepted',
    // The last two only compare the HMAC, so they have a small advantage.
    'node:crypto, key prepared': () =>
      createHmac('sha256', prepared).update(`evt_1.${NOW}.${body}`).digest('base64') === signature.slice(3),
    'JavaScript, noble': () =>
      Buffer.from(hmac(sha256, key, encoder.encode(`evt_1.${NOW}.${body}`))).toString('base64') === signature.slice(3),
  };
}

const median = (values: number[]) => values.toSorted((a, b) => a - b)[Math.floor(values.length / 2)]!;

console.log(`node ${process.version}`);
for (const size of [200, 2_000, 100_000]) {
  const versions = Object.entries(cases('x'.repeat(size)));
  const times = new Map(versions.map(([name]) => [name, [] as number[]]));
  const calls = Math.max(20, Math.floor(4_000_000 / (size + 1_000)));
  for (let round = -3; round < ROUNDS; round++) {
    for (const [name, run] of versions.toSorted(() => Math.random() - 0.5)) {
      const start = process.hrtime.bigint();
      for (let i = 0; i < calls; i++) if (!run()) throw new Error(`${name} rejected a good message`);
      const each = Number(process.hrtime.bigint() - start) / calls / 1000;
      if (round >= 0) times.get(name)!.push(each); // The first three only warm up.
    }
  }
  for (const [name, values] of times) console.log(`${String(size).padStart(7)} B  ${name.padEnd(25)} ${median(values).toFixed(1).padStart(7)} µs`);
}
const wasm = readFileSync(new URL('../out/webhook.wasm', import.meta.url));
console.log(`module: ${wasm.length} B, ${gzipSync(wasm, { level: 9 }).length} B with gzip`);
