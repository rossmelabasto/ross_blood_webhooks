import assert from 'node:assert/strict';
import { randomBytes, randomInt } from 'node:crypto';
import { test } from 'node:test';
import { memoryBytes, sign, verify } from '../src/webhook.ts';
import * as reference from './reference.ts';

const NOW = 1_800_000_000;
const pick = <T>(options: readonly T[]): T => options[randomInt(options.length)]!;
const text = (max: number) => {
  const alphabet = ['a', 'Z', '7', '.', '"', '{', ' ', '\n', 'ñ', '漢', '🩸', '\0'];
  return Array.from({ length: randomInt(max) }, () => pick(alphabet)).join('');
};

function referenceVerdict(secret: string, h: { id: string; timestamp: string; signature: string }, body: string) {
  try {
    const headers = { 'webhook-id': h.id, 'webhook-timestamp': h.timestamp, 'webhook-signature': h.signature };
    reference.verify(secret, headers, body, { now: NOW });
    return 'accepted';
  } catch (error) {
    return (error as reference.SignatureError).reason;
  }
}

test('signs the same as the TypeScript version, whatever the text and its length', () => {
  for (let i = 0; i < 20_000; i++) {
    const secret = `whsec_${randomBytes(randomInt(1, 100)).toString('base64')}`;
    const [id, body] = [text(40), text(i % 100 === 0 ? 5000 : 200)];
    const timestamp = randomInt(2 ** 40);
    const expected = reference.sign([secret], id, timestamp, body)['webhook-signature'];
    assert.equal(sign(secret, id, timestamp, body), expected);
  }
});

test('gives the same verdict as the TypeScript version on valid and damaged messages', () => {
  const seen = new Map<string, number>();
  for (let i = 0; i < 40_000; i++) {
    const secret = reference.generateSecret();
    const sent = NOW + pick([0, 0, 0, -300, 300, -301, 301]);
    let body = text(120);
    const headers = {
      id: `evt_${i}`,
      timestamp: String(sent),
      signature: reference.sign([secret], `evt_${i}`, sent, body)['webhook-signature'],
    };
    const damage = pick(['none', 'none', 'body', 'id', 'header', 'timestamp', 'version', 'rotation', 'flip']);
    if (damage === 'body') body += 'x';
    if (damage === 'id') headers.id += '1';
    if (damage === 'header') headers[pick(['id', 'timestamp', 'signature'] as const)] = '';
    if (damage === 'timestamp') headers.timestamp = pick(['1e9', '-1', ' 1', 'NaN', '1.5']);
    if (damage === 'version') headers.signature = headers.signature.replace('v1', 'v2');
    if (damage === 'rotation') headers.signature = `v1,${randomBytes(32).toString('base64')} ${headers.signature}`;
    if (damage === 'flip') {
      const raw = Buffer.from(headers.signature.slice(3), 'base64');
      raw[randomInt(32)]! ^= 1 << randomInt(8);
      headers.signature = `v1,${raw.toString('base64')}`;
    }
    const expected = referenceVerdict(secret, headers, body);
    assert.equal(verify(secret, headers, body, NOW), expected, damage);
    seen.set(expected, (seen.get(expected) ?? 0) + 1);
  }
  assert.equal(seen.size, 6, `every verdict has to appear: ${[...seen]}`);
});

test('is stricter than the TypeScript version with what nobody should send', () => {
  const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
  const good = { id: 'e', timestamp: `${NOW}`, signature: reference.sign([secret], 'e', NOW, '{}')['webhook-signature'] };
  const cases = {
    'signature without padding': [secret, { ...good, signature: good.signature.replace(/=+$/, '') }, 'mismatch'],
    'junk inside the signature': [secret, { ...good, signature: good.signature.replace(/(.{10})/, '$1!') }, 'mismatch'],
    'timestamp with a zero in front': [secret, { ...good, timestamp: `0${NOW}` }, 'mismatch'],
    'secret with junk': [`${secret}%%`, good, 'bad_secret'],
    'empty secret': ['', { ...good, signature: reference.sign([''], 'e', NOW, '{}')['webhook-signature'] }, 'bad_secret'],
  } as const;
  for (const [name, [key, headers, expected]] of Object.entries(cases)) {
    assert.equal(referenceVerdict(key, headers, '{}'), 'accepted', name);
    assert.equal(verify(key, headers, '{}', NOW), expected, name);
  }
});

test('memory does not grow after many calls', () => {
  const run = () => {
    for (let i = 0; i < 10_000; i++) verify('whsec_AAAA', headers, body, NOW);
  };
  const body = 'x'.repeat(10_000);
  const headers = { id: 'a', timestamp: `${NOW}`, signature: 'v1,AAAA' };
  run();
  const before = memoryBytes();
  run();
  assert.equal(memoryBytes(), before);
});
