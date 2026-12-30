import { readFileSync } from 'node:fs';

/** The answers of `webhook_verify`, by number. */
const VERDICTS = ['accepted', 'missing_headers', 'bad_timestamp', 'too_old', 'too_new', 'mismatch', 'bad_secret', 'not_text'] as const;
export type Verdict = (typeof VERDICTS)[number];

interface Exports {
  memory: WebAssembly.Memory;
  blood_alloc(size: number, align: number): number;
  blood_free(pointer: number, size: number): void;
  webhook_sign(...values: (number | bigint)[]): number;
  webhook_verify(...values: (number | bigint)[]): number;
  __wasm_call_ctors?(): void;
}

const bytes = readFileSync(new URL('../out/webhook.wasm', import.meta.url));
const wasm = new WebAssembly.Instance(new WebAssembly.Module(bytes)).exports as unknown as Exports;
wasm.__wasm_call_ctors?.();

export const memoryBytes = () => wasm.memory.buffer.byteLength;

const SIGNATURE_LEN = 44;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Writes the texts one after the other in one block, and gives their pointers and lengths. */
function withTexts<T>(texts: string[], extra: number, run: (slices: number[], extra: number) => T): T {
  // A UTF-16 unit takes at most 3 bytes in UTF-8.
  const size = texts.reduce((sum, text) => sum + text.length * 3, extra) || 1;
  const block = wasm.blood_alloc(size, 16) >>> 0;
  if (block === 0) throw new Error('the module has no memory left');
  try {
    const slices: number[] = [];
    let at = block + extra;
    for (const text of texts) {
      const { written } = encoder.encodeInto(text, new Uint8Array(wasm.memory.buffer, at, text.length * 3));
      slices.push(at, written);
      at += written;
    }
    return run(slices, block);
  } finally {
    wasm.blood_free(block, size);
  }
}

export function sign(secret: string, id: string, timestamp: number, body: string): string {
  return withTexts([secret, id, body], SIGNATURE_LEN, ([sp, sl, ip, il, bp, bl], out) => {
    const code = wasm.webhook_sign(sp!, sl!, ip!, il!, BigInt(timestamp), bp!, bl!, out, SIGNATURE_LEN);
    if (code !== 0) throw new Error(VERDICTS[code]);
    return `v1,${decoder.decode(new Uint8Array(wasm.memory.buffer, out, SIGNATURE_LEN))}`;
  });
}

export function verify(
  secret: string,
  headers: { id: string; timestamp: string; signature: string },
  body: string,
  now: number,
  tolerance = 300,
): Verdict {
  const texts = [secret, headers.id, headers.timestamp, headers.signature, body];
  return withTexts(texts, 0, (slices) => VERDICTS[wasm.webhook_verify(...slices, BigInt(now), BigInt(tolerance))]!);
}
