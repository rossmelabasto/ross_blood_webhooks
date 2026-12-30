# Webhook signatures in Blood

I rewrote one small real piece of [ross_hooks](https://github.com/rossmelabasto/ross_hooks), the library that signs and verifies webhooks, in [Blood](https://github.com/anomalyco/blood), and compiled it to WebAssembly to call it from Node.

**It is an experiment. Do not use it.** Blood is pre-alpha and its authors say that its cryptography is unaudited. ross_hooks keeps its TypeScript version.

## Result

- **It is correct where I could check it.** The same signatures as the TypeScript version in 20,000 random messages, and the same verdict in 40,000 valid and damaged ones.
- **It is not a reason to switch.** Node with the key prepared once is faster at every size.
- **It paid for itself anyway.** Comparing both showed that the TypeScript version accepts an empty secret and badly written base64.

Microseconds to verify one message, median of 15 rounds, Node 24, Intel Core Ultra 7 255HX:

| Message | TypeScript, as in ross_hooks | Blood, WebAssembly | noble, plain JavaScript* | node:crypto, key prepared* |
| --- | ---: | ---: | ---: | ---: |
| 200 B | 9.6 | 2.0 | 3.7 | **0.9** |
| 2 kB | 10.3 | 5.8 | 8.1 | **1.5** |
| 100 kB | 36.5 | 208.4 | 273.1 | **27.7** |

\* Only the HMAC, without the other checks, which gives them a small advantage.

The first two columns could make a nice headline, Blood 4.8 times faster, and it would be misleading. Node takes several microseconds to prepare the key on each call, whatever the size. Preparing it once removes that, and then OpenSSL wins. All of them are tiny next to the network.

The module takes 71 kB, 27 kB with gzip. `node:crypto` adds nothing.

## Where they differ

Blood's base64 is strict and Node's is lenient. Signatures without padding or with junk inside, a zero in front of the timestamp, and secrets with junk are accepted by the TypeScript version and refused by this one. None of them lets anybody forge a message. An empty secret does, because anybody can sign with it: this version refuses it.

## Run it

Needs Docker and Node 24. The compiler stays in a container, pinned by version and checksum, and runs without network.

```bash
npm install
npm run build   # tests, checks and compiles the Blood code
npm test        # compares it with the TypeScript version
npm run bench
```

- [`src/webhook.blood`](src/webhook.blood): the library. Its tests are next to it.
- [`src/exports.blood`](src/exports.blood): what JavaScript can call.
- [`src/webhook.ts`](src/webhook.ts): passes texts to the module's memory.

Made with Blood 0.0.26, which was one day old. It will change without backward compatibility, so expect this to stop compiling with later versions.
