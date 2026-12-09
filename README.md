# nosecrypto

[![CI](https://github.com/dbrrt/nosecrypto/actions/workflows/ci.yml/badge.svg)](https://github.com/dbrrt/nosecrypto/actions/workflows/ci.yml)
[![coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/dbrrt/nosecrypto/main/.github/coverage.json)](https://github.com/dbrrt/nosecrypto/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/nosecrypto)](https://www.npmjs.com/package/nosecrypto)
[![license](https://img.shields.io/github/license/dbrrt/nosecrypto)](https://github.com/dbrrt/nosecrypto/blob/main/LICENSE)
[![node](https://img.shields.io/node/v/nosecrypto)](https://nodejs.org)

JOSE for Node.js, Bun, browsers, and Cloudflare Workers. On Node.js and Bun, `SignJWT` and `jwtVerify` call `node:crypto`, so a prepared key stays a `KeyObject`. Browsers and Workers use WebCrypto. The Node implementation is loaded when an operation runs, so importing the package does not load `node:crypto`.

## Install

Node.js 20 or newer. The package is ESM.

```bash
npm install nosecrypto
```

```js
import { SignJWT, jwtVerify } from "nosecrypto"

const secret = new TextEncoder().encode("shared-secret")
const token = await new SignJWT({ sub: "alice" }).setProtectedHeader({ alg: "HS256" }).sign(secret)
const { payload } = await jwtVerify(token, secret)
```

The exported surface matches the `jose` calls keylab makes:

| Export | What it does |
| --- | --- |
| `SignJWT` | Compact JWT. `setProtectedHeader`, the claim setters, and `sign` |
| `jwtVerify` | Signature, `exp`, `nbf`, and optional `iss`, `sub`, `aud`, `clockTolerance`, `algorithms` |
| `generateKeyPair` | RS, PS, ES, Ed25519, RSA-OAEP, ECDH-ES |
| `importJWK`, `importPKCS8`, `importSPKI` | Key import. A repeated JWK object is imported once |
| `exportJWK`, `exportPKCS8`, `exportSPKI` | Key export |
| `createLocalJWKSet` | In-memory JWKS, selected by `kid` |
| `CompactEncrypt`, `compactDecrypt` | Compact JWE for `dir`, `RSA-OAEP` (and the SHA-256/384/512 OAEP variants), and `ECDH-ES` |
| `errors` | The `jose` error classes those calls throw |

Content encryption is `A128GCM`, `A192GCM`, `A256GCM`, `A128CBC-HS256`, `A192CBC-HS384`, and `A256CBC-HS512`.

Tokens and JWE from this package verify with `jose`, and tokens and JWE from `jose` verify here, for the algorithms above. This package does not implement remote JWKS, flattened or general serialization, ML-DSA, or `RSA1_5`.

Browsers and Workers resolve the `browser`, `worker`, and `workerd` export, which is WebCrypto only. Node and Bun resolve the default export. That export also uses WebCrypto when `process.versions.node` is missing, when a document is present, or when `navigator.userAgent` contains `Cloudflare-Workers`, including a Worker with Node.js compatibility enabled.

## Benchmark

`bun run bench` times one sign or verify at a time. nosecrypto builds a `SignJWT` on every call and reuses the key. `jose` reuses a `CryptoKey`. `jsonwebtoken` receives a secret or PEM on every call, with `noTimestamp: true`. `fast-jwt` reuses a signer or verifier created once, with `noTimestamp: true`. Optional window in milliseconds (`bun run bench 400`).

Mean time per call on darwin arm64, Bun 1.4.4, 400 ms window. Lower is faster.

| Operation | nosecrypto | jose | jsonwebtoken | fast-jwt |
| --- | ---: | ---: | ---: | ---: |
| HS256 sign | 0.0009 ms | 0.0118 ms | 0.0031 ms | 0.0010 ms |
| HS256 verify | 0.0011 ms | 0.0123 ms | 0.0040 ms | 0.0015 ms |
| RS256 sign | 0.3705 ms | 0.3902 ms | 0.4564 ms | 0.3798 ms |
| RS256 verify | 0.0089 ms | 0.0213 ms | 0.0169 ms | 0.0094 ms |
| ES256 sign | 0.0122 ms | 0.0253 ms | 0.0215 ms | 0.0127 ms |
| ES256 verify | 0.0286 ms | 0.0424 ms | 0.0327 ms | 0.0293 ms |

RS256 sign is the RSA operation. The other rows are the JavaScript around that call.

```bash
bun install
bun test
bun run test:coverage
bun run typecheck
bun run bench
```

## License

[MIT](LICENSE).
