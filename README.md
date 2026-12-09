<h1 align="center">nosecrypto</h1>

<p align="center">
<b>JOSE for Node.js, Bun, browsers, and Cloudflare Workers.</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-blue.svg" /></a>
  <a href="https://nodejs.org/"><img alt="Node.js &gt;=20" src="https://img.shields.io/badge/node-%3E%3D20-339933.svg" /></a>
  <a href="https://github.com/dbrrt/nosecrypto/actions/workflows/ci.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/dbrrt/nosecrypto/ci.yml?branch=main&label=tests" /></a>
  <a href="https://github.com/dbrrt/nosecrypto/actions/workflows/ci.yml"><img alt="coverage" src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/dbrrt/nosecrypto/main/.github/coverage.json" /></a>
</p>

<p align="center">
  <a href="https://dbrrt.github.io/nosecrypto/">Docs</a>
  ·
  <a href="#install">Install</a>
  ·
  <a href="#features">Features</a>
  ·
  <a href="#docs">Docs</a>
  ·
  <a href="#build-from-source">Build from source</a>
  ·
  <a href="#benchmarks">Benchmarks</a>
  ·
  <a href="#security">Security</a>
  ·
  <a href="#license">License</a>
</p>

```js
import { SignJWT, jwtVerify } from "nosecrypto"

const secret = new TextEncoder().encode("shared-secret")
const token = await new SignJWT({ sub: "alice" })
  .setProtectedHeader({ alg: "HS256" })
  .sign(secret)
const { payload } = await jwtVerify(token, secret)
```

## Install

Node.js 20 or newer, loaded as an ES module.

```bash
npm install nosecrypto
```

[Install guide](https://dbrrt.github.io/nosecrypto/guide/#install)

## Features

- Node.js and Bun keep a prepared key as a KeyObject, and browsers and Workers use WebCrypto.
- The Node implementation loads on the first call.
- A token from this package verifies with jose, and a jose token verifies here, for the algorithms this package implements.
- A repeated JWK object is imported once.

## Docs

https://dbrrt.github.io/nosecrypto/

## Build from source

Clone the repository. Tasks use Bun 1.4.4, Node.js 24.19.0, and moon 2.6.8.

| Task | Description |
| --- | --- |
| `moon run nosecrypto:test` | Run the tests |
| `moon run nosecrypto:coverage` | Require full line and function coverage and rewrite the badge |
| `moon run nosecrypto:typecheck` | Check TypeScript |
| `moon run nosecrypto:build` | Emit dist |
| `moon run nosecrypto:bench` | Time one sign or verify |
| `moon run site:build` | Build the documentation site |
| `moon run site:dev` | Start the documentation site |

## Benchmarks

Each cell is the mean milliseconds for one sign or verify on darwin arm64 with Bun 1.4.4, the run is not a ranking, RS256 sign is the RSA operation, and the other cells are the JavaScript around that call.

| Library | HS256 sign | HS256 verify | RS256 sign | RS256 verify | ES256 sign | ES256 verify |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| nosecrypto 0.0.3 | 0.0009 ms | 0.0011 ms | 0.3705 ms | 0.0089 ms | 0.0122 ms | 0.0286 ms |
| jose 6.3.0 | 0.0118 ms | 0.0123 ms | 0.3902 ms | 0.0213 ms | 0.0253 ms | 0.0424 ms |
| jsonwebtoken 9.0.3 | 0.0031 ms | 0.0040 ms | 0.4564 ms | 0.0169 ms | 0.0215 ms | 0.0327 ms |
| fast-jwt 6.3.7 | 0.0010 ms | 0.0015 ms | 0.3798 ms | 0.0094 ms | 0.0127 ms | 0.0293 ms |

[How this was timed](bench/compare.ts)

## Security

`RSA-OAEP` hashes with SHA-1. Use `RSA-OAEP-256`.

## License

[MIT](LICENSE)
