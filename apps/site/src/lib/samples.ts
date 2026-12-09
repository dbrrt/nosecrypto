export const installCommand = "npm install nosecrypto";

export const signSample = `import { SignJWT, jwtVerify } from "nosecrypto"

const secret = new TextEncoder().encode("shared-secret")
const token = await new SignJWT({ sub: "alice" })
  .setProtectedHeader({ alg: "HS256" })
  .sign(secret)
const { payload } = await jwtVerify(token, secret)
`;

export const payloadSample = `{ sub: "alice" }`;

const rsaSample = (alg: string) => `import { SignJWT, generateKeyPair, jwtVerify } from "nosecrypto"

const { publicKey, privateKey } = await generateKeyPair("${alg}")
const token = await new SignJWT({ sub: "alice" })
  .setProtectedHeader({ alg: "${alg}" })
  .sign(privateKey)
const { payload } = await jwtVerify(token, publicKey)
`;

export const heroSamples = [
  { id: "HS256", file: "sign.mjs", resultLabel: "payload", code: signSample, result: payloadSample },
  { id: "RS256", file: "sign.mjs", resultLabel: "payload", code: rsaSample("RS256"), result: payloadSample },
  { id: "ES256", file: "sign.mjs", resultLabel: "payload", code: rsaSample("ES256"), result: payloadSample },
  { id: "EdDSA", file: "sign.mjs", resultLabel: "payload", code: rsaSample("EdDSA"), result: payloadSample },
  {
    id: "A256GCM",
    file: "encrypt.mjs",
    resultLabel: "plaintext",
    code: `import { CompactEncrypt, compactDecrypt, generateKeyPair } from "nosecrypto"

const { publicKey, privateKey } = await generateKeyPair("RSA-OAEP-256")
const jwe = await new CompactEncrypt(new TextEncoder().encode("hello"))
  .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM" })
  .encrypt(publicKey)
const { plaintext } = await compactDecrypt(jwe, privateKey)
new TextDecoder().decode(plaintext)
`,
    result: `"hello"`,
  },
];

export const verifySample = `import { SignJWT, jwtVerify } from "nosecrypto"

const secret = new TextEncoder().encode("shared-secret")
const token = await new SignJWT({ sub: "alice" })
  .setIssuer("https://issuer.example")
  .setAudience("api")
  .setExpirationTime("2h")
  .setProtectedHeader({ alg: "HS256" })
  .sign(secret)
const { payload } = await jwtVerify(token, secret, {
  issuer: "https://issuer.example",
  audience: "api",
})
`;

export const encryptSample = `import { CompactEncrypt, compactDecrypt, generateKeyPair } from "nosecrypto"

const { publicKey, privateKey } = await generateKeyPair("RSA-OAEP-256")
const jwe = await new CompactEncrypt(new TextEncoder().encode("hello"))
  .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM" })
  .encrypt(publicKey)
const { plaintext } = await compactDecrypt(jwe, privateKey)
`;

export const keysSample = `import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from "nosecrypto"

const { publicKey, privateKey } = await generateKeyPair("ES256")
const jwk = await exportJWK(publicKey)
const token = await new SignJWT({ sub: "alice" })
  .setProtectedHeader({ alg: "ES256", kid: "one" })
  .sign(privateKey)
const { payload } = await jwtVerify(
  token,
  createLocalJWKSet({ keys: [{ ...jwk, kid: "one" }] }),
)
`;

export const runtimeSample = `import { useBackend } from "nosecrypto"

useBackend("web")
`;

export const benchCaption =
  "Each cell is the mean milliseconds for one sign or verify on darwin arm64 with Bun 1.4.4, the run is not a ranking, RS256 sign is the RSA operation, and the other cells are the JavaScript around that call.";
