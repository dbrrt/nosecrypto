export const installCommand = "npm install nosecrypto";

export const signSample = `import { SignJWT, jwtVerify } from "nosecrypto"

const secret = new TextEncoder().encode("shared-secret")
const token = await new SignJWT({ sub: "alice" })
  .setProtectedHeader({ alg: "HS256" })
  .sign(secret)
const { payload } = await jwtVerify(token, secret)
`;

export const payloadSample = `{ sub: "alice" }`;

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
