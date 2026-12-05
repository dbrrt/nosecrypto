import { expect, it } from "bun:test"
import {
    CompactEncrypt as JoseEncrypt,
    compactDecrypt as joseDecrypt,
    exportJWK as joseExport,
    generateKeyPair as joseGenerate,
    jwtVerify as joseVerify,
    SignJWT as JoseSign,
} from "jose"
import { KeyObject } from "node:crypto"
import {
    CompactEncrypt as NodeEncrypt,
    compactDecrypt as nodeDecrypt,
    exportJWK as nodeExport,
    generateKeyPair as nodeGenerate,
    jwtVerify as nodeVerify,
    SignJWT as NodeSign,
} from "./index.js"
import {
    CompactEncrypt,
    compactDecrypt,
    createLocalJWKSet,
    errors,
    exportJWK,
    exportPKCS8,
    exportSPKI,
    generateKeyPair,
    importJWK,
    importPKCS8,
    importSPKI,
    jwtVerify,
    SignJWT,
} from "./browser.js"

const later = () => Math.floor(Date.now() / 1000) + 3600
const payload = () => ({ sub: "alice", iss: "issuer", aud: "api", exp: later() })
const algorithms = ["HS256", "RS256", "PS256", "ES256", "EdDSA"] as const

it("keeps KeyObjects on the node backend", async () => {
    const { privateKey } = await nodeGenerate("ES256")
    expect(privateKey).toBeInstanceOf(KeyObject)
})

it("round-trips signatures with jose on webcrypto", async () => {
    const secret = new TextEncoder().encode("shared-secret")
    for (const alg of algorithms) {
        const keys =
            alg === "HS256"
                ? { privateKey: secret, publicKey: secret }
                : await generateKeyPair(alg, { modulusLength: 2048 })
        if (alg !== "HS256") {
            expect(keys.privateKey).toBeInstanceOf(CryptoKey)
        }
        const token = await new SignJWT(payload()).setProtectedHeader({ alg, typ: "JWT" }).sign(keys.privateKey)
        const verified = await jwtVerify(token, keys.publicKey)
        expect(verified.payload.sub).toBe("alice")
        const jose = await joseVerify(token, keys.publicKey)
        expect(jose.payload.sub).toBe("alice")

        const foreignKeys =
            alg === "HS256"
                ? { privateKey: secret, publicKey: secret }
                : await joseGenerate(alg, { extractable: true, modulusLength: 2048 })
        const foreign = await new JoseSign(payload()).setProtectedHeader({ alg }).sign(foreignKeys.privateKey)
        await expect(jwtVerify(foreign, foreignKeys.publicKey)).resolves.toMatchObject({
            payload: { sub: "alice" },
        })
        if (alg !== "HS256") {
            const jwk = await exportJWK(keys.publicKey)
            await expect(jwtVerify(token, await importJWK(jwk, alg))).resolves.toMatchObject({
                payload: { sub: "alice" },
            })
        }
    }
})

it("verifies a node signature and a web signature against each other", async () => {
    for (const alg of ["RS256", "PS256", "ES384", "Ed25519"] as const) {
        const nodeKeys = await nodeGenerate(alg, { modulusLength: 2048 })
        const nodeToken = await new NodeSign(payload()).setProtectedHeader({ alg }).sign(nodeKeys.privateKey)
        const publicJwk = await nodeExport(nodeKeys.publicKey)
        await expect(jwtVerify(nodeToken, await importJWK(publicJwk, alg))).resolves.toMatchObject({
            payload: { sub: "alice" },
        })

        const webKeys = await generateKeyPair(alg, { modulusLength: 2048 })
        const webToken = await new SignJWT(payload()).setProtectedHeader({ alg }).sign(webKeys.privateKey)
        const webJwk = await exportJWK(webKeys.publicKey)
        await expect(nodeVerify(webToken, webJwk)).resolves.toMatchObject({ payload: { sub: "alice" } })
    }
})

it("imports indented PKCS8 and SPKI", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES256")
    const indent = (pem: string) =>
        pem
            .split("\n")
            .map((line) => `  ${line}`)
            .join("\n")
    const importedPrivate = await importPKCS8(indent(await exportPKCS8(privateKey)), "ES256")
    const importedPublic = await importSPKI(indent(await exportSPKI(publicKey)), "ES256")
    const token = await new SignJWT(payload()).setProtectedHeader({ alg: "ES256" }).sign(importedPrivate)
    await expect(jwtVerify(token, importedPublic)).resolves.toMatchObject({ payload: { sub: "alice" } })
})

it("selects a web JWK by kid", async () => {
    const { publicKey, privateKey } = await generateKeyPair("ES256")
    const jwk = await exportJWK(publicKey)
    const token = await new SignJWT(payload()).setProtectedHeader({ alg: "ES256", kid: "key-1" }).sign(privateKey)
    const set = createLocalJWKSet({ keys: [{ ...jwk, kid: "key-1", alg: "ES256" }] })
    await expect(jwtVerify(token, set)).resolves.toMatchObject({ payload: { sub: "alice" } })
    await expect(jwtVerify(token, createLocalJWKSet({ keys: [{ ...jwk, kid: "other" }] }))).rejects.toBeInstanceOf(
        errors.JWKSNoMatchingKey,
    )
})

it("round-trips JWE with jose on webcrypto", async () => {
    const secret = crypto.getRandomValues(new Uint8Array(32))
    const direct = await new CompactEncrypt(new TextEncoder().encode("dir"))
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .encrypt(secret)
    expect(new TextDecoder().decode((await compactDecrypt(direct, secret)).plaintext)).toBe("dir")
    expect(new TextDecoder().decode((await joseDecrypt(direct, secret)).plaintext)).toBe("dir")

    const cbcKey = crypto.getRandomValues(new Uint8Array(32))
    const cbc = await new CompactEncrypt(new TextEncoder().encode("cbc"))
        .setProtectedHeader({ alg: "dir", enc: "A128CBC-HS256" })
        .encrypt(cbcKey)
    expect(new TextDecoder().decode((await joseDecrypt(cbc, cbcKey)).plaintext)).toBe("cbc")

    const rsa = await generateKeyPair("RSA-OAEP-256", { modulusLength: 2048 })
    const rsaJwe = await new CompactEncrypt(new TextEncoder().encode("rsa"))
        .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM" })
        .encrypt(rsa.publicKey)
    expect(new TextDecoder().decode((await compactDecrypt(rsaJwe, rsa.privateKey)).plaintext)).toBe("rsa")
    const rsaJose = await joseGenerate("RSA-OAEP-256", { extractable: true, modulusLength: 2048 })
    const foreign = await new JoseEncrypt(new TextEncoder().encode("from-jose"))
        .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM" })
        .encrypt(rsaJose.publicKey)
    expect(new TextDecoder().decode((await compactDecrypt(foreign, rsaJose.privateKey)).plaintext)).toBe("from-jose")
    expect(new TextDecoder().decode((await joseDecrypt(rsaJwe, rsa.privateKey)).plaintext)).toBe("rsa")

    const ec = await generateKeyPair("ECDH-ES")
    const ecJwe = await new CompactEncrypt(new TextEncoder().encode("ecdh"))
        .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
        .encrypt(ec.publicKey)
    expect(new TextDecoder().decode((await compactDecrypt(ecJwe, ec.privateKey)).plaintext)).toBe("ecdh")
    expect(new TextDecoder().decode((await joseDecrypt(ecJwe, ec.privateKey)).plaintext)).toBe("ecdh")
    const ecJose = await joseGenerate("ECDH-ES", { extractable: true })
    const ecForeign = await new JoseEncrypt(new TextEncoder().encode("from-jose"))
        .setProtectedHeader({ alg: "ECDH-ES", enc: "A128CBC-HS256" })
        .encrypt(ecJose.publicKey)
    expect(new TextDecoder().decode((await compactDecrypt(ecForeign, ecJose.privateKey)).plaintext)).toBe("from-jose")
})

it("decrypts node JWE with webcrypto and the reverse", async () => {
    const secret = crypto.getRandomValues(new Uint8Array(32))
    const nodeDirect = await new NodeEncrypt(new TextEncoder().encode("node-dir"))
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .encrypt(secret)
    expect(new TextDecoder().decode((await compactDecrypt(nodeDirect, secret)).plaintext)).toBe("node-dir")

    const cbc = crypto.getRandomValues(new Uint8Array(48))
    const webDirect = await new CompactEncrypt(new TextEncoder().encode("web-dir"))
        .setProtectedHeader({ alg: "dir", enc: "A192CBC-HS384" })
        .encrypt(cbc)
    expect(new TextDecoder().decode((await nodeDecrypt(webDirect, cbc)).plaintext)).toBe("web-dir")

    const nodeRsa = await nodeGenerate("RSA-OAEP", { modulusLength: 2048 })
    const nodeRsaJwe = await new NodeEncrypt(new TextEncoder().encode("node-rsa"))
        .setProtectedHeader({ alg: "RSA-OAEP", enc: "A256GCM" })
        .encrypt(nodeRsa.publicKey)
    const rsaJwk = await nodeExport(nodeRsa.privateKey)
    const webPrivate = await importJWK(rsaJwk, "RSA-OAEP")
    expect(new TextDecoder().decode((await compactDecrypt(nodeRsaJwe, webPrivate)).plaintext)).toBe("node-rsa")

    const webEc = await generateKeyPair("ECDH-ES", { crv: "P-384" })
    const webEcJwe = await new CompactEncrypt(new TextEncoder().encode("web-ec"))
        .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
        .encrypt(webEc.publicKey)
    const privateJwk = await exportJWK(webEc.privateKey)
    expect(new TextDecoder().decode((await nodeDecrypt(webEcJwe, privateJwk)).plaintext)).toBe("web-ec")
})
