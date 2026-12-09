import { createHmac, createSecretKey, generateKeyPairSync, KeyObject } from "node:crypto"
import { expect, it } from "bun:test"
import { span } from "./claims.js"
import { jsonPart, readJsonPart } from "./codec.js"
import { errors } from "./errors.js"
import {
    exportPKCS8 as exportNodePkcs8,
    exportSPKI as exportNodeSpki,
    generateKeyPair as generateNodePair,
    importPKCS8 as importNodePkcs8,
    importSPKI as importNodeSpki,
    jwtVerify as verifyNode,
    SignJWT as SignNode,
    useBackend,
} from "./index.js"
import {
    CompactEncrypt as NodeEncrypt,
    compactDecrypt as nodeDecrypt,
} from "./node/jwe.js"
import {
    exportJWK as exportNodeJwk,
    exportPKCS8 as exportNodeKeyPkcs8,
    exportSPKI as exportNodeKeySpki,
    generateKeyPair as generateNodeKeyPair,
    isJwk as nodeIsJwk,
} from "./node/keys.js"
import { jwtVerify as verifyNodeJwt, SignJWT as NodeSign, signToken } from "./node/jwt.js"
import {
    CompactEncrypt,
    compactDecrypt,
    exportJWK,
    exportPKCS8,
    exportSPKI,
    generateKeyPair,
    importJWK,
    importPKCS8,
    jwtVerify,
    SignJWT,
} from "./browser.js"
import { algOf, hashBytes, paramsFor } from "./web/alg.js"
import { isJwk } from "./web/keys.js"

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes)
const b64 = (value: string) => Buffer.from(value).toString("base64url")
const secret = "shared-secret"
const bytes = new TextEncoder().encode(secret)

const replacePart = (compact: string, index: number, value: string) => {
    const parts = compact.split(".")
    parts[index] = value
    return parts.join(".")
}

const headerPart = (header: Record<string, unknown>) => `${b64(JSON.stringify(header))}..aaa.bbb.ccc`

const hmacToken = (payload: string, alg = "HS256") => {
    const encoded = `${b64(JSON.stringify({ alg }))}.${b64(payload)}`
    return `${encoded}.${createHmac("sha256", secret).update(encoded).digest("base64url")}`
}

const jweApis = [
    {
        name: "node",
        CompactEncrypt: NodeEncrypt,
        compactDecrypt: nodeDecrypt,
        generateKeyPair: generateNodeKeyPair,
        exportJWK: exportNodeJwk,
        exportPKCS8: exportNodeKeyPkcs8,
        exportSPKI: exportNodeKeySpki,
    },
    {
        name: "web",
        CompactEncrypt,
        compactDecrypt,
        generateKeyPair,
        exportJWK,
        exportPKCS8,
        exportSPKI,
    },
] as const

it("accepts each time span and a decimal clock tolerance", async () => {
    const start = Math.floor(Date.now() / 1000)
    expect(span(new Date(1_700_000_000_000))).toBe(1_700_000_000)
    expect(span("1700000000")).toBe(1_700_000_000)
    expect(span("30s")).toBeGreaterThanOrEqual(start + 30)
    expect(span("2m")).toBeGreaterThanOrEqual(start + 120)
    expect(span("1h")).toBeGreaterThanOrEqual(start + 3600)
    expect(span("1d")).toBeGreaterThanOrEqual(start + 86400)
    expect(() => span("1y")).toThrow(errors.JWTInvalid)

    const recent = await new SignNode({ sub: "skew" })
        .setExpirationTime(start - 1)
        .setProtectedHeader({ alg: "HS256" })
        .sign(secret)
    for (const clockTolerance of ["1.5", "2m", "1h", "1d"]) {
        await expect(verifyNode(recent, secret, { clockTolerance })).resolves.toMatchObject({
            payload: { sub: "skew" },
        })
    }
    const typed = await new SignNode({ exp: "soon" } as { exp: number })
        .setProtectedHeader({ alg: "HS256" })
        .sign(secret)
    await expect(verifyNode(typed, secret)).rejects.toMatchObject({ claim: "exp", reason: "invalid" })
    for (const header of [{ typ: "JWT" }, { alg: 1 }, [], null, 1]) {
        const token = `${b64(JSON.stringify(header))}.${b64("{}")}.sig`
        await expect(verifyNode(token, secret)).rejects.toThrow(errors.JWSInvalid)
    }
})

it("loads a cleared backend and imports PEM through the facade", async () => {
    try {
        useBackend("node")
        const token = await new SignNode({ sub: "cold" }).setProtectedHeader({ alg: "HS256" }).sign(secret)
        useBackend("node")
        await expect(verifyNode(token, secret)).resolves.toMatchObject({ payload: { sub: "cold" } })
        const keys = await generateNodePair("ES256")
        expect(await importNodePkcs8(await exportNodePkcs8(keys.privateKey), "ES256")).toBeInstanceOf(KeyObject)
        expect(await importNodeSpki(await exportNodeSpki(keys.publicKey), "ES256")).toBeInstanceOf(KeyObject)
    } finally {
        useBackend("auto")
    }
})

it("covers the node signer, secret keys, and rejected signatures", async () => {
    const token = await new NodeSign({ role: "admin" })
        .setIssuer("issuer")
        .setSubject("alice")
        .setAudience("api")
        .setJti("jti-1")
        .setIssuedAt()
        .setNotBefore(1_700_000_000)
        .setExpirationTime("1h")
        .setProtectedHeader({ alg: "HS256" })
        .sign(secret)
    expect(verifyNodeJwt(token, secret)).toMatchObject({ payload: { sub: "alice" } })
    const dated = await new NodeSign()
        .setIssuedAt(new Date())
        .setProtectedHeader({ alg: "HS256" })
        .sign(secret)
    expect(verifyNodeJwt(dated, secret)).toMatchObject({
        payload: { iat: expect.any(Number) },
    })
    expect(() => new NodeSign().setProtectedHeader({} as { alg: string })).toThrow(errors.JWTInvalid)
    await expect(new NodeSign({ sub: "x" }).sign(secret)).rejects.toThrow(errors.JWTInvalid)
    expect(() => signToken({ sub: "x" }, {} as { alg: string }, secret)).toThrow(errors.JWTInvalid)

    const { publicKey } = await generateNodePair("ES256")
    await expect(
        new NodeSign({ sub: "x" }).setProtectedHeader({ alg: "none" }).sign(publicKey),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
    const none = `${b64(JSON.stringify({ alg: "none" }))}.${b64(JSON.stringify({ sub: "x" }))}.aaaa`
    expect(() => verifyNodeJwt(none, publicKey)).toThrow(errors.JWSSignatureVerificationFailed)
    const forged = `${b64(JSON.stringify({ alg: "RS256" }))}.${b64(JSON.stringify({ sub: "x" }))}.aaaa`
    expect(() => verifyNodeJwt(forged, bytes)).toThrow(errors.JWSSignatureVerificationFailed)
    expect(() => verifyNodeJwt(hmacToken(JSON.stringify({ sub: "x" })), { nope: true })).toThrow(
        errors.JWSSignatureVerificationFailed,
    )
    expect(() => verifyNodeJwt(hmacToken("[]"), secret)).toThrow(errors.JWTInvalid)

    const hmacKey = await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, true, [
        "sign",
        "verify",
    ])
    const first = await new NodeSign({ sub: "hk" }).setProtectedHeader({ alg: "HS256" }).sign(hmacKey)
    const second = await new NodeSign({ sub: "hk2" }).setProtectedHeader({ alg: "HS256" }).sign(hmacKey)
    expect(verifyNodeJwt(first, hmacKey)).toMatchObject({ payload: { sub: "hk" } })
    expect(verifyNodeJwt(second, hmacKey)).toMatchObject({ payload: { sub: "hk2" } })

    const raw = crypto.getRandomValues(new Uint8Array(32))
    const secretKey = createSecretKey(Buffer.from(raw))
    const sealed = await new NodeEncrypt(new TextEncoder().encode("secret-key"))
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .encrypt(secretKey)
    expect(text((await nodeDecrypt(sealed, secretKey)).plaintext)).toBe("secret-key")
    const { publicKey: curve } = generateKeyPairSync("x25519")
    await expect(
        new NodeEncrypt(new Uint8Array([1]))
            .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
            .encrypt(curve),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })

    expect(nodeIsJwk(null)).toBe(false)
    expect(nodeIsJwk(bytes)).toBe(false)
    expect(nodeIsJwk(secretKey)).toBe(false)
    expect(nodeIsJwk({ kty: "oct" })).toBe(true)
    const exported = await exportNodeJwk(secretKey)
    expect(exported).toMatchObject({ kty: "oct", k: Buffer.from(raw).toString("base64url") })
})

it("round-trips PEM and JWK encryption and rejects broken JWE", async () => {
    for (const api of jweApis) {
        const rsa = await api.generateKeyPair("RSA-OAEP", { modulusLength: 2048 })
        const rsaPem = await new api.CompactEncrypt(new TextEncoder().encode(`${api.name}-rsa`))
            .setProtectedHeader({ alg: "RSA-OAEP", enc: "A256GCM" })
            .encrypt(await api.exportSPKI(rsa.publicKey))
        expect(text((await api.compactDecrypt(rsaPem, await api.exportPKCS8(rsa.privateKey))).plaintext), api.name).toBe(
            `${api.name}-rsa`,
        )
        const rsaJwk = await new api.CompactEncrypt(new TextEncoder().encode(`${api.name}-rsa-jwk`))
            .setProtectedHeader({ alg: "RSA-OAEP", enc: "A256GCM" })
            .encrypt(await api.exportJWK(rsa.publicKey))
        expect(
            text((await api.compactDecrypt(rsaJwk, await api.exportJWK(rsa.privateKey))).plaintext),
            api.name,
        ).toBe(`${api.name}-rsa-jwk`)

        const ec = await api.generateKeyPair("ECDH-ES")
        const ecPem = await new api.CompactEncrypt(new TextEncoder().encode(`${api.name}-ec`))
            .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
            .encrypt(await api.exportSPKI(ec.publicKey))
        expect(text((await api.compactDecrypt(ecPem, await api.exportPKCS8(ec.privateKey))).plaintext), api.name).toBe(
            `${api.name}-ec`,
        )
        const ecJwk = await new api.CompactEncrypt(new TextEncoder().encode(`${api.name}-ec-jwk`))
            .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
            .encrypt(await api.exportJWK(ec.publicKey))
        expect(
            text((await api.compactDecrypt(ecJwk, await api.exportJWK(ec.privateKey))).plaintext),
            api.name,
        ).toBe(`${api.name}-ec-jwk`)

        const dirKey = crypto.getRandomValues(new Uint8Array(32))
        const direct = await new api.CompactEncrypt(new TextEncoder().encode("dir"))
            .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
            .encrypt(dirKey)
        await expect(api.compactDecrypt(direct, dirKey.subarray(0, 16)), api.name).rejects.toMatchObject({
            code: "ERR_JWE_INVALID",
        })
        const cbcKey = crypto.getRandomValues(new Uint8Array(32))
        const cbc = await new api.CompactEncrypt(new TextEncoder().encode("cbc"))
            .setProtectedHeader({ alg: "dir", enc: "A128CBC-HS256" })
            .encrypt(cbcKey)
        await expect(api.compactDecrypt(replacePart(cbc, 4, "YQ"), cbcKey), api.name).rejects.toMatchObject({
            code: "ERR_JWE_DECRYPTION_FAILED",
        })
        await expect(api.compactDecrypt(replacePart(rsaPem, 1, "aaaa"), rsa.privateKey), api.name).rejects.toMatchObject({
            code: "ERR_JWE_DECRYPTION_FAILED",
        })
        await expect(api.compactDecrypt(rsaPem, dirKey), api.name).rejects.toMatchObject({
            code: "ERR_JOSE_NOT_SUPPORTED",
        })
        await expect(api.compactDecrypt("@@@.aa.bbb.ccc.ddd", dirKey), api.name).rejects.toMatchObject({
            code: "ERR_JWE_INVALID",
        })
        await expect(api.compactDecrypt(headerPart({ alg: "dir" }), dirKey), api.name).rejects.toMatchObject({
            code: "ERR_JWE_INVALID",
        })
        await expect(api.compactDecrypt(headerPart({ alg: "ECDH-ES", enc: "A256GCM" }), dirKey), api.name).rejects.toMatchObject(
            { code: "ERR_JWE_INVALID" },
        )
        await expect(api.compactDecrypt(headerPart({ alg: "A128KW", enc: "A256GCM" }), dirKey), api.name).rejects.toMatchObject(
            { code: "ERR_JOSE_NOT_SUPPORTED" },
        )
        const plaintext = new Uint8Array([1])
        await expect(
            new api.CompactEncrypt(plaintext).setProtectedHeader({ alg: "RSA-OAEP", enc: "A256GCM" }).encrypt(dirKey),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
        await expect(
            new api.CompactEncrypt(plaintext).setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" }).encrypt(dirKey),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
        const wrongDir = api.name === "web" ? { kty: "EC" } : ec.publicKey
        await expect(
            new api.CompactEncrypt(plaintext).setProtectedHeader({ alg: "dir", enc: "A256GCM" }).encrypt(wrongDir),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
        await expect(
            new api.CompactEncrypt(plaintext).setProtectedHeader({ alg: "A128KW", enc: "A256GCM" }).encrypt(dirKey),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
        await expect(new api.CompactEncrypt(plaintext).encrypt(dirKey), api.name).rejects.toMatchObject({
            code: "ERR_JWE_INVALID",
        })
    }
})

it("infers web algorithms and rejects the remaining web key shapes", async () => {
    expect(hashBytes("PS384")).toBe(48)
    expect(hashBytes("RSA-OAEP")).toBe(20)
    expect(algOf({ kty: "OKP" })).toBe("Ed25519")
    expect(algOf({ kty: "EC", crv: "P-384" })).toBe("ES384")
    expect(algOf({ kty: "EC", crv: "P-521" })).toBe("ES512")
    expect(algOf({ kty: "EC" })).toBe("ES256")
    expect(algOf({ kty: "EC", use: "enc" })).toBe("ECDH-ES")
    expect(algOf({ kty: "RSA", use: "enc" })).toBe("RSA-OAEP-256")
    expect(algOf({ kty: "RSA" })).toBe("RS256")
    expect(algOf({ kty: "EC", alg: "ES256" }, "")).toBe("ES256")
    expect(() => algOf({ kty: "oct" })).toThrow(errors.JOSENotSupported)
    expect(() => paramsFor("HS256")).toThrow(errors.JOSENotSupported)

    const es = await generateKeyPair("ES256")
    const esJwk = await exportJWK(es.publicKey)
    delete esJwk.alg
    await expect(importJWK(esJwk)).resolves.toBeInstanceOf(CryptoKey)
    const ed = await generateKeyPair("Ed25519")
    const edJwk = await exportJWK(ed.publicKey)
    delete edJwk.alg
    await expect(importJWK(edJwk)).resolves.toBeInstanceOf(CryptoKey)
    const ec = await generateKeyPair("ECDH-ES", { crv: "P-384" })
    const ecJwk = await exportJWK(ec.publicKey)
    delete ecJwk.alg
    ecJwk.use = "enc"
    await expect(importJWK(ecJwk)).resolves.toBeInstanceOf(CryptoKey)
    const rsa = await generateKeyPair("RS256", { modulusLength: 2048 })
    const rsaJwk = await exportJWK(rsa.publicKey)
    delete rsaJwk.alg
    delete rsaJwk.use
    await expect(importJWK(rsaJwk)).resolves.toBeInstanceOf(CryptoKey)
    const oaep = await generateKeyPair("RSA-OAEP", { modulusLength: 2048 })
    const oaepJwk = await exportJWK(oaep.publicKey)
    delete oaepJwk.alg
    oaepJwk.use = "enc"
    await expect(importJWK(oaepJwk)).resolves.toBeInstanceOf(CryptoKey)
    await expect(importJWK({ kty: "XXX" })).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
    await expect(importPKCS8("not-a-key", "HS256")).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
    await expect(generateKeyPair("ECDH-ES", { crv: "P-256K" })).rejects.toMatchObject({
        code: "ERR_JOSE_NOT_SUPPORTED",
    })

    const oct = crypto.getRandomValues(new Uint8Array(32))
    const octJwk = { kty: "oct", k: Buffer.from(oct).toString("base64url") }
    expect(await importJWK(octJwk)).toEqual(oct)
    expect(await exportJWK(oct)).toEqual(octJwk)
    await expect(exportJWK({})).rejects.toMatchObject({ code: "ERR_JWK_INVALID" })
    expect(isJwk(null)).toBe(false)
    expect(isJwk(oct)).toBe(false)
    expect(isJwk(es.publicKey)).toBe(false)

    const privateJwk = await exportJWK(es.privateKey)
    const minted = await new SignJWT({ sub: "jwk" }).setProtectedHeader({ alg: "ES256" }).sign(privateJwk)
    await expect(jwtVerify(minted, es.publicKey)).resolves.toMatchObject({ payload: { sub: "jwk" } })
    await expect(
        new SignJWT({ sub: "oct" }).setProtectedHeader({ alg: "RS256" }).sign(octJwk),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
    await expect(
        new SignJWT({ sub: "oct" }).setProtectedHeader({ alg: "HS256" }).sign({ kty: "oct" }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
    const hmac = await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
    await expect(new SignJWT({ sub: "x" }).setProtectedHeader({ alg: "none" }).sign(hmac)).rejects.toMatchObject({
        code: "ERR_JOSE_NOT_SUPPORTED",
    })
    const forged = `${b64(JSON.stringify({ alg: "RS256" }))}.${b64(JSON.stringify({ sub: "x" }))}.aaaa`
    await expect(jwtVerify(forged, oct)).rejects.toMatchObject({
        code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
    })
    await expect(jwtVerify(hmacToken(JSON.stringify({ sub: "x" })), { kty: "XXX" })).rejects.toMatchObject({
        code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
    })
    await expect(jwtVerify(hmacToken("[]"), secret)).rejects.toMatchObject({ code: "ERR_JWT_INVALID" })

    const aes = await crypto.subtle.importKey("raw", oct, { name: "AES-GCM" }, true, ["encrypt", "decrypt"])
    const direct = await new CompactEncrypt(new TextEncoder().encode("aes"))
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .encrypt(aes)
    expect(text((await compactDecrypt(direct, aes)).plaintext)).toBe("aes")
    const fromJwk = await new CompactEncrypt(new TextEncoder().encode("oct"))
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .encrypt(octJwk)
    expect(text((await compactDecrypt(fromJwk, octJwk)).plaintext)).toBe("oct")
    await expect(
        new CompactEncrypt(new Uint8Array([1])).setProtectedHeader({ alg: "dir", enc: "A256GCM" }).encrypt({ kty: "oct" }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
    await expect(
        new CompactEncrypt(new Uint8Array([1]))
            .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
            .encrypt(hmac),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
})

it("encodes JSON with the pure base64 path while Buffer is hidden", () => {
    const expected = jsonPart({ sub: "café" })
    const previous = Object.getOwnPropertyDescriptor(globalThis, "Buffer")
    Object.defineProperty(globalThis, "Buffer", { configurable: true, get: () => undefined })
    try {
        const encoded = jsonPart({ sub: "café" })
        expect(encoded).toBe(expected)
        expect(readJsonPart(encoded)).toEqual({ sub: "café" })
    } finally {
        if (previous) {
            Object.defineProperty(globalThis, "Buffer", previous)
        }
    }
})
