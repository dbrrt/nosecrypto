import { spawnSync } from "node:child_process"
import { createSecretKey, KeyObject } from "node:crypto"
import { createSigner, createVerifier } from "fast-jwt"
import { expect, it } from "bun:test"
import { errors } from "./errors.js"
import {
    CompactEncrypt as NodeEncrypt,
    compactDecrypt as nodeDecrypt,
    createLocalJWKSet as nodeJwks,
    exportJWK as nodeExportJwk,
    exportPKCS8 as nodeExportPkcs8,
    exportSPKI as nodeExportSpki,
    generateKeyPair as nodeGenerate,
    importJWK as nodeImportJwk,
    jwtVerify as nodeVerify,
    SignJWT as NodeSign,
    useBackend,
} from "./index.js"
import {
    CompactEncrypt,
    compactDecrypt,
    createLocalJWKSet,
    exportJWK,
    exportPKCS8,
    exportSPKI,
    generateKeyPair,
    importJWK,
    jwtVerify,
    SignJWT,
} from "./browser.js"

const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes)
const secret = "shared-secret"
const bytes = new TextEncoder().encode(secret)

const backends = [
    {
        name: "node",
        SignJWT: NodeSign,
        jwtVerify: nodeVerify,
        generateKeyPair: nodeGenerate,
        exportJWK: nodeExportJwk,
        exportPKCS8: nodeExportPkcs8,
        exportSPKI: nodeExportSpki,
        importJWK: nodeImportJwk,
        CompactEncrypt: NodeEncrypt,
        compactDecrypt: nodeDecrypt,
        createLocalJWKSet: nodeJwks,
    },
    {
        name: "web",
        SignJWT,
        jwtVerify,
        generateKeyPair,
        exportJWK,
        exportPKCS8,
        exportSPKI,
        importJWK,
        CompactEncrypt,
        compactDecrypt,
        createLocalJWKSet,
    },
] as const

it("checks registered claims, clock tolerance, and option mismatches", async () => {
    for (const api of backends) {
        const token = await new api.SignJWT({ role: "admin" })
            .setIssuer("issuer")
            .setSubject("alice")
            .setAudience(["api", "web"])
            .setJti("jti-1")
            .setIssuedAt(1_700_000_000)
            .setNotBefore(1_700_000_000)
            .setExpirationTime(1_800_000_000)
            .setProtectedHeader({ alg: "HS256", typ: "JWT" })
            .sign(secret)
        const verified = await api.jwtVerify(token, secret, {
            issuer: ["issuer", "other"],
            subject: "alice",
            audience: "web",
            currentDate: new Date(1_750_000_000 * 1000),
        })
        expect(verified.payload, api.name).toMatchObject({
            iss: "issuer",
            sub: "alice",
            aud: ["api", "web"],
            jti: "jti-1",
            iat: 1_700_000_000,
            nbf: 1_700_000_000,
            exp: 1_800_000_000,
            role: "admin",
        })
        await expect(api.jwtVerify(token, secret, { issuer: "nope" }), api.name).rejects.toMatchObject({
            code: "ERR_JWT_CLAIM_VALIDATION_FAILED",
            claim: "iss",
        })
        await expect(api.jwtVerify(token, secret, { subject: "bob" }), api.name).rejects.toMatchObject({
            claim: "sub",
        })
        await expect(api.jwtVerify(token, secret, { audience: "nope" }), api.name).rejects.toMatchObject({
            claim: "aud",
        })
        await expect(
            api.jwtVerify(token, secret, { currentDate: new Date(1_900_000_000 * 1000) }),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JWT_EXPIRED", claim: "exp" })
        await expect(
            api.jwtVerify(token, secret, { currentDate: new Date(1_600_000_000 * 1000) }),
            api.name,
        ).rejects.toMatchObject({ claim: "nbf", reason: "check_failed" })

        const skewed = await new api.SignJWT({ sub: "alice", nbf: "soon" })
            .setProtectedHeader({ alg: "HS256" })
            .sign(secret)
        await expect(api.jwtVerify(skewed, secret), api.name).rejects.toMatchObject({
            claim: "nbf",
            reason: "invalid",
        })
        const barely = await new api.SignJWT({ sub: "alice" })
            .setExpirationTime(Math.floor(Date.now() / 1000) - 1)
            .setProtectedHeader({ alg: "HS256" })
            .sign(secret)
        await expect(api.jwtVerify(barely, secret, { clockTolerance: "2s" }), api.name).resolves.toMatchObject({
            payload: { sub: "alice" },
        })
        const fresh = await new api.SignJWT({ sub: "alice" })
            .setIssuedAt()
            .setProtectedHeader({ alg: "HS256" })
            .sign(secret)
        const issued = (await api.jwtVerify(fresh, secret)).payload.iat
        expect(typeof issued, api.name).toBe("number")
        expect(Math.abs((issued as number) - Math.floor(Date.now() / 1000)), api.name).toBeLessThan(5)
    }
})

it("rejects malformed tokens, critical headers, and missing inputs", async () => {
    for (const api of backends) {
        expect(() => new api.SignJWT().setExpirationTime("later"), api.name).toThrow(errors.JWTInvalid)
        expect(() => new api.SignJWT().setProtectedHeader({} as { alg: string }), api.name).toThrow(errors.JWTInvalid)
        await expect(new api.SignJWT({ sub: "alice" }).sign(secret), api.name).rejects.toMatchObject({
            code: "ERR_JWT_INVALID",
        })
        await expect(api.jwtVerify("nope", secret), api.name).rejects.toMatchObject({ code: "ERR_JWS_INVALID" })
        await expect(api.jwtVerify("a.b.c", secret), api.name).rejects.toMatchObject({ code: "ERR_JWS_INVALID" })
        const crit = await new api.SignJWT({ sub: "alice" })
            .setProtectedHeader({ alg: "HS256", crit: [] })
            .sign(secret)
        await expect(api.jwtVerify(crit, secret), api.name).rejects.toMatchObject({ code: "ERR_JWS_INVALID" })
        const token = await new api.SignJWT({ sub: "alice" }).setProtectedHeader({ alg: "HS256" }).sign(secret)
        await expect(api.jwtVerify(token, secret, { algorithms: ["RS256"] }), api.name).rejects.toMatchObject({
            code: "ERR_JOSE_ALG_NOT_ALLOWED",
        })
        await expect(api.jwtVerify(new TextEncoder().encode(token), secret), api.name).resolves.toMatchObject({
            payload: { sub: "alice" },
        })
        await expect(api.jwtVerify(token, async () => secret), api.name).resolves.toMatchObject({
            payload: { sub: "alice" },
        })
        await expect(api.jwtVerify(token, () => "other-secret"), api.name).rejects.toMatchObject({
            code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
        })
        await expect(
            new api.SignJWT({ sub: "alice" }).setProtectedHeader({ alg: "RS256" }).sign(bytes),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
        await expect(api.generateKeyPair("none"), api.name).rejects.toMatchObject({
            code: "ERR_JOSE_NOT_SUPPORTED",
        })
    }
})

it("reuses string and byte secrets and round-trips the other hash sizes", async () => {
    for (const api of backends) {
        const first = await new api.SignJWT({ sub: "one" }).setProtectedHeader({ alg: "HS256" }).sign(secret)
        const second = await new api.SignJWT({ sub: "two" }).setProtectedHeader({ alg: "HS256" }).sign(secret)
        await expect(api.jwtVerify(first, secret), api.name).resolves.toMatchObject({ payload: { sub: "one" } })
        await expect(api.jwtVerify(second, secret), api.name).resolves.toMatchObject({ payload: { sub: "two" } })
        await expect(api.jwtVerify(first, "other-secret"), api.name).rejects.toMatchObject({
            code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
        })
        const raw = await new api.SignJWT({ sub: "bytes" }).setProtectedHeader({ alg: "HS512" }).sign(bytes)
        const again = await new api.SignJWT({ sub: "bytes" }).setProtectedHeader({ alg: "HS512" }).sign(bytes)
        await expect(api.jwtVerify(raw, bytes), api.name).resolves.toMatchObject({ payload: { sub: "bytes" } })
        await expect(api.jwtVerify(again, bytes), api.name).resolves.toMatchObject({ payload: { sub: "bytes" } })
        for (const alg of ["HS384", "ES384", "ES512"] as const) {
            const keys =
                alg === "HS384" ? { privateKey: secret, publicKey: secret } : await api.generateKeyPair(alg)
            const token = await new api.SignJWT({ sub: alg })
                .setProtectedHeader({ alg })
                .sign(keys.privateKey)
            await expect(api.jwtVerify(token, keys.publicKey), `${api.name} ${alg}`).resolves.toMatchObject({
                payload: { sub: alg },
                protectedHeader: { alg },
            })
        }
    }
})

it("signs with PEM text and an oct JWK", async () => {
    for (const api of backends) {
        const keys = await api.generateKeyPair("ES256")
        const pkcs8 = await api.exportPKCS8(keys.privateKey)
        const spki = await api.exportSPKI(keys.publicKey)
        const token = await new api.SignJWT({ sub: "pem" }).setProtectedHeader({ alg: "ES256" }).sign(pkcs8)
        await expect(api.jwtVerify(token, spki), api.name).resolves.toMatchObject({ payload: { sub: "pem" } })
        const oct = { kty: "oct", k: Buffer.from(secret).toString("base64url") }
        const mac = await new api.SignJWT({ sub: "oct" }).setProtectedHeader({ alg: "HS256" }).sign(oct)
        await expect(api.jwtVerify(mac, oct), api.name).resolves.toMatchObject({ payload: { sub: "oct" } })
        await expect(api.importJWK({ kty: "oct" }), api.name).rejects.toMatchObject({ code: "ERR_JWK_INVALID" })
    }
})

it("selects one JWK and rejects an ambiguous set", async () => {
    for (const api of backends) {
        const { publicKey, privateKey } = await api.generateKeyPair("ES256")
        const jwk = await api.exportJWK(publicKey)
        const token = await new api.SignJWT({ sub: "jwks" }).setProtectedHeader({ alg: "ES256" }).sign(privateKey)
        await expect(
            api.jwtVerify(token, api.createLocalJWKSet({ keys: [jwk, { ...jwk }] })),
            api.name,
        ).rejects.toBeInstanceOf(errors.JWKSMultipleMatchingKeys)
        await expect(
            api.jwtVerify(token, api.createLocalJWKSet({ keys: [{ ...jwk, alg: "ES384" }] })),
            api.name,
        ).rejects.toBeInstanceOf(errors.JWKSNoMatchingKey)
    }
})

it("round-trips the remaining RSA algorithms and rejects bad JWE", async () => {
    for (const api of backends) {
        for (const alg of ["RS384", "PS512"] as const) {
            const keys = await api.generateKeyPair(alg, { modulusLength: 2048 })
            const token = await new api.SignJWT({ sub: alg }).setProtectedHeader({ alg }).sign(keys.privateKey)
            await expect(api.jwtVerify(token, keys.publicKey), `${api.name} ${alg}`).resolves.toMatchObject({
                payload: { sub: alg },
            })
        }
        for (const alg of ["RSA-OAEP-384", "RSA-OAEP-512"] as const) {
            const keys = await api.generateKeyPair(alg, { modulusLength: 2048 })
            const jwe = await new api.CompactEncrypt(new TextEncoder().encode(alg))
                .setProtectedHeader({ alg, enc: "A256GCM" })
                .encrypt(keys.publicKey)
            expect(text((await api.compactDecrypt(jwe, keys.privateKey)).plaintext), `${api.name} ${alg}`).toBe(alg)
        }
        const key = crypto.getRandomValues(new Uint8Array(32))
        await expect(new api.CompactEncrypt(new Uint8Array([1])).encrypt(key), api.name).rejects.toMatchObject({
            code: "ERR_JWE_INVALID",
        })
        await expect(
            new api.CompactEncrypt(new Uint8Array([1]))
                .setProtectedHeader({ alg: "dir", enc: "A256CBC" })
                .encrypt(key),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" })
        await expect(
            new api.CompactEncrypt(new Uint8Array([1]))
                .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
                .encrypt(new Uint8Array(16)),
            api.name,
        ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" })
        const jwe = await new api.CompactEncrypt(new TextEncoder().encode("sealed"))
            .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
            .encrypt(key)
        const parts = jwe.split(".")
        const tag = parts[4] ?? ""
        parts[4] = `${tag[0] === "A" ? "B" : "A"}${tag.slice(1)}`
        await expect(api.compactDecrypt(parts.join("."), key), api.name).rejects.toMatchObject({
            code: "ERR_JWE_DECRYPTION_FAILED",
        })
        await expect(api.compactDecrypt(jwe, crypto.getRandomValues(new Uint8Array(32))), api.name).rejects.toMatchObject(
            { code: "ERR_JWE_DECRYPTION_FAILED" },
        )
        await expect(api.compactDecrypt("not-a-jwe", key), api.name).rejects.toMatchObject({
            code: "ERR_JWE_INVALID",
        })
    }
})

it("agrees on ECDH-ES party info across the two backends", async () => {
    const header = { alg: "ECDH-ES", enc: "A128GCM", apu: "YWxpY2U", apv: "Ym9i" } as const
    const nodeKeys = await nodeGenerate("ECDH-ES")
    const nodeJwe = await new NodeEncrypt(new TextEncoder().encode("from-node"))
        .setProtectedHeader(header)
        .encrypt(nodeKeys.publicKey)
    const nodePrivate = await nodeExportJwk(nodeKeys.privateKey)
    expect(text((await compactDecrypt(nodeJwe, await importJWK(nodePrivate, "ECDH-ES"))).plaintext)).toBe("from-node")

    const webKeys = await generateKeyPair("ECDH-ES", { crv: "P-384" })
    const webJwe = await new CompactEncrypt(new TextEncoder().encode("from-web"))
        .setProtectedHeader({ ...header, enc: "A256GCM" })
        .encrypt(webKeys.publicKey)
    const webPrivate = await exportJWK(webKeys.privateKey)
    expect(text((await nodeDecrypt(webJwe, webPrivate)).plaintext)).toBe("from-web")
})

it("keeps a KeyObject on the node backend and can switch to WebCrypto", async () => {
    try {
        const secretKey = createSecretKey(bytes)
        const first = await new NodeSign({ sub: "secret" }).setProtectedHeader({ alg: "HS256" }).sign(secretKey)
        const second = await new NodeSign({ sub: "secret" }).setProtectedHeader({ alg: "HS256" }).sign(secretKey)
        await expect(nodeVerify(first, secretKey)).resolves.toMatchObject({ payload: { sub: "secret" } })
        await expect(nodeVerify(second, secretKey)).resolves.toMatchObject({ payload: { sub: "secret" } })

        const { publicKey } = await nodeGenerate("ES256")
        const jwk = await nodeExportJwk(publicKey)
        expect(await nodeImportJwk(jwk)).toBe(await nodeImportJwk(jwk))

        useBackend("web")
        const webKeys = await nodeGenerate("Ed25519")
        expect(webKeys.privateKey).toBeInstanceOf(CryptoKey)
        const token = await new NodeSign({ sub: "switched" }).setProtectedHeader({ alg: "Ed25519" }).sign(webKeys.privateKey)
        await expect(nodeVerify(token, webKeys.publicKey)).resolves.toMatchObject({ payload: { sub: "switched" } })
    } finally {
        useBackend("auto")
    }
    const restored = await nodeGenerate("ES256")
    expect(restored.privateKey).toBeInstanceOf(KeyObject)
})

it("verifies tokens with fast-jwt in both directions", async () => {
    const mac = createSigner({ key: secret, algorithm: "HS256", noTimestamp: true })
    const macVerify = createVerifier({ key: secret, algorithms: ["HS256"] })
    const ours = await new NodeSign({ sub: "fast" }).setProtectedHeader({ alg: "HS256" }).sign(secret)
    expect(macVerify(ours).sub).toBe("fast")
    await expect(nodeVerify(mac({ sub: "fast" }), secret)).resolves.toMatchObject({ payload: { sub: "fast" } })

    for (const alg of ["RS256", "ES256"] as const) {
        const keys = await nodeGenerate(alg, { modulusLength: 2048 })
        const pkcs8 = await nodeExportPkcs8(keys.privateKey)
        const spki = await nodeExportSpki(keys.publicKey)
        const signer = createSigner({ key: pkcs8, algorithm: alg, noTimestamp: true })
        const verifier = createVerifier({ key: spki, algorithms: [alg] })
        const token = await new NodeSign({ sub: alg }).setProtectedHeader({ alg }).sign(keys.privateKey)
        expect(verifier(token).sub).toBe(alg)
        await expect(nodeVerify(signer({ sub: alg }), keys.publicKey)).resolves.toMatchObject({
            payload: { sub: alg },
        })
    }
})

it("encodes JSON parts without Buffer and still matches the node token", async () => {
    const token = await new NodeSign({ sub: "café", name: "田中" })
        .setProtectedHeader({ alg: "HS256" })
        .sign(secret)
    const browser = new URL("./browser.ts", import.meta.url).href
    const result = spawnSync(
        "bun",
        [
            "-e",
            `
            let reads = 0
            Object.defineProperty(globalThis, "Buffer", {
                configurable: true,
                get() {
                    reads += 1
                    return undefined
                },
            })
            const { SignJWT, jwtVerify } = await import(${JSON.stringify(browser)})
            if (reads === 0) throw new Error("codec did not read Buffer")
            Object.defineProperty(globalThis, "Buffer", {
                configurable: true,
                get() {
                    throw new Error("Buffer used")
                },
            })
            const verified = await jwtVerify(${JSON.stringify(token)}, ${JSON.stringify(secret)})
            if (verified.payload.sub !== "café" || verified.payload.name !== "田中") {
                throw new Error(JSON.stringify(verified.payload))
            }
            const minted = await new SignJWT({ sub: "café", name: "田中" }).setProtectedHeader({ alg: "HS256" }).sign(${JSON.stringify(secret)})
            console.log(minted)
            `,
        ],
        { encoding: "utf8" },
    )
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0)
    await expect(nodeVerify(result.stdout.trim(), secret)).resolves.toMatchObject({
        payload: { sub: "café", name: "田中" },
    })
})
