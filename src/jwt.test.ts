import { CompactEncrypt, compactDecrypt, exportJWK, generateKeyPair as joseGenerate, jwtVerify as joseVerify, SignJWT as JoseSign } from "jose"
import { expect, it } from "bun:test"
import {
    CompactEncrypt as OurEncrypt,
    compactDecrypt as ourDecrypt,
    createLocalJWKSet,
    errors,
    exportJWK as ourExportJwk,
    generateKeyPair,
    jwtVerify,
    SignJWT,
} from "./index.js"

const later = () => Math.floor(Date.now() / 1000) + 3600
const payload = () => ({ sub: "alice", iss: "issuer", aud: "api", exp: later() })

const algorithms = ["HS256", "RS256", "PS256", "ES256", "EdDSA"] as const

it("round-trips signatures with jose", async () => {
    const secret = new TextEncoder().encode("shared-secret")
    for (const alg of algorithms) {
        const keys =
            alg === "HS256"
                ? { privateKey: secret, publicKey: secret }
                : await generateKeyPair(alg, { modulusLength: 2048 })
        const token = await new SignJWT(payload()).setProtectedHeader({ alg, typ: "JWT" }).sign(keys.privateKey)
        const verified = await jwtVerify(token, keys.publicKey)
        expect(verified.payload.sub).toBe("alice")
        expect(verified.protectedHeader.alg).toBe(alg)
        const jose = await joseVerify(token, keys.publicKey)
        expect(jose.payload.sub).toBe("alice")

        const foreign =
            alg === "HS256"
                ? await new JoseSign(payload()).setProtectedHeader({ alg }).sign(secret)
                : await new JoseSign(payload())
                      .setProtectedHeader({ alg })
                      .sign((await joseGenerate(alg, { extractable: true, modulusLength: 2048 })).privateKey)
        if (alg === "HS256") {
            await expect(jwtVerify(foreign, secret)).resolves.toMatchObject({ payload: { sub: "alice" } })
        } else {
            const pair = await joseGenerate(alg, { extractable: true, modulusLength: 2048 })
            const minted = await new JoseSign(payload()).setProtectedHeader({ alg }).sign(pair.privateKey)
            await expect(jwtVerify(minted, pair.publicKey)).resolves.toMatchObject({
                payload: { sub: "alice" },
            })
            const jwk = await ourExportJwk(keys.publicKey)
            await expect(jwtVerify(token, jwk)).resolves.toMatchObject({ payload: { sub: "alice" } })
        }
        expect(foreign).toContain(".")
    }
})

it("rejects a bad signature, an expired token, and honors clock tolerance", async () => {
    const secret = new TextEncoder().encode("shared-secret")
    const token = await new SignJWT({ exp: later() }).setProtectedHeader({ alg: "HS256" }).sign(secret)
    const [header, body] = token.split(".")
    await expect(jwtVerify(`${header}.${body}.aaaa`, secret)).rejects.toBeInstanceOf(
        errors.JWSSignatureVerificationFailed,
    )
    const expired = await new SignJWT({ exp: 1 }).setProtectedHeader({ alg: "HS256" }).sign(secret)
    const error = await jwtVerify(expired, secret).catch((caught: unknown) => caught)
    expect(error).toBeInstanceOf(errors.JWTExpired)
    expect((error as { payload: { exp: number } }).payload.exp).toBe(1)
    await expect(jwtVerify(expired, secret, { clockTolerance: "100y" })).rejects.toBeInstanceOf(
        errors.JWTInvalid,
    )
    const recent = await new SignJWT({ exp: Math.floor(Date.now() / 1000) - 5 })
        .setProtectedHeader({ alg: "HS256" })
        .sign(secret)
    await expect(jwtVerify(recent, secret, { clockTolerance: 10 })).resolves.toMatchObject({
        payload: { exp: expect.any(Number) },
    })
    const early = await new SignJWT({ exp: later(), nbf: later() })
        .setProtectedHeader({ alg: "HS256" })
        .sign(secret)
    await expect(jwtVerify(early, secret)).rejects.toBeInstanceOf(errors.JWTClaimValidationFailed)
})

it("selects a JWK by kid", async () => {
    const { publicKey, privateKey } = await generateKeyPair("ES256")
    const jwk = await exportJWK(publicKey)
    const token = await new SignJWT(payload())
        .setProtectedHeader({ alg: "ES256", kid: "key-1" })
        .sign(privateKey)
    const set = createLocalJWKSet({ keys: [{ ...jwk, kid: "key-1", alg: "ES256" }] })
    await expect(jwtVerify(token, set)).resolves.toMatchObject({ payload: { sub: "alice" } })
    await expect(
        jwtVerify(token, createLocalJWKSet({ keys: [{ ...jwk, kid: "other" }] })),
    ).rejects.toBeInstanceOf(errors.JWKSNoMatchingKey)
})

it("round-trips JWE with jose", async () => {
    const secret = crypto.getRandomValues(new Uint8Array(32))
    const direct = await new OurEncrypt(new TextEncoder().encode("dir"))
        .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
        .encrypt(secret)
    expect(new TextDecoder().decode((await compactDecrypt(direct, secret)).plaintext)).toBe("dir")
    expect(new TextDecoder().decode((await ourDecrypt(direct, secret)).plaintext)).toBe("dir")

    const cbcKey = crypto.getRandomValues(new Uint8Array(32))
    const cbc = await new OurEncrypt(new TextEncoder().encode("cbc"))
        .setProtectedHeader({ alg: "dir", enc: "A128CBC-HS256" })
        .encrypt(cbcKey)
    expect(new TextDecoder().decode((await compactDecrypt(cbc, cbcKey)).plaintext)).toBe("cbc")

    const rsa = await generateKeyPair("RSA-OAEP", { modulusLength: 2048 })
    const rsaJwe = await new OurEncrypt(new TextEncoder().encode("rsa"))
        .setProtectedHeader({ alg: "RSA-OAEP", enc: "A256GCM", kid: "kek" })
        .encrypt(rsa.publicKey)
    const rsaPlain = await compactDecrypt(rsaJwe, rsa.privateKey)
    expect(new TextDecoder().decode(rsaPlain.plaintext)).toBe("rsa")
    expect(rsaPlain.protectedHeader.kid).toBe("kek")
    const rsaJose = await joseGenerate("RSA-OAEP", { extractable: true, modulusLength: 2048 })
    const foreign = await new CompactEncrypt(new TextEncoder().encode("from-jose"))
        .setProtectedHeader({ alg: "RSA-OAEP", enc: "A256GCM" })
        .encrypt(rsaJose.publicKey)
    expect(new TextDecoder().decode((await ourDecrypt(foreign, rsaJose.privateKey)).plaintext)).toBe(
        "from-jose",
    )

    const ec = await generateKeyPair("ECDH-ES")
    const ecJwe = await new OurEncrypt(new TextEncoder().encode("ecdh"))
        .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
        .encrypt(ec.publicKey)
    expect(new TextDecoder().decode((await compactDecrypt(ecJwe, ec.privateKey)).plaintext)).toBe("ecdh")
    expect(new TextDecoder().decode((await ourDecrypt(ecJwe, ec.privateKey)).plaintext)).toBe("ecdh")
})

it("round-trips the other direct content-encryption algorithms", async () => {
    const cases = [
        ["A128GCM", 16],
        ["A192GCM", 24],
        ["A192CBC-HS384", 48],
        ["A256CBC-HS512", 64],
    ] as const
    for (const [enc, bytes] of cases) {
        const key = crypto.getRandomValues(new Uint8Array(bytes))
        const token = await new OurEncrypt(new TextEncoder().encode(enc))
            .setProtectedHeader({ alg: "dir", enc })
            .encrypt(key)
        const decrypted = await compactDecrypt(token, key)
        expect(new TextDecoder().decode(decrypted.plaintext)).toBe(enc)
        expect(new TextDecoder().decode((await ourDecrypt(token, key)).plaintext)).toBe(enc)
    }
})
