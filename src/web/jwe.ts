import { base64UrlToBytes, bytesToBase64Url, jsonPart, readJsonPart } from "../codec.js"
import { JWEDecryptionFailed, JWEInvalid, JOSENotSupported } from "../errors.js"
import type { CompactJWEHeaderParameters, JWK } from "../types.js"
import { concat, equal, random, raw, u32, u64 } from "./bytes.js"
import { exportJWK, importJWK, importPKCS8, importSPKI, isCryptoKey, isJwk } from "./keys.js"

export type { CompactJWEHeaderParameters }

interface ContentCipher {
    kind: "gcm" | "cbc"
    key: number
    iv: number
    mac?: number
    hash?: string
}

const CONTENT: Record<string, ContentCipher> = {
    A128GCM: { kind: "gcm", key: 16, iv: 12 },
    A192GCM: { kind: "gcm", key: 24, iv: 12 },
    A256GCM: { kind: "gcm", key: 32, iv: 12 },
    "A128CBC-HS256": { kind: "cbc", key: 32, iv: 16, mac: 16, hash: "SHA-256" },
    "A192CBC-HS384": { kind: "cbc", key: 48, iv: 16, mac: 24, hash: "SHA-384" },
    "A256CBC-HS512": { kind: "cbc", key: 64, iv: 16, mac: 32, hash: "SHA-512" },
}

const FIELD_BITS: Record<string, number> = { "P-256": 256, "P-384": 384, "P-521": 528 }

const prefixed = (data: Uint8Array) => concat(u32(data.length), data)

const concatKdf = async (shared: Uint8Array, keyBytes: number, enc: string, apu: Uint8Array, apv: Uint8Array) => {
    const other = concat(prefixed(new TextEncoder().encode(enc)), prefixed(apu), prefixed(apv), u32(keyBytes * 8))
    const out = new Uint8Array(keyBytes)
    let written = 0
    let counter = 1
    while (written < keyBytes) {
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", raw(concat(u32(counter), shared, other))))
        const take = Math.min(digest.length, keyBytes - written)
        out.set(digest.subarray(0, take), written)
        written += take
        counter += 1
    }
    return out
}

const party = (header: CompactJWEHeaderParameters) => ({
    apu: header.apu ? base64UrlToBytes(header.apu) : new Uint8Array(),
    apv: header.apv ? base64UrlToBytes(header.apv) : new Uint8Array(),
})

const cbcTag = async (
    cipher: ContentCipher,
    key: Uint8Array,
    aad: Uint8Array,
    iv: Uint8Array,
    ciphertext: Uint8Array,
) => {
    const macKey = await crypto.subtle.importKey(
        "raw",
        raw(key.subarray(0, cipher.mac)),
        { name: "HMAC", hash: cipher.hash ?? "SHA-256" },
        false,
        ["sign"],
    )
    const mac = new Uint8Array(
        await crypto.subtle.sign("HMAC", macKey, raw(concat(aad, iv, ciphertext, u64(BigInt(aad.length) * 8n)))),
    )
    return mac.subarray(0, cipher.mac)
}

const encryptContent = async (
    cipher: ContentCipher,
    key: Uint8Array,
    iv: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
) => {
    if (cipher.kind === "gcm") {
        const aes = await crypto.subtle.importKey("raw", raw(key), { name: "AES-GCM" }, false, ["encrypt"])
        const sealed = new Uint8Array(
            await crypto.subtle.encrypt(
                { name: "AES-GCM", iv: raw(iv), additionalData: raw(aad), tagLength: 128 },
                aes,
                raw(plaintext),
            ),
        )
        return { ciphertext: sealed.subarray(0, sealed.length - 16), tag: sealed.subarray(sealed.length - 16) }
    }
    const aes = await crypto.subtle.importKey("raw", raw(key.subarray(cipher.mac)), { name: "AES-CBC" }, false, [
        "encrypt",
    ])
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: raw(iv) }, aes, raw(plaintext)))
    return { ciphertext, tag: await cbcTag(cipher, key, aad, iv, ciphertext) }
}

const decryptContent = async (
    cipher: ContentCipher,
    key: Uint8Array,
    iv: Uint8Array,
    ciphertext: Uint8Array,
    tag: Uint8Array,
    aad: Uint8Array,
) => {
    if (cipher.kind === "cbc") {
        const expected = await cbcTag(cipher, key, aad, iv, ciphertext)
        if (!equal(expected, tag)) {
            throw new JWEDecryptionFailed("decryption failed")
        }
        const aes = await crypto.subtle.importKey("raw", raw(key.subarray(cipher.mac)), { name: "AES-CBC" }, false, [
            "decrypt",
        ])
        return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: raw(iv) }, aes, raw(ciphertext)))
    }
    try {
        const aes = await crypto.subtle.importKey("raw", raw(key), { name: "AES-GCM" }, false, ["decrypt"])
        return new Uint8Array(
            await crypto.subtle.decrypt(
                { name: "AES-GCM", iv: raw(iv), additionalData: raw(aad), tagLength: 128 },
                aes,
                raw(concat(ciphertext, tag)),
            ),
        )
    } catch {
        throw new JWEDecryptionFailed("decryption failed")
    }
}

const secretBytes = async (key: unknown) => {
    if (key instanceof Uint8Array) {
        return key
    }
    if (isJwk(key) && key.kty === "oct") {
        if (typeof key.k !== "string") {
            throw new JOSENotSupported("dir requires a symmetric key")
        }
        return base64UrlToBytes(key.k)
    }
    if (isCryptoKey(key)) {
        return new Uint8Array(await crypto.subtle.exportKey("raw", key))
    }
    throw new JOSENotSupported("dir requires a symmetric key")
}

const namedCurve = (key: CryptoKey) => {
    const curve = (key.algorithm as { namedCurve?: string }).namedCurve
    if (curve !== "P-256" && curve !== "P-384" && curve !== "P-521") {
        throw new JOSENotSupported("unsupported ECDH curve")
    }
    return curve
}

const ecKey = async (key: unknown, priv: boolean) => {
    if (isCryptoKey(key)) {
        return key
    }
    if (typeof key === "string") {
        return priv ? importPKCS8(key, "ECDH-ES") : importSPKI(key, "ECDH-ES")
    }
    if (isJwk(key)) {
        return importJWK(key, "ECDH-ES") as Promise<CryptoKey>
    }
    throw new JOSENotSupported("ECDH-ES requires an EC key")
}

const rsaKey = async (key: unknown, alg: string, priv: boolean) => {
    if (isCryptoKey(key)) {
        return key
    }
    if (typeof key === "string") {
        return priv ? importPKCS8(key, alg) : importSPKI(key, alg)
    }
    if (isJwk(key)) {
        return importJWK(key, alg) as Promise<CryptoKey>
    }
    throw new JOSENotSupported("RSA-OAEP requires an asymmetric key")
}

const derive = async (privateKey: CryptoKey, publicKey: CryptoKey, keyBytes: number, enc: string, header: CompactJWEHeaderParameters) => {
    const curve = namedCurve(privateKey.algorithm.name === "ECDH" ? privateKey : publicKey)
    const shared = new Uint8Array(
        await crypto.subtle.deriveBits(
            { name: "ECDH", public: publicKey },
            privateKey,
            FIELD_BITS[curve] ?? 256,
        ),
    )
    const info = party(header)
    return concatKdf(shared, keyBytes, enc, info.apu, info.apv)
}

const seal = async (plaintext: Uint8Array, header: CompactJWEHeaderParameters, key: unknown) => {
    const cipher = CONTENT[header.enc]
    if (!cipher) {
        throw new JOSENotSupported(`unsupported content encryption ${header.enc}`)
    }
    const cek = random(cipher.key)
    let encryptedKey = new Uint8Array()
    let contentKey: Uint8Array = cek
    let next = header
    if (header.alg === "dir") {
        const secret = await secretBytes(key)
        if (secret.length !== cipher.key) {
            throw new JWEInvalid("direct key length does not match enc")
        }
        contentKey = secret
    } else if (header.alg.startsWith("RSA-OAEP")) {
        const publicKey = await rsaKey(key, header.alg, false)
        encryptedKey = new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, raw(cek)))
    } else if (header.alg === "ECDH-ES") {
        const recipient = await ecKey(key, false)
        const ephemeral = (await crypto.subtle.generateKey(
            { name: "ECDH", namedCurve: namedCurve(recipient) },
            true,
            ["deriveBits"],
        )) as CryptoKeyPair
        const epk = (await exportJWK(ephemeral.publicKey)) as JWK
        next = { ...header, epk: { kty: "EC", crv: epk.crv, x: epk.x, y: epk.y } }
        contentKey = await derive(ephemeral.privateKey, recipient, cipher.key, header.enc, next)
    } else {
        throw new JOSENotSupported(`unsupported JWE algorithm ${header.alg}`)
    }
    const iv = random(cipher.iv)
    const encodedHeader = jsonPart(next)
    const encrypted = await encryptContent(
        cipher,
        contentKey,
        iv,
        plaintext,
        new TextEncoder().encode(encodedHeader),
    )
    return [
        encodedHeader,
        bytesToBase64Url(encryptedKey),
        bytesToBase64Url(iv),
        bytesToBase64Url(encrypted.ciphertext),
        bytesToBase64Url(encrypted.tag),
    ].join(".")
}

const open = async (jwe: string, key: unknown) => {
    const parts = jwe.split(".")
    if (parts.length !== 5 || parts[0]?.length === 0 || parts[2]?.length === 0 || parts[4]?.length === 0) {
        throw new JWEInvalid("JWE Compact Serialization is invalid")
    }
    let header: CompactJWEHeaderParameters
    try {
        header = readJsonPart(parts[0] ?? "") as CompactJWEHeaderParameters
    } catch {
        throw new JWEInvalid("failed to parse JWE header")
    }
    const cipher = CONTENT[header.enc]
    if (!cipher || typeof header.alg !== "string") {
        throw new JWEInvalid("JWE header is missing alg or enc")
    }
    let cek: Uint8Array
    try {
        if (header.alg === "dir") {
            cek = await secretBytes(key)
            if (cek.length !== cipher.key) {
                throw new JWEInvalid("direct key length does not match enc")
            }
        } else if (header.alg.startsWith("RSA-OAEP")) {
            const privateKey = await rsaKey(key, header.alg, true)
            cek = new Uint8Array(
                await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, base64UrlToBytes(parts[1] ?? "")),
            )
        } else if (header.alg === "ECDH-ES") {
            if (!header.epk) {
                throw new JWEInvalid("ECDH-ES is missing epk")
            }
            const privateKey = await ecKey(key, true)
            const ephemeral = (await importJWK(header.epk, "ECDH-ES")) as CryptoKey
            cek = await derive(privateKey, ephemeral, cipher.key, header.enc, header)
        } else {
            throw new JOSENotSupported(`unsupported JWE algorithm ${header.alg}`)
        }
    } catch (error) {
        if (error instanceof JOSENotSupported || error instanceof JWEInvalid) {
            throw error
        }
        throw new JWEDecryptionFailed("decryption failed")
    }
    const plaintext = await decryptContent(
        cipher,
        cek,
        base64UrlToBytes(parts[2] ?? ""),
        base64UrlToBytes(parts[3] ?? ""),
        base64UrlToBytes(parts[4] ?? ""),
        new TextEncoder().encode(parts[0] ?? ""),
    )
    return { plaintext, protectedHeader: header }
}

export class CompactEncrypt {
    #plaintext: Uint8Array
    #header?: CompactJWEHeaderParameters

    constructor(plaintext: Uint8Array) {
        this.#plaintext = plaintext
    }

    setProtectedHeader(protectedHeader: CompactJWEHeaderParameters) {
        this.#header = protectedHeader
        return this
    }

    async encrypt(key: unknown) {
        if (!this.#header) {
            throw new JWEInvalid("protected header is required")
        }
        return seal(this.#plaintext, this.#header, key)
    }
}

export const compactDecrypt = async (jwe: string, key: unknown) => open(jwe, key)
