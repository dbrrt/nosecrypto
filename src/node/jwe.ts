import {
    type CipherGCM,
    constants,
    createCipheriv,
    createDecipheriv,
    createHash,
    createHmac,
    createPrivateKey,
    createPublicKey,
    type DecipherGCM,
    diffieHellman,
    generateKeyPairSync,
    KeyObject,
    privateDecrypt,
    publicEncrypt,
    randomBytes,
    timingSafeEqual,
} from "node:crypto"
import { base64UrlToBytes, bytesToBase64Url, jsonPart, readJsonPart } from "../codec.js"
import { JWEDecryptionFailed, JWEInvalid, JOSENotSupported } from "../errors.js"
import type { CompactJWEHeaderParameters, JWK } from "../types.js"
import { fromCryptoKey, importJwkSync, isJwk, isKeyObject } from "./keys.js"

export type { CompactJWEHeaderParameters }

const base64UrlToBuffer = (value: string) => Buffer.from(base64UrlToBytes(value))

interface ContentCipher {
    kind: "gcm" | "cbc"
    key: number
    iv: number
    name: string
    mac?: number
    hash?: string
}

const CONTENT: Record<string, ContentCipher> = {
    A128GCM: { kind: "gcm", key: 16, iv: 12, name: "aes-128-gcm" },
    A192GCM: { kind: "gcm", key: 24, iv: 12, name: "aes-192-gcm" },
    A256GCM: { kind: "gcm", key: 32, iv: 12, name: "aes-256-gcm" },
    "A128CBC-HS256": { kind: "cbc", key: 32, iv: 16, name: "aes-128-cbc", mac: 16, hash: "sha256" },
    "A192CBC-HS384": { kind: "cbc", key: 48, iv: 16, name: "aes-192-cbc", mac: 24, hash: "sha384" },
    "A256CBC-HS512": { kind: "cbc", key: 64, iv: 16, name: "aes-256-cbc", mac: 32, hash: "sha512" },
}

const CURVE: Record<string, string> = {
    "P-256": "prime256v1",
    "P-384": "secp384r1",
    "P-521": "secp521r1",
}

const prefixed = (data: Buffer) => {
    const out = Buffer.alloc(4 + data.length)
    out.writeUInt32BE(data.length, 0)
    data.copy(out, 4)
    return out
}

const concatKdf = (shared: Buffer, keyBytes: number, enc: string, apu: Buffer, apv: Buffer) => {
    const bits = Buffer.alloc(4)
    bits.writeUInt32BE(keyBytes * 8)
    const other = Buffer.concat([prefixed(Buffer.from(enc)), prefixed(apu), prefixed(apv), bits])
    const out = Buffer.alloc(keyBytes)
    let written = 0
    let counter = 1
    while (written < keyBytes) {
        const digest = createHash("sha256")
        const round = Buffer.alloc(4)
        round.writeUInt32BE(counter)
        digest.update(round)
        digest.update(shared)
        digest.update(other)
        const block = digest.digest()
        const take = Math.min(block.length, keyBytes - written)
        block.copy(out, written, 0, take)
        written += take
        counter += 1
    }
    return out
}

const party = (header: CompactJWEHeaderParameters) => ({
    apu: header.apu ? base64UrlToBuffer(header.apu) : Buffer.alloc(0),
    apv: header.apv ? base64UrlToBuffer(header.apv) : Buffer.alloc(0),
})

const cbcTag = (cipher: ContentCipher, key: Buffer, aad: Buffer, iv: Buffer, ciphertext: Buffer) => {
    const macKey = key.subarray(0, cipher.mac)
    const al = Buffer.alloc(8)
    al.writeBigUInt64BE(BigInt(aad.length) * 8n)
    return createHmac(cipher.hash ?? "sha256", macKey)
        .update(aad)
        .update(iv)
        .update(ciphertext)
        .update(al)
        .digest()
        .subarray(0, cipher.mac)
}

const encryptContent = (cipher: ContentCipher, key: Buffer, iv: Buffer, plaintext: Buffer, aad: Buffer) => {
    if (cipher.kind === "gcm") {
        const aes = createCipheriv(cipher.name, key, iv) as CipherGCM
        aes.setAAD(aad)
        const ciphertext = Buffer.concat([aes.update(plaintext), aes.final()])
        return { ciphertext, tag: aes.getAuthTag() }
    }
    const encKey = key.subarray(cipher.mac)
    const aes = createCipheriv(cipher.name, encKey, iv)
    const ciphertext = Buffer.concat([aes.update(plaintext), aes.final()])
    return { ciphertext, tag: cbcTag(cipher, key, aad, iv, ciphertext) }
}

const decryptContent = (
    cipher: ContentCipher,
    key: Buffer,
    iv: Buffer,
    ciphertext: Buffer,
    tag: Buffer,
    aad: Buffer,
) => {
    if (cipher.kind === "cbc") {
        const expected = cbcTag(cipher, key, aad, iv, ciphertext)
        if (expected.length !== tag.length || !timingSafeEqual(expected, tag)) {
            throw new JWEDecryptionFailed("decryption failed")
        }
        const aes = createDecipheriv(cipher.name, key.subarray(cipher.mac), iv)
        return Buffer.concat([aes.update(ciphertext), aes.final()])
    }
    try {
        const aes = createDecipheriv(cipher.name, key, iv) as DecipherGCM
        aes.setAAD(aad)
        aes.setAuthTag(tag)
        return Buffer.concat([aes.update(ciphertext), aes.final()])
    } catch {
        throw new JWEDecryptionFailed("decryption failed")
    }
}

const asKeyObject = (key: KeyObject | JWK | Uint8Array | CryptoKey | string, priv: boolean): KeyObject | Buffer => {
    if (key instanceof Uint8Array) {
        return Buffer.from(key)
    }
    if (typeof key === "string") {
        return priv ? createPrivateKey(key) : createPublicKey(key)
    }
    if (isKeyObject(key)) {
        if (key.type === "secret") {
            return Buffer.from(key.export())
        }
        return key
    }
    if (isJwk(key)) {
        const imported = importJwkSync(key)
        return imported instanceof Uint8Array ? Buffer.from(imported) : imported
    }
    const object = fromCryptoKey(key)
    return object.type === "secret" ? Buffer.from(object.export()) : object
}

const oaepHash = (alg: string) => {
    if (alg === "RSA-OAEP") return "sha1"
    if (alg === "RSA-OAEP-256") return "sha256"
    if (alg === "RSA-OAEP-384") return "sha384"
    if (alg === "RSA-OAEP-512") return "sha512"
    return undefined
}

const wrapCek = (
    alg: string,
    header: CompactJWEHeaderParameters,
    key: KeyObject | Buffer,
    cek: Buffer,
) => {
    const hash = oaepHash(alg)
    if (hash) {
        if (!(key instanceof KeyObject)) {
            throw new JOSENotSupported("RSA-OAEP requires an asymmetric key")
        }
        const encrypted = publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: hash }, cek)
        return { encryptedKey: encrypted, cek, header }
    }
    if (alg === "dir") {
        if (!(key instanceof Buffer)) {
            throw new JOSENotSupported("dir requires a symmetric key")
        }
        if (key.length !== cek.length) {
            throw new JWEInvalid("direct key length does not match enc")
        }
        return { encryptedKey: Buffer.alloc(0), cek: key, header }
    }
    if (alg === "ECDH-ES") {
        if (!(key instanceof KeyObject)) {
            throw new JOSENotSupported("ECDH-ES requires an EC key")
        }
        const recipient = key.export({ format: "jwk" }) as JWK
        const named = CURVE[recipient.crv ?? "P-256"]
        if (!named) {
            throw new JOSENotSupported("unsupported ECDH curve")
        }
        const ephemeral = generateKeyPairSync("ec", { namedCurve: named })
        const shared = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: key })
        const epk = ephemeral.publicKey.export({ format: "jwk" }) as JWK
        const next = {
            ...header,
            epk: { kty: "EC", crv: epk.crv, x: epk.x, y: epk.y },
        }
        const info = party(next)
        return {
            encryptedKey: Buffer.alloc(0),
            cek: concatKdf(shared, cek.length, header.enc, info.apu, info.apv),
            header: next,
        }
    }
    throw new JOSENotSupported(`unsupported JWE algorithm ${alg}`)
}

const unwrapCek = (header: CompactJWEHeaderParameters, key: KeyObject | Buffer, encryptedKey: Buffer, cekLength: number) => {
    const hash = oaepHash(header.alg)
    if (hash) {
        if (!(key instanceof KeyObject)) {
            throw new JOSENotSupported("RSA-OAEP requires an asymmetric key")
        }
        return privateDecrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: hash }, encryptedKey)
    }
    if (header.alg === "dir") {
        if (!(key instanceof Buffer) || key.length !== cekLength) {
            throw new JWEInvalid("direct key length does not match enc")
        }
        return key
    }
    if (header.alg === "ECDH-ES") {
        if (!(key instanceof KeyObject) || !header.epk) {
            throw new JWEInvalid("ECDH-ES is missing epk")
        }
        const ephemeral = createPublicKey({ key: header.epk, format: "jwk" })
        const shared = diffieHellman({ privateKey: key, publicKey: ephemeral })
        const info = party(header)
        return concatKdf(shared, cekLength, header.enc, info.apu, info.apv)
    }
    throw new JOSENotSupported(`unsupported JWE algorithm ${header.alg}`)
}

const seal = (
    plaintext: Uint8Array,
    header: CompactJWEHeaderParameters,
    key: KeyObject | JWK | Uint8Array | CryptoKey | string,
) => {
    const cipher = CONTENT[header.enc]
    if (!cipher) {
        throw new JOSENotSupported(`unsupported content encryption ${header.enc}`)
    }
    const resolved = asKeyObject(key, false)
    const wrapped = wrapCek(header.alg, header, resolved, randomBytes(cipher.key))
    const encodedHeader = jsonPart(wrapped.header)
    const aad = Buffer.from(encodedHeader)
    const iv = randomBytes(cipher.iv)
    const encrypted = encryptContent(cipher, wrapped.cek, iv, Buffer.from(plaintext), aad)
    return [
        encodedHeader,
        bytesToBase64Url(wrapped.encryptedKey),
        bytesToBase64Url(iv),
        bytesToBase64Url(encrypted.ciphertext),
        bytesToBase64Url(encrypted.tag),
    ].join(".")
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

    async encrypt(key: KeyObject | JWK | Uint8Array | CryptoKey | string) {
        if (!this.#header) {
            throw new JWEInvalid("protected header is required")
        }
        return seal(this.#plaintext, this.#header, key)
    }
}

export const compactDecrypt = async (
    jwe: string,
    key: KeyObject | JWK | Uint8Array | CryptoKey | string,
) => {
    const parts = jwe.split(".")
    if (parts.length !== 5 || parts[0].length === 0 || parts[2].length === 0 || parts[4].length === 0) {
        throw new JWEInvalid("JWE Compact Serialization is invalid")
    }
    let header: CompactJWEHeaderParameters
    try {
        header = readJsonPart(parts[0]) as CompactJWEHeaderParameters
    } catch {
        throw new JWEInvalid("failed to parse JWE header")
    }
    const cipher = CONTENT[header.enc]
    if (!cipher || typeof header.alg !== "string") {
        throw new JWEInvalid("JWE header is missing alg or enc")
    }
    const resolved = asKeyObject(key, true)
    let cek: Buffer
    try {
        cek = unwrapCek(header, resolved, base64UrlToBuffer(parts[1]), cipher.key)
    } catch (error) {
        if (error instanceof JOSENotSupported || error instanceof JWEInvalid) {
            throw error
        }
        throw new JWEDecryptionFailed("decryption failed")
    }
    const plaintext = decryptContent(
        cipher,
        cek,
        base64UrlToBuffer(parts[2]),
        base64UrlToBuffer(parts[3]),
        base64UrlToBuffer(parts[4]),
        Buffer.from(parts[0]),
    )
    return { plaintext: new Uint8Array(plaintext), protectedHeader: header }
}
