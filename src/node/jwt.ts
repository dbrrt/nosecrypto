import {
    constants,
    createHmac,
    createPrivateKey,
    createPublicKey,
    KeyObject,
    sign as cryptoSign,
    timingSafeEqual,
    verify as cryptoVerify,
} from "node:crypto"
import { checkClaims, decodeCompact, span } from "../claims.js"
import { jsonPart } from "../codec.js"
import {
    JOSEAlgNotAllowed,
    JOSENotSupported,
    JWSSignatureVerificationFailed,
    JWTInvalid,
    type JWTPayload,
} from "../errors.js"
import type { JWK, JWTHeaderParameters, JWTVerifyOptions } from "../types.js"

type GetKey = (
    protectedHeader: JWTHeaderParameters,
    token: string,
) => Promise<KeyObject | JWK | Uint8Array | CryptoKey | string> | KeyObject | JWK | Uint8Array | CryptoKey | string
import { fromCryptoKey, importJwkSync, isJwk, isKeyObject } from "./keys.js"

export type { JWTVerifyOptions }

type Resolved = { hmac: Buffer } | { key: KeyObject }

const hmacCache = new WeakMap<object, Buffer>()
let lastSecret: string | undefined
let lastSecretBytes: Buffer | undefined

const rememberHmac = (key: object, bytes: Buffer) => {
    hmacCache.set(key, bytes)
    return bytes
}

const secretBytes = (value: string) => {
    if (value === lastSecret && lastSecretBytes) {
        return lastSecretBytes
    }
    lastSecret = value
    lastSecretBytes = Buffer.from(value)
    return lastSecretBytes
}

const HASH: Record<string, string> = {
    HS256: "sha256",
    HS384: "sha384",
    HS512: "sha512",
    RS256: "sha256",
    RS384: "sha384",
    RS512: "sha512",
    PS256: "sha256",
    PS384: "sha384",
    PS512: "sha512",
    ES256: "sha256",
    ES384: "sha384",
    ES512: "sha512",
}

const resolve = (key: KeyObject | JWK | Uint8Array | CryptoKey | string, alg: string): Resolved => {
    if (typeof key === "string") {
        if (alg.startsWith("HS")) {
            return { hmac: secretBytes(key) }
        }
        return { key: createPrivateOrPublic(key) }
    }
    if (key instanceof Uint8Array) {
        const cached = hmacCache.get(key)
        return { hmac: cached ?? rememberHmac(key, Buffer.from(key)) }
    }
    if (isKeyObject(key)) {
        if (key.type === "secret") {
            const cached = hmacCache.get(key)
            return { hmac: cached ?? rememberHmac(key, Buffer.from(key.export())) }
        }
        return { key }
    }
    if (isJwk(key)) {
        const imported = importJwkSync(key)
        return imported instanceof Uint8Array ? { hmac: Buffer.from(imported) } : { key: imported }
    }
    const object = fromCryptoKey(key)
    if (object.type === "secret") {
        return { hmac: Buffer.from(object.export()) }
    }
    return { key: object }
}

const createPrivateOrPublic = (pem: string) =>
    pem.includes("PRIVATE") ? createPrivateKey(pem) : createPublicKey(pem)

const signRaw = (alg: string, input: string, resolved: Resolved): Buffer => {
    if ("hmac" in resolved) {
        const hash = HASH[alg]
        if (!hash || !alg.startsWith("HS")) {
            throw new JOSENotSupported("symmetric key for an asymmetric algorithm")
        }
        return createHmac(hash, resolved.hmac).update(input).digest()
    }
    if (alg === "EdDSA" || alg === "Ed25519") {
        return cryptoSign(null, input, resolved.key)
    }
    const hash = HASH[alg]
    if (!hash) {
        throw new JOSENotSupported(`unsupported algorithm ${alg}`)
    }
    if (alg.startsWith("RS")) {
        return cryptoSign(hash, input, {
            key: resolved.key,
            padding: constants.RSA_PKCS1_PADDING,
        })
    }
    if (alg.startsWith("PS")) {
        return cryptoSign(hash, input, {
            key: resolved.key,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
        })
    }
    if (alg.startsWith("ES")) {
        return cryptoSign(hash, input, { key: resolved.key, dsaEncoding: "ieee-p1363" })
    }
    throw new JOSENotSupported(`unsupported algorithm ${alg}`)
}

const verifyRaw = (alg: string, input: string, signature: Buffer, resolved: Resolved) => {
    if ("hmac" in resolved) {
        const hash = HASH[alg]
        if (!hash || !alg.startsWith("HS")) {
            return false
        }
        const expected = createHmac(hash, resolved.hmac).update(input).digest()
        return expected.length === signature.length && timingSafeEqual(expected, signature)
    }
    if (alg === "EdDSA" || alg === "Ed25519") {
        return cryptoVerify(null, input, resolved.key, signature)
    }
    const hash = HASH[alg]
    if (!hash) {
        return false
    }
    if (alg.startsWith("RS")) {
        return cryptoVerify(hash, input, { key: resolved.key, padding: constants.RSA_PKCS1_PADDING }, signature)
    }
    if (alg.startsWith("PS")) {
        return cryptoVerify(
            hash,
            input,
            {
                key: resolved.key,
                padding: constants.RSA_PKCS1_PSS_PADDING,
                saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
            },
            signature,
        )
    }
    if (alg.startsWith("ES")) {
        return cryptoVerify(hash, input, { key: resolved.key, dsaEncoding: "ieee-p1363" }, signature)
    }
    return false
}

export class SignJWT {
    #payload: JWTPayload
    #header?: JWTHeaderParameters

    constructor(payload: JWTPayload = {}) {
        this.#payload = { ...payload }
    }

    setIssuer(issuer: string) {
        this.#payload.iss = issuer
        return this
    }

    setSubject(subject: string) {
        this.#payload.sub = subject
        return this
    }

    setAudience(audience: string | string[]) {
        this.#payload.aud = audience
        return this
    }

    setJti(jwtId: string) {
        this.#payload.jti = jwtId
        return this
    }

    setNotBefore(input: number | string | Date) {
        this.#payload.nbf = span(input)
        return this
    }

    setExpirationTime(input: number | string | Date) {
        this.#payload.exp = span(input)
        return this
    }

    setIssuedAt(input?: number | string | Date) {
        this.#payload.iat = input === undefined ? Math.floor(Date.now() / 1000) : span(input)
        return this
    }

    setProtectedHeader(protectedHeader: JWTHeaderParameters) {
        if (typeof protectedHeader.alg !== "string") {
            throw new JWTInvalid("protected header is missing alg")
        }
        this.#header = protectedHeader
        return this
    }

    sign(key: KeyObject | JWK | Uint8Array | CryptoKey | string): Promise<string> {
        if (!this.#header) {
            return Promise.reject(new JWTInvalid("protected header is required"))
        }
        try {
            return Promise.resolve(signToken(this.#payload, this.#header, key))
        } catch (error) {
            return Promise.reject(error)
        }
    }
}

export const signToken = (
    payload: JWTPayload,
    header: JWTHeaderParameters,
    key: KeyObject | JWK | Uint8Array | CryptoKey | string,
) => {
    if (typeof header.alg !== "string") {
        throw new JWTInvalid("protected header is missing alg")
    }
    const encodedHeader = jsonPart(header)
    const encodedPayload = jsonPart(payload)
    const input = `${encodedHeader}.${encodedPayload}`
    const signature = signRaw(header.alg, input, resolve(key, header.alg))
    return `${input}.${signature.toString("base64url")}`
}

const finishVerify = (
    decoded: ReturnType<typeof decodeCompact>,
    key: KeyObject | JWK | Uint8Array | CryptoKey | string,
    options: JWTVerifyOptions | undefined,
) => {
    if (options?.algorithms && !options.algorithms.includes(decoded.header.alg)) {
        throw new JOSEAlgNotAllowed(`alg ${decoded.header.alg} is not allowed`)
    }
    const signature = Buffer.from(decoded.signature, "base64url")
    let valid = false
    try {
        valid = verifyRaw(decoded.header.alg, decoded.signingInput, signature, resolve(key, decoded.header.alg))
    } catch {
        valid = false
    }
    if (!valid) {
        throw new JWSSignatureVerificationFailed("signature verification failed")
    }
    if (!decoded.payload || typeof decoded.payload !== "object" || Array.isArray(decoded.payload)) {
        throw new JWTInvalid("JWT Claims Set must be an object")
    }
    checkClaims(decoded.payload, options)
    return { payload: decoded.payload, protectedHeader: decoded.header }
}

export const jwtVerify = (
    jwt: string | Uint8Array,
    key: KeyObject | JWK | Uint8Array | CryptoKey | string | GetKey,
    options?: JWTVerifyOptions,
) => {
    const token = typeof jwt === "string" ? jwt : Buffer.from(jwt).toString("utf8")
    const decoded = decodeCompact(token)
    if (typeof key !== "function") {
        return finishVerify(decoded, key, options)
    }
    const resolved = key(decoded.header, token)
    if (typeof (resolved as { then?: unknown } | null)?.then === "function") {
        return Promise.resolve(resolved).then((value) =>
            finishVerify(decoded, value as KeyObject | JWK | Uint8Array | CryptoKey | string, options),
        )
    }
    return finishVerify(decoded, resolved as KeyObject | JWK | Uint8Array | CryptoKey | string, options)
}
