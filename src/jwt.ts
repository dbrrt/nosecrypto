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
import { jsonPart, readJsonPart } from "./codec"
import {
    JOSEAlgNotAllowed,
    JOSENotSupported,
    JWSInvalid,
    JWSSignatureVerificationFailed,
    JWTClaimValidationFailed,
    JWTExpired,
    JWTInvalid,
    type JWTPayload,
} from "./errors"
import {
    fromCryptoKey,
    importJwkSync,
    isJwk,
    isKeyObject,
    type JWK,
    type JWTHeaderParameters,
} from "./keys"

export interface JWTVerifyOptions {
    audience?: string | string[]
    issuer?: string | string[]
    subject?: string
    clockTolerance?: number | string
    algorithms?: string[]
    currentDate?: Date
}

type HmacKey = Uint8Array
type Resolved = { hmac: Buffer } | { key: KeyObject }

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

const span = (input: number | string | Date): number => {
    if (input instanceof Date) {
        return Math.floor(input.getTime() / 1000)
    }
    if (typeof input === "number") {
        return input
    }
    if (/^\d+$/.test(input)) {
        return Number(input)
    }
    const match = /^(\d+)([smhd])$/.exec(input)
    if (!match) {
        throw new JWTInvalid("invalid time")
    }
    const amount = Number(match[1])
    const unit = match[2]
    const scale = unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400
    return Math.floor(Date.now() / 1000) + amount * scale
}

const toleranceSeconds = (value: number | string | undefined) => {
    if (value === undefined) {
        return 0
    }
    if (typeof value === "number" && Number.isFinite(value)) {
        return value
    }
    if (typeof value === "string" && /^\d+(\.\d+)?$/.test(value)) {
        return Number(value)
    }
    const match = typeof value === "string" ? /^(\d+)([smhd])$/.exec(value) : null
    if (!match) {
        throw new JWTInvalid("invalid clockTolerance")
    }
    const amount = Number(match[1])
    const unit = match[2]
    return amount * (unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400)
}

const resolve = (key: KeyObject | JWK | Uint8Array | CryptoKey | string, alg: string): Resolved => {
    if (typeof key === "string") {
        if (alg.startsWith("HS")) {
            return { hmac: Buffer.from(key) }
        }
        return { key: createPrivateOrPublic(key) }
    }
    if (key instanceof Uint8Array) {
        return { hmac: Buffer.from(key) }
    }
    if (isKeyObject(key)) {
        if (key.type === "secret") {
            return { hmac: Buffer.from(key.export()) }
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
    const data = Buffer.from(input)
    if (alg === "EdDSA" || alg === "Ed25519") {
        return cryptoSign(null, data, resolved.key)
    }
    const hash = HASH[alg]
    if (!hash) {
        throw new JOSENotSupported(`unsupported algorithm ${alg}`)
    }
    if (alg.startsWith("RS")) {
        return cryptoSign(hash, data, {
            key: resolved.key,
            padding: constants.RSA_PKCS1_PADDING,
        })
    }
    if (alg.startsWith("PS")) {
        return cryptoSign(hash, data, {
            key: resolved.key,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
        })
    }
    if (alg.startsWith("ES")) {
        return cryptoSign(hash, data, { key: resolved.key, dsaEncoding: "ieee-p1363" })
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
    const data = Buffer.from(input)
    if (alg === "EdDSA" || alg === "Ed25519") {
        return cryptoVerify(null, data, resolved.key, signature)
    }
    const hash = HASH[alg]
    if (!hash) {
        return false
    }
    if (alg.startsWith("RS")) {
        return cryptoVerify(hash, data, { key: resolved.key, padding: constants.RSA_PKCS1_PADDING }, signature)
    }
    if (alg.startsWith("PS")) {
        return cryptoVerify(
            hash,
            data,
            {
                key: resolved.key,
                padding: constants.RSA_PKCS1_PSS_PADDING,
                saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
            },
            signature,
        )
    }
    if (alg.startsWith("ES")) {
        return cryptoVerify(hash, data, { key: resolved.key, dsaEncoding: "ieee-p1363" }, signature)
    }
    return false
}

const checkClaims = (payload: JWTPayload, options: JWTVerifyOptions | undefined) => {
    const now = Math.floor((options?.currentDate ?? new Date()).getTime() / 1000)
    const tolerance = toleranceSeconds(options?.clockTolerance)
    if (payload.exp !== undefined) {
        if (typeof payload.exp !== "number") {
            throw new JWTClaimValidationFailed('"exp" claim must be a number', payload, "exp", "invalid")
        }
        if (payload.exp <= now - tolerance) {
            throw new JWTExpired('"exp" claim timestamp check failed', payload)
        }
    }
    if (payload.nbf !== undefined) {
        if (typeof payload.nbf !== "number") {
            throw new JWTClaimValidationFailed('"nbf" claim must be a number', payload, "nbf", "invalid")
        }
        if (payload.nbf > now + tolerance) {
            throw new JWTClaimValidationFailed('"nbf" claim timestamp check failed', payload, "nbf", "check_failed")
        }
    }
    if (options?.issuer !== undefined) {
        const expected = Array.isArray(options.issuer) ? options.issuer : [options.issuer]
        if (typeof payload.iss !== "string" || !expected.includes(payload.iss)) {
            throw new JWTClaimValidationFailed('"iss" claim check failed', payload, "iss", "check_failed")
        }
    }
    if (options?.subject !== undefined && payload.sub !== options.subject) {
        throw new JWTClaimValidationFailed('"sub" claim check failed', payload, "sub", "check_failed")
    }
    if (options?.audience !== undefined) {
        const expected = Array.isArray(options.audience) ? options.audience : [options.audience]
        const actual = payload.aud === undefined ? [] : Array.isArray(payload.aud) ? payload.aud : [payload.aud]
        if (!expected.some((audience) => actual.includes(audience))) {
            throw new JWTClaimValidationFailed('"aud" claim check failed', payload, "aud", "check_failed")
        }
    }
}

const decodeCompact = (token: string) => {
    const parts = token.split(".")
    if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
        throw new JWSInvalid("JWS Compact Serialization must have three parts")
    }
    let header: JWTHeaderParameters
    let payload: JWTPayload
    try {
        header = readJsonPart(parts[0]) as JWTHeaderParameters
        payload = readJsonPart(parts[1]) as JWTPayload
    } catch {
        throw new JWSInvalid("failed to parse JWS")
    }
    if (!header || typeof header !== "object" || typeof header.alg !== "string") {
        throw new JWSInvalid("JWS protected header is missing alg")
    }
    if (Array.isArray(header.crit)) {
        throw new JWSInvalid("critical extension is not supported")
    }
    return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, signature: parts[2] }
}

export type GetKey = (
    protectedHeader: JWTHeaderParameters,
    token: string,
) => Promise<KeyObject | JWK | Uint8Array | CryptoKey | string> | KeyObject | JWK | Uint8Array | CryptoKey | string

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

    async sign(key: KeyObject | JWK | Uint8Array | CryptoKey | string): Promise<string> {
        if (!this.#header) {
            throw new JWTInvalid("protected header is required")
        }
        const header = jsonPart(this.#header)
        const payload = jsonPart(this.#payload)
        const input = `${header}.${payload}`
        const signature = signRaw(this.#header.alg, input, resolve(key, this.#header.alg))
        return `${input}.${signature.toString("base64url")}`
    }
}

export const jwtVerify = async (
    jwt: string | Uint8Array,
    key: KeyObject | JWK | Uint8Array | CryptoKey | string | GetKey,
    options?: JWTVerifyOptions,
) => {
    const token = typeof jwt === "string" ? jwt : Buffer.from(jwt).toString("utf8")
    const decoded = decodeCompact(token)
    if (options?.algorithms && !options.algorithms.includes(decoded.header.alg)) {
        throw new JOSEAlgNotAllowed(`alg ${decoded.header.alg} is not allowed`)
    }
    const resolvedKey = typeof key === "function" ? await key(decoded.header, token) : key
    const signature = Buffer.from(decoded.signature, "base64url")
    let valid = false
    try {
        valid = verifyRaw(decoded.header.alg, decoded.signingInput, signature, resolve(resolvedKey, decoded.header.alg))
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
