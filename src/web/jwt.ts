import { checkClaims, decodeCompact, span } from "../claims.js"
import { base64UrlToBytes, bytesToBase64Url, jsonPart } from "../codec.js"
import {
    JOSEAlgNotAllowed,
    JOSENotSupported,
    JWSSignatureVerificationFailed,
    JWTInvalid,
    type JWTPayload,
} from "../errors.js"
import type { GetKey, JWK, JWTHeaderParameters, JWTVerifyOptions } from "../types.js"
import { hashOf, type KeyAlgorithm, signParams } from "./alg.js"
import { raw } from "./bytes.js"
import { importJWK, importPKCS8, importSPKI, isCryptoKey, isJwk } from "./keys.js"

export type { GetKey, JWTVerifyOptions }

const algorithm = (params: KeyAlgorithm) => params as Algorithm

const hmacKey = (alg: string, secret: Uint8Array, usage: "sign" | "verify") =>
    crypto.subtle.importKey("raw", raw(secret), algorithm({ name: "HMAC", hash: hashOf(alg) }), false, [usage])

const signingKey = async (key: CryptoKey | JWK | Uint8Array | string, alg: string, usage: "sign" | "verify") => {
    if (isCryptoKey(key)) {
        return key
    }
    if (typeof key === "string") {
        if (alg.startsWith("HS")) {
            return hmacKey(alg, new TextEncoder().encode(key), usage)
        }
        return key.includes("PRIVATE") ? importPKCS8(key, alg) : importSPKI(key, alg)
    }
    if (key instanceof Uint8Array) {
        if (!alg.startsWith("HS")) {
            throw new JOSENotSupported("symmetric key for an asymmetric algorithm")
        }
        return hmacKey(alg, key, usage)
    }
    if (key.kty === "oct") {
        if (!alg.startsWith("HS") || typeof key.k !== "string") {
            throw new JOSENotSupported("symmetric key for an asymmetric algorithm")
        }
        return hmacKey(alg, base64UrlToBytes(key.k), usage)
    }
    return importJWK(key, alg) as Promise<CryptoKey>
}

const signRaw = async (alg: string, input: string, key: CryptoKey | JWK | Uint8Array | string) => {
    const cryptoKey = await signingKey(key, alg, "sign")
    const data = new TextEncoder().encode(input)
    return new Uint8Array(await crypto.subtle.sign(algorithm(signParams(alg)), cryptoKey, raw(data)))
}

const verifyRaw = async (
    alg: string,
    input: string,
    signature: Uint8Array,
    key: CryptoKey | JWK | Uint8Array | string,
) => {
    if (!alg.startsWith("HS") && (key instanceof Uint8Array || (isJwk(key) && key.kty === "oct"))) {
        return false
    }
    const cryptoKey = await signingKey(key, alg, "verify")
    const data = new TextEncoder().encode(input)
    return crypto.subtle.verify(algorithm(signParams(alg)), cryptoKey, raw(signature), raw(data))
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

    async sign(key: CryptoKey | JWK | Uint8Array | string): Promise<string> {
        if (!this.#header) {
            throw new JWTInvalid("protected header is required")
        }
        const header = jsonPart(this.#header)
        const payload = jsonPart(this.#payload)
        const input = `${header}.${payload}`
        const signature = await signRaw(this.#header.alg, input, key)
        return `${input}.${bytesToBase64Url(signature)}`
    }
}

export const signToken = (
    payload: JWTPayload,
    header: JWTHeaderParameters,
    key: CryptoKey | JWK | Uint8Array | string,
) => {
    const jwt = new SignJWT(payload)
    jwt.setProtectedHeader(header)
    return jwt.sign(key)
}

export const jwtVerify = async (
    jwt: string | Uint8Array,
    key: CryptoKey | JWK | Uint8Array | string | GetKey,
    options?: JWTVerifyOptions,
) => {
    const token = typeof jwt === "string" ? jwt : new TextDecoder().decode(jwt)
    const decoded = decodeCompact(token)
    if (options?.algorithms && !options.algorithms.includes(decoded.header.alg)) {
        throw new JOSEAlgNotAllowed(`alg ${decoded.header.alg} is not allowed`)
    }
    const resolvedKey = typeof key === "function" ? await key(decoded.header, token) : key
    const signature = base64UrlToBytes(decoded.signature)
    let valid = false
    try {
        valid = await verifyRaw(
            decoded.header.alg,
            decoded.signingInput,
            signature,
            resolvedKey as CryptoKey | JWK | Uint8Array | string,
        )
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
