import { span } from "./claims.js"
import { isNodeRuntime } from "./detect.js"
import {
    JWEInvalid,
    JWTInvalid,
    type JWTPayload,
} from "./errors.js"
import { normalizePem } from "./pem.js"
import type {
    CompactJWEHeaderParameters,
    GenerateKeyPairOptions,
    GetKey,
    JWK,
    JWTHeaderParameters,
    JWTVerifyOptions,
} from "./types.js"
import * as web from "./web/index.js"

export {
    JOSEAlgNotAllowed,
    JOSEError,
    JOSENotSupported,
    JWEDecryptionFailed,
    JWEInvalid,
    JWKInvalid,
    JWSInvalid,
    JWSSignatureVerificationFailed,
    JWTClaimValidationFailed,
    JWTExpired,
    JWTInvalid,
    JWKSMultipleMatchingKeys,
    JWKSNoMatchingKey,
    errors,
} from "./errors.js"
export type { JWTPayload } from "./errors.js"
export type {
    CompactJWEHeaderParameters,
    GenerateKeyPairOptions,
    JWK,
    JWTHeaderParameters,
    JWTVerifyOptions,
} from "./types.js"

type Signer = {
    setProtectedHeader(header: JWTHeaderParameters): unknown
    sign(key: unknown): Promise<string>
}

type VerifyResult = { payload: JWTPayload; protectedHeader: JWTHeaderParameters }

type Encryptor = {
    setProtectedHeader(header: CompactJWEHeaderParameters): unknown
    encrypt(key: unknown): Promise<string>
}

type Backend = {
    SignJWT: new (payload?: JWTPayload) => Signer
    signToken: (payload: JWTPayload, header: JWTHeaderParameters, key: unknown) => Promise<string> | string
    jwtVerify: (
        jwt: string | Uint8Array,
        key: unknown,
        options?: JWTVerifyOptions,
    ) => Promise<VerifyResult> | VerifyResult
    importJWK: (jwk: JWK, alg?: string) => Promise<unknown>
    importPKCS8: (pem: string, alg: string) => Promise<unknown>
    importSPKI: (pem: string, alg: string) => Promise<unknown>
    exportJWK: (key: unknown) => Promise<JWK>
    exportPKCS8: (key: unknown) => Promise<string>
    exportSPKI: (key: unknown) => Promise<string>
    generateKeyPair: (
        alg: string,
        options?: GenerateKeyPairOptions,
    ) => Promise<{ publicKey: unknown; privateKey: unknown }>
    createLocalJWKSet: (
        jwks: { keys: JWK[] },
    ) => (protectedHeader: JWTHeaderParameters) => Promise<unknown> | unknown
    CompactEncrypt: new (plaintext: Uint8Array) => Encryptor
    compactDecrypt: (
        jwe: string,
        key: unknown,
    ) => Promise<{ plaintext: Uint8Array; protectedHeader: CompactJWEHeaderParameters }>
}

type Preference = "auto" | "node" | "web"

let preference: Preference = "auto"
let pending: Promise<Backend> | undefined
let ready: Backend | undefined

/** Selects the KeyObject path or WebCrypto. `auto` follows the runtime. */
export const useBackend = (next: Preference) => {
    preference = next
    pending = undefined
    ready = undefined
}

const load = () => {
    if (ready) {
        return Promise.resolve(ready)
    }
    if (!pending) {
        pending = select().then((api) => {
            ready = api
            return api
        })
    }
    return pending
}

const settled = <T>(value: T | Promise<T>): Promise<T> => {
    try {
        return Promise.resolve(value)
    } catch (error) {
        return Promise.reject(error)
    }
}

const select = async (): Promise<Backend> => {
    if (preference === "node" || (preference === "auto" && isNodeRuntime())) {
        return import("./node/index.js") as Promise<Backend>
    }
    return web as Backend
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

    sign(key: unknown): Promise<string> {
        if (!this.#header) {
            return Promise.reject(new JWTInvalid("protected header is required"))
        }
        const payload = this.#payload
        const header = this.#header
        const run = (api: Backend) => {
            try {
                return settled(api.signToken(payload, header, key))
            } catch (error) {
                return Promise.reject(error)
            }
        }
        if (ready) {
            return run(ready)
        }
        return load().then(run)
    }
}

export const jwtVerify = (
    jwt: string | Uint8Array,
    key: unknown | GetKey,
    options?: JWTVerifyOptions,
): Promise<VerifyResult> => {
    const run = (api: Backend) => {
        try {
            return settled(api.jwtVerify(jwt, key, options))
        } catch (error) {
            return Promise.reject(error)
        }
    }
    if (ready) {
        return run(ready)
    }
    return load().then(run)
}

export const importJWK = async (jwk: JWK, alg?: string) => (await load()).importJWK(jwk, alg)

export const importPKCS8 = async (pem: string, alg: string) =>
    (await load()).importPKCS8(normalizePem(pem), alg)

export const importSPKI = async (pem: string, alg: string) =>
    (await load()).importSPKI(normalizePem(pem), alg)

export const exportJWK = async (key: unknown) => (await load()).exportJWK(key)

export const exportPKCS8 = async (key: unknown) => (await load()).exportPKCS8(key)

export const exportSPKI = async (key: unknown) => (await load()).exportSPKI(key)

export const generateKeyPair = async (
    alg: string,
    options?: GenerateKeyPairOptions,
): Promise<{ publicKey: unknown; privateKey: unknown }> => (await load()).generateKeyPair(alg, options)

export const createLocalJWKSet = (jwks: { keys: JWK[] }) => {
    return async (protectedHeader: JWTHeaderParameters) =>
        (await load()).createLocalJWKSet(jwks)(protectedHeader)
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
        const { CompactEncrypt: Impl } = await load()
        const compact = new Impl(this.#plaintext)
        compact.setProtectedHeader(this.#header)
        return compact.encrypt(key)
    }
}

export const compactDecrypt = async (jwe: string, key: unknown) => (await load()).compactDecrypt(jwe, key)
