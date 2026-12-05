import {
    createPrivateKey,
    createPublicKey,
    generateKeyPairSync,
    KeyObject,
    type webcrypto,
} from "node:crypto"
import { base64UrlToBuffer, bytesToBase64Url } from "./codec"
import { JWKInvalid, JOSENotSupported } from "./errors"

export interface JWK {
    kty: string
    kid?: string
    alg?: string
    use?: string
    crv?: string
    x?: string
    y?: string
    n?: string
    e?: string
    d?: string
    p?: string
    q?: string
    dp?: string
    dq?: string
    qi?: string
    k?: string
    [parameter: string]: unknown
}

export interface JWTHeaderParameters {
    alg: string
    kid?: string
    typ?: string
    crit?: string[]
    [parameter: string]: unknown
}

export interface GenerateKeyPairOptions {
    crv?: string
    modulusLength?: number
    extractable?: boolean
}

const jwkCache = new WeakMap<object, KeyObject | Uint8Array>()
const cryptoKeyCache = new WeakMap<object, KeyObject>()

const CURVE: Record<string, string> = {
    "P-256": "prime256v1",
    "P-384": "secp384r1",
    "P-521": "secp521r1",
    ES256: "prime256v1",
    ES384: "secp384r1",
    ES512: "secp521r1",
}

const material = (jwk: JWK): JWK => {
    const fields = [
        "kty",
        "crv",
        "x",
        "y",
        "n",
        "e",
        "d",
        "p",
        "q",
        "dp",
        "dq",
        "qi",
        "k",
    ] as const
    const copy: JWK = { kty: jwk.kty }
    for (const field of fields) {
        if (jwk[field] !== undefined) {
            copy[field] = jwk[field]
        }
    }
    return copy
}

export const isKeyObject = (key: unknown): key is KeyObject => key instanceof KeyObject

export const isJwk = (key: unknown): key is JWK => {
    if (isKeyObject(key) || key instanceof Uint8Array || typeof key !== "object" || key === null) {
        return false
    }
    return typeof (key as JWK).kty === "string"
}

const isCryptoKey = (key: unknown): key is webcrypto.CryptoKey => {
    return typeof CryptoKey !== "undefined" && key instanceof CryptoKey
}

export const importJwkSync = (jwk: JWK): KeyObject | Uint8Array => {
    const cached = jwkCache.get(jwk)
    if (cached) {
        return cached
    }
    let imported: KeyObject | Uint8Array
    if (jwk.kty === "oct") {
        if (typeof jwk.k !== "string") {
            throw new JWKInvalid("oct JWK is missing k")
        }
        imported = base64UrlToBuffer(jwk.k)
    } else if (jwk.d !== undefined || jwk.kty === "oct") {
        imported = createPrivateKey({ key: material(jwk), format: "jwk" })
    } else {
        imported = createPublicKey({ key: material(jwk), format: "jwk" })
    }
    jwkCache.set(jwk, imported)
    return imported
}

export const fromCryptoKey = (key: webcrypto.CryptoKey): KeyObject => {
    const cached = cryptoKeyCache.get(key)
    if (cached) {
        return cached
    }
    const imported = KeyObject.from(key)
    cryptoKeyCache.set(key, imported)
    return imported
}

export const importJWK = async (jwk: JWK, _alg?: string) => importJwkSync(jwk)

export const importPKCS8 = async (pem: string, _alg?: string) => createPrivateKey(pem)

export const importSPKI = async (pem: string, _alg?: string) => createPublicKey(pem)

export const exportJWK = async (key: KeyObject | webcrypto.CryptoKey): Promise<JWK> => {
    const object = isKeyObject(key) ? key : fromCryptoKey(key)
    if (object.type === "secret") {
        const raw = object.export()
        return { kty: "oct", k: bytesToBase64Url(raw) }
    }
    return object.export({ format: "jwk" }) as JWK
}

export const exportPKCS8 = async (key: KeyObject | webcrypto.CryptoKey) => {
    const object = isKeyObject(key) ? key : fromCryptoKey(key)
    return object.export({ type: "pkcs8", format: "pem" }).toString()
}

export const exportSPKI = async (key: KeyObject | webcrypto.CryptoKey) => {
    const object = isKeyObject(key) ? key : fromCryptoKey(key)
    return object.export({ type: "spki", format: "pem" }).toString()
}

const rsaPair = (modulusLength = 2048) =>
    generateKeyPairSync("rsa", { modulusLength })

export const generateKeyPair = async (alg: string, options: GenerateKeyPairOptions = {}) => {
    switch (alg) {
        case "RS256":
        case "RS384":
        case "RS512":
        case "PS256":
        case "PS384":
        case "PS512":
        case "RSA-OAEP":
        case "RSA-OAEP-256":
        case "RSA-OAEP-384":
        case "RSA-OAEP-512":
            return rsaPair(options.modulusLength)
        case "ES256":
        case "ES384":
        case "ES512":
            return generateKeyPairSync("ec", { namedCurve: CURVE[alg] })
        case "ECDH-ES":
        case "ECDH-ES+A128KW":
        case "ECDH-ES+A192KW":
        case "ECDH-ES+A256KW":
            return generateKeyPairSync("ec", { namedCurve: CURVE[options.crv ?? "P-256"] })
        case "EdDSA":
        case "Ed25519":
            return generateKeyPairSync("ed25519")
        default:
            throw new JOSENotSupported(`unsupported algorithm ${alg}`)
    }
}
