import { base64UrlToBytes, bytesToBase64Url } from "../codec.js"
import { JOSENotSupported, JWKInvalid } from "../errors.js"
import { derToPem, normalizePem, pemToDer } from "../pem.js"
import type { GenerateKeyPairOptions, JWK } from "../types.js"
import { algOf, type KeyAlgorithm, paramsFor, usagesFor } from "./alg.js"
import { raw } from "./bytes.js"

const algorithm = (params: KeyAlgorithm) => params as Algorithm

export const isCryptoKey = (key: unknown): key is CryptoKey =>
    typeof CryptoKey !== "undefined" && key instanceof CryptoKey

export const isJwk = (key: unknown): key is JWK => {
    if (isCryptoKey(key) || key instanceof Uint8Array || typeof key !== "object" || key === null) {
        return false
    }
    return typeof (key as JWK).kty === "string"
}

const subtleJwk = (jwk: JWK, usages: KeyUsage[]) => {
    const copy: Record<string, unknown> = { kty: jwk.kty, ext: true, key_ops: usages }
    for (const field of ["crv", "x", "y", "n", "e", "d", "p", "q", "dp", "dq", "qi"] as const) {
        if (jwk[field] !== undefined) {
            copy[field] = jwk[field]
        }
    }
    return copy
}

const importCurve = async (
    format: "pkcs8" | "spki",
    der: Uint8Array,
    name: "ECDH" | "ECDSA",
    namedCurve: string,
    usages: KeyUsage[],
) => crypto.subtle.importKey(format, raw(der), algorithm({ name, namedCurve }), true, usages)

export const importJWK = async (jwk: JWK, alg?: string) => {
    if (jwk.kty === "oct") {
        if (typeof jwk.k !== "string") {
            throw new JWKInvalid("oct JWK is missing k")
        }
        return base64UrlToBytes(jwk.k)
    }
    const resolved = algOf(jwk, alg)
    const usages = usagesFor(resolved, jwk.d !== undefined)
    return crypto.subtle.importKey(
        "jwk",
        subtleJwk(jwk, usages) as JsonWebKey,
        algorithm(paramsFor(resolved, jwk)),
        true,
        usages,
    )
}

export const importPKCS8 = async (pem: string, alg: string) => {
    const usages = usagesFor(alg, true)
    const params = paramsFor(alg)
    const der = pemToDer(normalizePem(pem))
    if (params.name === "ECDH" || params.name === "ECDSA") {
        return importCurve("pkcs8", der, params.name, String(params.namedCurve), usages)
    }
    return crypto.subtle.importKey("pkcs8", raw(der), algorithm(params), true, usages)
}

export const importSPKI = async (pem: string, alg: string) => {
    const usages = usagesFor(alg, false)
    const params = paramsFor(alg)
    const der = pemToDer(normalizePem(pem))
    if (params.name === "ECDH" || params.name === "ECDSA") {
        return importCurve("spki", der, params.name, String(params.namedCurve), usages)
    }
    return crypto.subtle.importKey("spki", raw(der), algorithm(params), true, usages)
}

const asCryptoKey = (key: unknown): CryptoKey => {
    if (!isCryptoKey(key)) {
        throw new JWKInvalid("unsupported key")
    }
    return key
}

export const exportJWK = async (key: CryptoKey | Uint8Array): Promise<JWK> => {
    if (key instanceof Uint8Array) {
        return { kty: "oct", k: bytesToBase64Url(key) }
    }
    const exported = (await crypto.subtle.exportKey("jwk", asCryptoKey(key))) as JWK
    delete exported.ext
    delete exported.key_ops
    return exported
}

export const exportPKCS8 = async (key: CryptoKey) => {
    const der = await crypto.subtle.exportKey("pkcs8", asCryptoKey(key))
    return derToPem(der, "PRIVATE KEY")
}

export const exportSPKI = async (key: CryptoKey) => {
    const der = await crypto.subtle.exportKey("spki", asCryptoKey(key))
    return derToPem(der, "PUBLIC KEY")
}

const rsaParams = (alg: string) => {
    const params = paramsFor(alg)
    return {
        name: String(params.name),
        hash: "hash" in params ? params.hash : "SHA-256",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
    }
}

export const generateKeyPair = async (alg: string, options: GenerateKeyPairOptions = {}) => {
    const extractable = options.extractable !== false
    if (alg.startsWith("RS") || alg.startsWith("PS") || alg.startsWith("RSA-OAEP")) {
        const params = rsaParams(alg)
        params.modulusLength = options.modulusLength ?? 2048
        const usages: KeyUsage[] = alg.startsWith("RSA-OAEP") ? ["encrypt", "decrypt"] : ["sign", "verify"]
        return crypto.subtle.generateKey(params, extractable, usages)
    }
    if (alg === "ES256" || alg === "ES384" || alg === "ES512") {
        return crypto.subtle.generateKey(
            algorithm({ name: "ECDSA", namedCurve: paramsFor(alg).namedCurve ?? "P-256" }),
            extractable,
            ["sign", "verify"],
        )
    }
    if (alg === "ECDH-ES" || alg.startsWith("ECDH-ES+")) {
        const namedCurve = options.crv ?? "P-256"
        if (namedCurve !== "P-256" && namedCurve !== "P-384" && namedCurve !== "P-521") {
            throw new JOSENotSupported("unsupported ECDH curve")
        }
        return crypto.subtle.generateKey(algorithm({ name: "ECDH", namedCurve }), extractable, ["deriveBits"])
    }
    if (alg === "EdDSA" || alg === "Ed25519") {
        return crypto.subtle.generateKey({ name: "Ed25519" }, extractable, ["sign", "verify"])
    }
    throw new JOSENotSupported(`unsupported algorithm ${alg}`)
}
