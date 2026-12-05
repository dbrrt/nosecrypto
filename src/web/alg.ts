import { JOSENotSupported } from "../errors.js"
import type { JWK } from "../types.js"

export interface KeyAlgorithm {
    name: string
    namedCurve?: string
    hash?: string
    saltLength?: number
}

export const hashOf = (alg: string) => {
    if (alg === "RSA-OAEP") {
        return "SHA-1"
    }
    if (alg.includes("512")) {
        return "SHA-512"
    }
    if (alg.includes("384")) {
        return "SHA-384"
    }
    return "SHA-256"
}

export const hashBytes = (alg: string) => {
    const hash = hashOf(alg)
    if (hash === "SHA-512") {
        return 64
    }
    if (hash === "SHA-384") {
        return 48
    }
    if (hash === "SHA-1") {
        return 20
    }
    return 32
}

export const curveOf = (alg: string, crv?: string) => {
    if (crv === "P-256" || crv === "P-384" || crv === "P-521") {
        return crv
    }
    if (alg === "ES384") {
        return "P-384"
    }
    if (alg === "ES512") {
        return "P-521"
    }
    return "P-256"
}

export const algOf = (jwk: JWK, alg?: string) => {
    if (typeof alg === "string" && alg.length > 0) {
        return alg
    }
    if (typeof jwk.alg === "string" && jwk.alg.length > 0) {
        return jwk.alg
    }
    if (jwk.kty === "OKP") {
        return "Ed25519"
    }
    if (jwk.kty === "EC") {
        if (jwk.use === "enc") {
            return "ECDH-ES"
        }
        return jwk.crv === "P-384" ? "ES384" : jwk.crv === "P-521" ? "ES512" : "ES256"
    }
    if (jwk.kty === "RSA") {
        return jwk.use === "enc" ? "RSA-OAEP-256" : "RS256"
    }
    throw new JOSENotSupported("unable to infer algorithm")
}

export const paramsFor = (alg: string, jwk?: JWK): KeyAlgorithm => {
    if (alg === "EdDSA" || alg === "Ed25519") {
        return { name: "Ed25519" }
    }
    if (alg.startsWith("ES")) {
        return { name: "ECDSA", namedCurve: curveOf(alg, jwk?.crv) }
    }
    if (alg.startsWith("ECDH")) {
        return { name: "ECDH", namedCurve: curveOf(alg, jwk?.crv) }
    }
    if (alg.startsWith("PS")) {
        return { name: "RSA-PSS", hash: hashOf(alg) }
    }
    if (alg.startsWith("RSA-OAEP")) {
        return { name: "RSA-OAEP", hash: hashOf(alg) }
    }
    if (alg.startsWith("RS")) {
        return { name: "RSASSA-PKCS1-v1_5", hash: hashOf(alg) }
    }
    throw new JOSENotSupported(`unsupported algorithm ${alg}`)
}

export const usagesFor = (alg: string, priv: boolean): KeyUsage[] => {
    if (alg.startsWith("RSA-OAEP")) {
        return priv ? ["decrypt"] : ["encrypt"]
    }
    if (alg.startsWith("ECDH")) {
        return priv ? ["deriveBits"] : []
    }
    return priv ? ["sign"] : ["verify"]
}

export const signParams = (alg: string): KeyAlgorithm => {
    if (alg === "EdDSA" || alg === "Ed25519") {
        return { name: "Ed25519" }
    }
    if (alg.startsWith("HS")) {
        return { name: "HMAC" }
    }
    if (alg.startsWith("RS")) {
        return { name: "RSASSA-PKCS1-v1_5" }
    }
    if (alg.startsWith("PS")) {
        return { name: "RSA-PSS", saltLength: hashBytes(alg) }
    }
    if (alg.startsWith("ES")) {
        return { name: "ECDSA", hash: hashOf(alg) }
    }
    throw new JOSENotSupported(`unsupported algorithm ${alg}`)
}
