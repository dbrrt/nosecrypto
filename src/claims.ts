import { readJsonPart } from "./codec.js"
import { JWSInvalid, JWTClaimValidationFailed, JWTExpired, JWTInvalid, type JWTPayload } from "./errors.js"
import type { JWTHeaderParameters, JWTVerifyOptions } from "./types.js"

export const span = (input: number | string | Date): number => {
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
    if (!match?.[1] || !match[2]) {
        throw new JWTInvalid("invalid time")
    }
    const amount = Number(match[1])
    const unit = match[2]
    const scale = unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400
    return Math.floor(Date.now() / 1000) + amount * scale
}

export const toleranceSeconds = (value: number | string | undefined) => {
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
    if (!match?.[1] || !match[2]) {
        throw new JWTInvalid("invalid clockTolerance")
    }
    const amount = Number(match[1])
    const unit = match[2]
    return amount * (unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400)
}

export const checkClaims = (payload: JWTPayload, options: JWTVerifyOptions | undefined) => {
    const now = options?.currentDate
        ? Math.floor(options.currentDate.getTime() / 1000)
        : Math.floor(Date.now() / 1000)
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

export const decodeCompact = (token: string) => {
    const parts = token.split(".")
    if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
        throw new JWSInvalid("JWS Compact Serialization must have three parts")
    }
    let header: JWTHeaderParameters
    let payload: JWTPayload
    try {
        header = readJsonPart(parts[0] ?? "") as JWTHeaderParameters
        payload = readJsonPart(parts[1] ?? "") as JWTPayload
    } catch {
        throw new JWSInvalid("failed to parse JWS")
    }
    if (!header || typeof header !== "object" || typeof header.alg !== "string") {
        throw new JWSInvalid("JWS protected header is missing alg")
    }
    if (Array.isArray(header.crit)) {
        throw new JWSInvalid("critical extension is not supported")
    }
    return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, signature: parts[2] ?? "" }
}
