const define = (name: string, code: string) => {
    return class JOSEError extends Error {
        static code = code
        code = code
        constructor(message?: string) {
            super(message ?? name)
            this.name = name
        }
    }
}

export class JOSEError extends Error {
    static code = "ERR_JOSE_GENERIC"
    code = "ERR_JOSE_GENERIC"
    constructor(message?: string) {
        super(message)
        this.name = "JOSEError"
    }
}

export class JWTExpired extends JOSEError {
    static override code = "ERR_JWT_EXPIRED"
    override code = "ERR_JWT_EXPIRED"
    claim = "exp"
    reason = "check_failed"
    payload: JWTPayload
    constructor(message: string, payload: JWTPayload, claim = "exp", reason = "check_failed") {
        super(message)
        this.name = "JWTExpired"
        this.payload = payload
        this.claim = claim
        this.reason = reason
    }
}

export class JWTClaimValidationFailed extends JOSEError {
    static override code = "ERR_JWT_CLAIM_VALIDATION_FAILED"
    override code = "ERR_JWT_CLAIM_VALIDATION_FAILED"
    claim: string
    reason: string
    payload: JWTPayload
    constructor(message: string, payload: JWTPayload, claim = "unspecified", reason = "check_failed") {
        super(message)
        this.name = "JWTClaimValidationFailed"
        this.payload = payload
        this.claim = claim
        this.reason = reason
    }
}

export class JOSEAlgNotAllowed extends define("JOSEAlgNotAllowed", "ERR_JOSE_ALG_NOT_ALLOWED") {}
export class JOSENotSupported extends define("JOSENotSupported", "ERR_JOSE_NOT_SUPPORTED") {}
export class JWSInvalid extends define("JWSInvalid", "ERR_JWS_INVALID") {}
export class JWSSignatureVerificationFailed extends define(
    "JWSSignatureVerificationFailed",
    "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
) {}
export class JWTInvalid extends define("JWTInvalid", "ERR_JWT_INVALID") {}
export class JWKInvalid extends define("JWKInvalid", "ERR_JWK_INVALID") {}
export class JWKSNoMatchingKey extends define("JWKSNoMatchingKey", "ERR_JWKS_NO_MATCHING_KEY") {}
export class JWKSMultipleMatchingKeys extends define(
    "JWKSMultipleMatchingKeys",
    "ERR_JWKS_MULTIPLE_MATCHING_KEYS",
) {}
export class JWEInvalid extends define("JWEInvalid", "ERR_JWE_INVALID") {}
export class JWEDecryptionFailed extends define("JWEDecryptionFailed", "ERR_JWE_DECRYPTION_FAILED") {}

export interface JWTPayload {
    iss?: string
    sub?: string
    aud?: string | string[]
    exp?: number
    nbf?: number
    iat?: number
    jti?: string
    [claim: string]: unknown
}

export const errors = {
    JOSEError,
    JWTExpired,
    JWTClaimValidationFailed,
    JOSEAlgNotAllowed,
    JOSENotSupported,
    JWSInvalid,
    JWSSignatureVerificationFailed,
    JWTInvalid,
    JWKInvalid,
    JWKSNoMatchingKey,
    JWKSMultipleMatchingKeys,
    JWEInvalid,
    JWEDecryptionFailed,
}
