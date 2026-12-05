/**
 * WebCrypto entry. Package exports send browsers and Workers here so a bundler
 * never sees the Node implementation.
 */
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
export { CompactEncrypt, compactDecrypt } from "./web/jwe.js"
export type { CompactJWEHeaderParameters } from "./web/jwe.js"
export { createLocalJWKSet } from "./web/jwks.js"
export { SignJWT, jwtVerify } from "./web/jwt.js"
export type { JWTVerifyOptions } from "./web/jwt.js"
export {
    exportJWK,
    exportPKCS8,
    exportSPKI,
    generateKeyPair,
    importJWK,
    importPKCS8,
    importSPKI,
} from "./web/keys.js"
export type { GenerateKeyPairOptions, JWK, JWTHeaderParameters } from "./types.js"
