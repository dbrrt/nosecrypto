import { JWKSMultipleMatchingKeys, JWKSNoMatchingKey } from "../errors.js"
import type { JWK, JWTHeaderParameters } from "../types.js"
import { importJWK } from "./keys.js"

export const createLocalJWKSet = (jwks: { keys: JWK[] }) => {
    return async (protectedHeader: JWTHeaderParameters) => {
        const candidates = jwks.keys.filter((key) => {
            if (protectedHeader.kid !== undefined && key.kid !== protectedHeader.kid) {
                return false
            }
            if (key.alg !== undefined && key.alg !== protectedHeader.alg) {
                return false
            }
            return true
        })
        if (candidates.length === 0) {
            throw new JWKSNoMatchingKey("no applicable key found")
        }
        if (protectedHeader.kid === undefined && candidates.length > 1) {
            throw new JWKSMultipleMatchingKeys("multiple matching keys")
        }
        return importJWK(candidates[0] as JWK, protectedHeader.alg)
    }
}
