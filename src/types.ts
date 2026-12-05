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

export interface JWTVerifyOptions {
    audience?: string | string[]
    issuer?: string | string[]
    subject?: string
    clockTolerance?: number | string
    algorithms?: string[]
    currentDate?: Date
}

export interface CompactJWEHeaderParameters {
    alg: string
    enc: string
    kid?: string
    epk?: JWK
    apu?: string
    apv?: string
    [parameter: string]: unknown
}

export type GetKey = (
    protectedHeader: JWTHeaderParameters,
    token: string,
) => Promise<unknown> | unknown
