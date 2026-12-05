export const utf8ToBase64Url = (value: string) => Buffer.from(value).toString("base64url")

export const bytesToBase64Url = (value: Uint8Array) => Buffer.from(value).toString("base64url")

export const base64UrlToBuffer = (value: string) => Buffer.from(value, "base64url")

export const jsonPart = (value: unknown) => utf8ToBase64Url(JSON.stringify(value))

export const readJsonPart = (value: string): unknown => {
    const text = base64UrlToBuffer(value).toString("utf8")
    return JSON.parse(text)
}
