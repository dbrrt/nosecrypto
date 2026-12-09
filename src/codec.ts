const chunkSize = 0x8000

const bytesToBinary = (value: Uint8Array) => {
    let binary = ""
    for (let offset = 0; offset < value.length; offset += chunkSize) {
        const chunk = value.subarray(offset, Math.min(offset + chunkSize, value.length))
        binary += String.fromCharCode(...chunk)
    }
    return binary
}

export const bytesToBase64Url = (value: Uint8Array) =>
    btoa(bytesToBinary(value)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "")

export const base64UrlToBytes = (value: string) => {
    const base64 = value.replaceAll("-", "+").replaceAll("_", "/")
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=")
    const binary = atob(padded)
    const bytes = new Uint8Array(binary.length)
    for (let index = 0; index < binary.length; index++) {
        bytes[index] = binary.charCodeAt(index)
    }
    return bytes
}

export const utf8ToBase64Url = (value: string) => bytesToBase64Url(new TextEncoder().encode(value))

export const base64UrlToUtf8 = (value: string) => new TextDecoder().decode(base64UrlToBytes(value))

type Utf8Buffer = {
    from(text: string): { toString(encoding: "base64url"): string }
    from(text: string, encoding: "base64url"): { toString(encoding: "utf8"): string }
}

/** Node and Bun encode through Buffer. Browsers keep the pure path. */
const utf8Buffer = () => (globalThis as { Buffer?: Utf8Buffer }).Buffer

export const jsonPart = (value: unknown) => {
    const json = JSON.stringify(value)
    const buffer = utf8Buffer()
    if (buffer) {
        return buffer.from(json).toString("base64url")
    }
    return utf8ToBase64Url(json)
}

export const readJsonPart = (value: string): unknown => {
    const buffer = utf8Buffer()
    if (buffer) {
        return JSON.parse(buffer.from(value, "base64url").toString("utf8"))
    }
    return JSON.parse(base64UrlToUtf8(value))
}
