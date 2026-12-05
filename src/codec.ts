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

export const jsonPart = (value: unknown) => utf8ToBase64Url(JSON.stringify(value))

export const readJsonPart = (value: string): unknown => JSON.parse(base64UrlToUtf8(value))
