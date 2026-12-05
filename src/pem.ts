export const normalizePem = (pem: string) =>
    pem
        .trim()
        .split(/\r?\n/)
        .map((line) => line.trim())
        .join("\n")

const body = (pem: string) => normalizePem(pem).replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")

export const pemToDer = (pem: string) => {
    const binary = atob(body(pem))
    const bytes = new Uint8Array(binary.length)
    for (let index = 0; index < binary.length; index++) {
        bytes[index] = binary.charCodeAt(index)
    }
    return bytes
}

export const derToPem = (der: ArrayBuffer, label: string) => {
    const bytes = new Uint8Array(der)
    let binary = ""
    const chunk = 0x8000
    for (let offset = 0; offset < bytes.length; offset += chunk) {
        binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + chunk, bytes.length)))
    }
    const encoded = btoa(binary)
    const lines = encoded.match(/.{1,64}/g)?.join("\n") ?? encoded
    return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`
}
