/** A copy whose buffer is a plain ArrayBuffer, which WebCrypto accepts. */
export const raw = (value: Uint8Array): BufferSource => {
    const copy = new Uint8Array(new ArrayBuffer(value.byteLength))
    copy.set(value)
    return copy
}

export const concat = (...parts: Uint8Array[]) => {
    const length = parts.reduce((sum, part) => sum + part.length, 0)
    const out = new Uint8Array(length)
    let offset = 0
    for (const part of parts) {
        out.set(part, offset)
        offset += part.length
    }
    return out
}

export const u32 = (value: number) => {
    const out = new Uint8Array(4)
    new DataView(out.buffer).setUint32(0, value)
    return out
}

export const u64 = (value: bigint) => {
    const out = new Uint8Array(8)
    new DataView(out.buffer).setBigUint64(0, value)
    return out
}

export const equal = (left: Uint8Array, right: Uint8Array) => {
    if (left.length !== right.length) {
        return false
    }
    let diff = 0
    for (let index = 0; index < left.length; index++) {
        diff |= (left[index] ?? 0) ^ (right[index] ?? 0)
    }
    return diff === 0
}

export const random = (length: number) => crypto.getRandomValues(new Uint8Array(length))
