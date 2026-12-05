type RuntimeScope = {
    process?: { versions?: { node?: string } }
    window?: unknown
    document?: unknown
    navigator?: { userAgent?: string }
}

export const isBrowserDocument = (scope: RuntimeScope = globalThis as RuntimeScope) =>
    scope.window !== undefined && scope.document !== undefined

export const isCloudflareWorker = (scope: RuntimeScope = globalThis as RuntimeScope) =>
    typeof scope.navigator?.userAgent === "string" && scope.navigator.userAgent.includes("Cloudflare-Workers")

/** Node and Bun keep KeyObjects. Browsers, documents, and Workers use WebCrypto. */
export const isNodeRuntime = (scope: RuntimeScope = globalThis as RuntimeScope) => {
    const node = scope.process?.versions?.node != null
    return node && !isBrowserDocument(scope) && !isCloudflareWorker(scope)
}
