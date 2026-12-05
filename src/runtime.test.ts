import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { expect, it } from "bun:test"
import { isBrowserDocument, isCloudflareWorker, isNodeRuntime } from "./detect.js"

it("selects node only outside browsers and workers", () => {
    expect(isNodeRuntime({ process: { versions: { node: "24" } } })).toBe(true)
    expect(isNodeRuntime({})).toBe(false)
    expect(isBrowserDocument({ window: {}, document: {} })).toBe(true)
    expect(isNodeRuntime({ process: { versions: { node: "24" } }, window: {}, document: {} })).toBe(false)
    expect(isCloudflareWorker({ navigator: { userAgent: "Cloudflare-Workers" } })).toBe(true)
    expect(isCloudflareWorker({ navigator: { userAgent: "Node.js/24" } })).toBe(false)
    expect(
        isNodeRuntime({
            process: { versions: { node: "24" } },
            navigator: { userAgent: "Cloudflare-Workers" },
        }),
    ).toBe(false)
})

it("uses webcrypto from the default entry when node is hidden", () => {
    const result = spawnSync(
        "bun",
        [
            "-e",
            `
            delete process.versions.node
            const { generateKeyPair, SignJWT, jwtVerify, CompactEncrypt, compactDecrypt } = await import("./src/index.ts")
            const secret = new TextEncoder().encode("shared-secret")
            const token = await new SignJWT({ sub: "ada" }).setProtectedHeader({ alg: "HS256" }).sign(secret)
            if ((await jwtVerify(token, secret)).payload.sub !== "ada") throw new Error("hs256")
            const keys = await generateKeyPair("ES256")
            if (keys.privateKey.constructor.name !== "CryptoKey") throw new Error(keys.privateKey.constructor.name)
            const es = await new SignJWT({ sub: "ada" }).setProtectedHeader({ alg: "ES256" }).sign(keys.privateKey)
            if ((await jwtVerify(es, keys.publicKey)).payload.sub !== "ada") throw new Error("es256")
            const key = crypto.getRandomValues(new Uint8Array(32))
            const jwe = await new CompactEncrypt(new TextEncoder().encode("hi")).setProtectedHeader({ alg: "dir", enc: "A256GCM" }).encrypt(key)
            if (new TextDecoder().decode((await compactDecrypt(jwe, key)).plaintext) !== "hi") throw new Error("jwe")
            console.log("web auto ok")
            `,
        ],
        { encoding: "utf8" },
    )
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0)
    expect(result.stdout).toContain("web auto ok")
})

it("does not load node:crypto from the browser build or the web path of the package", () => {
    const dir = mkdtempSync(join(tmpdir(), "nosecrypto-web-"))
    const hookPath = join(dir, "hook.mjs")
    const browserOut = join(dir, "browser.mjs")
    const probePath = join(dir, "probe.mjs")
    writeFileSync(
        hookPath,
        `
        export async function resolve(specifier, context, nextResolve) {
            if (specifier === "node:crypto" || specifier === "crypto") {
                throw new Error(specifier + " loaded from " + (context.parentURL ?? "unknown"))
            }
            return nextResolve(specifier, context)
        }
        `,
    )
    const build = spawnSync(
        "bun",
        ["build", "src/browser.ts", "--target", "browser", "--outfile", browserOut, "--format", "esm"],
        { encoding: "utf8" },
    )
    expect(build.status, build.stderr).toBe(0)
    const bundle = readFileSync(browserOut, "utf8")
    expect(bundle.includes("node:crypto")).toBe(false)

    writeFileSync(
        probePath,
        `
        delete process.versions.node
        const { generateKeyPair, SignJWT, jwtVerify } = await import(${JSON.stringify(browserOut)})
        const keys = await generateKeyPair("ES256")
        const token = await new SignJWT({ sub: "browser" }).setProtectedHeader({ alg: "ES256" }).sign(keys.privateKey)
        const verified = await jwtVerify(token, keys.publicKey)
        if (verified.payload.sub !== "browser") throw new Error("browser bundle")
        console.log("browser bundle ok")
        `,
    )
    const browserRun = spawnSync("node", ["--import", hookPath, probePath], { encoding: "utf8" })
    expect(browserRun.status, `${browserRun.stdout}\n${browserRun.stderr}`).toBe(0)

    const compiled = spawnSync("bun", ["run", "build"], { encoding: "utf8" })
    expect(compiled.status, compiled.stderr).toBe(0)
    const packageProbe = join(dir, "package.mjs")
    writeFileSync(
        packageProbe,
        `
        delete process.versions.node
        const { generateKeyPair, SignJWT, jwtVerify } = await import(${JSON.stringify(join(process.cwd(), "dist/index.js"))})
        const keys = await generateKeyPair("Ed25519")
        if (keys.privateKey.constructor.name !== "CryptoKey") throw new Error(keys.privateKey.constructor.name)
        const token = await new SignJWT({ sub: "dist" }).setProtectedHeader({ alg: "Ed25519" }).sign(keys.privateKey)
        if ((await jwtVerify(token, keys.publicKey)).payload.sub !== "dist") throw new Error("dist")
        console.log("dist web ok")
        `,
    )
    const packageRun = spawnSync("node", ["--import", hookPath, packageProbe], { encoding: "utf8" })
    rmSync(dir, { recursive: true, force: true })
    expect(packageRun.status, `${packageRun.stdout}\n${packageRun.stderr}`).toBe(0)
    expect(packageRun.stdout).toContain("dist web ok")
})
