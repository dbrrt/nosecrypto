import { generateKeyPair as joseGenerate, jwtVerify as joseVerify, SignJWT as JoseSign } from "jose"
import { generateKeyPair, jwtVerify, SignJWT } from "../src/index.js"

const budgetMs = Number(process.argv[2] ?? 400)
const secret = new TextEncoder().encode("benchmark-shared-secret-value")
const payload = {
    sub: "user-123",
    iss: "https://issuer.example",
    aud: "web-app",
    exp: Math.floor(Date.now() / 1000) + 3600,
}

type Task = () => Promise<unknown> | unknown

const measure = async (task: Task) => {
    for (let i = 0; i < 40; i++) {
        await task()
    }
    let count = 0
    const start = performance.now()
    do {
        await task()
        count++
    } while (performance.now() - start < budgetMs)
    return (count / (performance.now() - start)) * 1000
}

const format = (ops: number) => {
    const ms = 1000 / ops
    return `${Math.round(ops).toLocaleString("en-US").padStart(10)} ops/sec  ${ms.toFixed(4)} ms`
}

const row = async (operation: string, ours: Task, theirs: Task) => {
    const ourOps = await measure(ours)
    const joseOps = await measure(theirs)
    console.log(`\n${operation}`)
    console.log(`nosecrypto  ${format(ourOps)}  ${(ourOps / joseOps).toFixed(2)}× jose`)
    console.log(`jose        ${format(joseOps)}`)
}

console.log(`Bun ${process.versions.bun ?? ""} ${process.platform} ${process.arch}, ${budgetMs} ms window`)

const oursHs = () => new SignJWT(payload).setProtectedHeader({ alg: "HS256", typ: "JWT" }).sign(secret)
const joseHs = () => new JoseSign(payload).setProtectedHeader({ alg: "HS256", typ: "JWT" }).sign(secret)
const ourHsToken = await oursHs()
const joseHsToken = await joseHs()
await row("HS256 sign", oursHs, joseHs)
await row(
    "HS256 verify",
    () => jwtVerify(ourHsToken, secret),
    () => joseVerify(joseHsToken, secret),
)

for (const alg of ["RS256", "ES256"] as const) {
    const ours = await generateKeyPair(alg)
    const jose = await joseGenerate(alg, { extractable: true })
    const ourSign = () => new SignJWT(payload).setProtectedHeader({ alg, typ: "JWT" }).sign(ours.privateKey)
    const joseSign = () => new JoseSign(payload).setProtectedHeader({ alg, typ: "JWT" }).sign(jose.privateKey)
    const ourToken = await ourSign()
    const joseToken = await joseSign()
    await row(`${alg} sign`, ourSign, joseSign)
    await row(
        `${alg} verify`,
        () => jwtVerify(ourToken, ours.publicKey),
        () => joseVerify(joseToken, jose.publicKey),
    )
}
