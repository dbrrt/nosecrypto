import { createRequire } from "node:module"
import { createSigner, createVerifier } from "fast-jwt"
import { generateKeyPair as joseGenerate, jwtVerify as joseVerify, SignJWT as JoseSign } from "jose"
import { exportPKCS8, exportSPKI, generateKeyPair, jwtVerify, SignJWT } from "../src/index.js"

const require = createRequire(import.meta.url)
const nodeJwt = require("jsonwebtoken") as {
    sign: (
        payload: Record<string, unknown>,
        key: string,
        options: { algorithm: string; noTimestamp: boolean },
    ) => string
    verify: (token: string, key: string, options: { algorithms: string[] }) => unknown
}

const budgetMs = Number(process.argv[2] ?? 400)
const secretText = "benchmark-shared-secret-value"
const secret = new TextEncoder().encode(secretText)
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

const row = async (operation: string, tasks: { name: string; task: Task }[]) => {
    const measured = []
    for (const entry of tasks) {
        measured.push({ name: entry.name, ops: await measure(entry.task) })
    }
    const ours = measured[0]?.ops ?? 1
    console.log(`\n${operation}`)
    for (const entry of measured) {
        const versus = entry.name === "nosecrypto" ? "" : `  nosecrypto ${(ours / entry.ops).toFixed(2)}×`
        console.log(`${entry.name.padEnd(12)} ${format(entry.ops)}${versus}`)
    }
}

console.log(`Bun ${process.versions.bun ?? ""} ${process.platform} ${process.arch}, ${budgetMs} ms window`)

const oursHs = () => new SignJWT(payload).setProtectedHeader({ alg: "HS256", typ: "JWT" }).sign(secret)
const joseHs = () => new JoseSign(payload).setProtectedHeader({ alg: "HS256", typ: "JWT" }).sign(secret)
const nodeHs = () => nodeJwt.sign(payload, secretText, { algorithm: "HS256", noTimestamp: true })
const fastHs = createSigner({ key: Buffer.from(secret), algorithm: "HS256", noTimestamp: true })
const ourHsToken = await oursHs()
const joseHsToken = await joseHs()
const nodeHsToken = nodeHs()
const fastHsToken = fastHs(payload)
const fastHsVerify = createVerifier({ key: Buffer.from(secret), algorithms: ["HS256"] })
await row("HS256 sign", [
    { name: "nosecrypto", task: oursHs },
    { name: "jose", task: joseHs },
    { name: "jsonwebtoken", task: nodeHs },
    { name: "fast-jwt", task: () => fastHs(payload) },
])
await row("HS256 verify", [
    { name: "nosecrypto", task: () => jwtVerify(ourHsToken, secret) },
    { name: "jose", task: () => joseVerify(joseHsToken, secret) },
    { name: "jsonwebtoken", task: () => nodeJwt.verify(nodeHsToken, secretText, { algorithms: ["HS256"] }) },
    { name: "fast-jwt", task: () => fastHsVerify(fastHsToken) },
])

for (const alg of ["RS256", "ES256"] as const) {
    const ours = await generateKeyPair(alg)
    const jose = await joseGenerate(alg, { extractable: true })
    const privatePem = await exportPKCS8(ours.privateKey)
    const publicPem = await exportSPKI(ours.publicKey)
    const ourSign = () => new SignJWT(payload).setProtectedHeader({ alg, typ: "JWT" }).sign(ours.privateKey)
    const joseSign = () => new JoseSign(payload).setProtectedHeader({ alg, typ: "JWT" }).sign(jose.privateKey)
    const nodeSign = () => nodeJwt.sign(payload, privatePem, { algorithm: alg, noTimestamp: true })
    const fastSign = createSigner({ key: privatePem, algorithm: alg, noTimestamp: true })
    const ourToken = await ourSign()
    const joseToken = await joseSign()
    const nodeToken = nodeSign()
    const fastToken = fastSign(payload)
    const fastVerify = createVerifier({ key: publicPem, algorithms: [alg] })
    await row(`${alg} sign`, [
        { name: "nosecrypto", task: ourSign },
        { name: "jose", task: joseSign },
        { name: "jsonwebtoken", task: nodeSign },
        { name: "fast-jwt", task: () => fastSign(payload) },
    ])
    await row(`${alg} verify`, [
        { name: "nosecrypto", task: () => jwtVerify(ourToken, ours.publicKey) },
        { name: "jose", task: () => joseVerify(joseToken, jose.publicKey) },
        { name: "jsonwebtoken", task: () => nodeJwt.verify(nodeToken, publicPem, { algorithms: [alg] }) },
        { name: "fast-jwt", task: () => fastVerify(fastToken) },
    ])
}
