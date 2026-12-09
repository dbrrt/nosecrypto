import { spawnSync } from "node:child_process"
import { mkdirSync, writeFileSync } from "node:fs"

const result = spawnSync("bun", ["test", "--coverage", "--coverage-reporter=text"], {
    encoding: "utf8",
})
const output = `${result.stdout ?? ""}${result.stderr ?? ""}`
process.stdout.write(result.stdout ?? "")
process.stderr.write(result.stderr ?? "")

if ((result.status ?? 1) !== 0) {
    process.exit(result.status ?? 1)
}

const plain = output.replace(/\u001b\[[0-9;]*m/g, "")
const match = plain.match(/All files\s+\|\s+([\d.]+)\s+\|\s+([\d.]+)/)
if (!match?.[1] || !match[2]) {
    process.stderr.write("coverage summary missing\n")
    process.exit(1)
}

const functions = Number(match[1])
const lines = Number(match[2])
const percent = Math.min(functions, lines)
const color = percent >= 100 ? "brightgreen" : percent >= 90 ? "yellow" : percent >= 75 ? "orange" : "red"
const badge = {
    schemaVersion: 1,
    label: "coverage",
    message: Number.isInteger(percent) ? `${percent}%` : `${percent.toFixed(2)}%`,
    color,
}

mkdirSync(".github", { recursive: true })
writeFileSync(".github/coverage.json", `${JSON.stringify(badge, null, 2)}\n`)
process.stdout.write(`coverage functions ${functions}% lines ${lines}%\n`)

if (functions !== 100 || lines !== 100) {
    process.exit(1)
}
