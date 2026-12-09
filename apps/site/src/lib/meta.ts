import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync(new URL("../../../package.json", import.meta.url), "utf8")) as {
  version: string;
};

export const version = pkg.version;
export const tagline = "JOSE for Node.js, Bun, browsers, and Cloudflare Workers.";
export const repository = "https://github.com/dbrrt/nosecrypto";
