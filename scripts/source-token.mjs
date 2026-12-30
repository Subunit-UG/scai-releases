#!/usr/bin/env node
// Hands a short-lived read token from the job that may issue it to the job that checks out and runs private code.
// The issuing job seals the token with the public key in config/; only the environment source-use holds the private key.
// Repository, run and attempt are authenticated, so a sealed token opens only where it was meant to be used.
//   source-token.mjs seal <repository>   token in SOURCE_READ_TOKEN                          → sealed token on stdout
//   source-token.mjs open <repository>   SOURCE_SEALED_TOKEN, SOURCE_HANDOVER_KEY (PEM)      → token on stdout
import { constants, createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, privateDecrypt, publicEncrypt, randomBytes } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const TOKEN = /^ghs_[A-Za-z0-9._-]{16,1020}$/;
const oaep = (key) => ({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" });

function strong(key) {
  if (key.asymmetricKeyType !== "rsa" || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 3072) throw new Error("handover key must be RSA with at least 3072 bits");
  return key;
}

function binding(repository, env) {
  const run = env.GITHUB_RUN_ID ?? "", attempt = env.GITHUB_RUN_ATTEMPT ?? "";
  if (!/^[a-z0-9-]+$/.test(repository ?? "") || !/^\d+$/.test(run) || !/^\d+$/.test(attempt)) throw new Error("repository, run and attempt are required");
  return Buffer.from(`source-token-v1\n${repository}\n${run}\n${attempt}`);
}

export function seal(token, repository, env, publicKeyPem) {
  if (!TOKEN.test(token ?? "")) throw new Error("read token has an unexpected form");
  const key = randomBytes(32), iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv).setAAD(binding(repository, env));
  const text = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return ["v1", publicEncrypt(oaep(strong(createPublicKey(publicKeyPem))), key), iv, cipher.getAuthTag(), text]
    .map((part) => (typeof part === "string" ? part : part.toString("base64url"))).join(".");
}

export function open(sealed, repository, env, privateKeyPem) {
  const parts = (sealed ?? "").split(".");
  if (parts.length !== 5 || parts[0] !== "v1") throw new Error("sealed token has an unexpected form");
  const [wrapped, iv, tag, text] = parts.slice(1).map((part) => Buffer.from(part, "base64url"));
  if (iv.length !== 12 || tag.length !== 16) throw new Error("sealed token has an unexpected form");
  const decipher = createDecipheriv("aes-256-gcm", privateDecrypt(oaep(strong(createPrivateKey(privateKeyPem))), wrapped), iv, { authTagLength: 16 })
    .setAAD(binding(repository, env)).setAuthTag(tag);
  const token = Buffer.concat([decipher.update(text), decipher.final()]).toString("utf8");
  if (!TOKEN.test(token)) throw new Error("read token has an unexpected form");
  return token;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(process.argv[1])) {
  const [mode, repository, ...rest] = process.argv.slice(2);
  const env = process.env;
  try {
    if (rest.length || !["seal", "open"].includes(mode)) throw new Error("usage: source-token.mjs seal|open <repository>");
    const publicKey = () => Buffer.from(readFileSync(new URL("../config/source-handover-public-key.b64", import.meta.url), "utf8").trim(), "base64");
    process.stdout.write(mode === "seal" ? seal(env.SOURCE_READ_TOKEN, repository, env, publicKey()) : open(env.SOURCE_SEALED_TOKEN, repository, env, env.SOURCE_HANDOVER_KEY ?? ""));
  } catch (error) {
    // Only our own wording: library errors could describe the input.
    const known = /^(?:usage|repository|read token|sealed token|handover key)/.test(error.message);
    console.error(`::error title=Read token handover failed::${known ? error.message : "The sealed read token does not belong to this repository, run and attempt. Start a new run instead of repeating single jobs."}`);
    process.exit(65);
  }
}
