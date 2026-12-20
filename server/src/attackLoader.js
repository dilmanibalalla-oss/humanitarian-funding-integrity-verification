import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { config } from "./config.js";
import { sha256 } from "./crypto.js";
import { LEVELS, ATTACK_TYPES } from "./threatModel.js";

export function listAttackFiles() {
  if (!fs.existsSync(config.attacksDir)) return [];
  return fs.readdirSync(config.attacksDir).filter((f) => /\.(mjs|js)$/.test(f)).map((f) => {
    const full = path.join(config.attacksDir, f);
    return { file: f, sha256: sha256(fs.readFileSync(full)), bytes: fs.statSync(full).size };
  });
}

export async function loadAttackFile(file) {
  const safe = path.basename(file);
  const full = path.join(config.attacksDir, safe);
  if (!fs.existsSync(full)) throw new Error(`attack file not found: ${safe}`);
  const hash = sha256(fs.readFileSync(full));
  const mod = await import(pathToFileURL(full).href + `?v=${hash}`);
  const attacks = mod.attacks || [];
  for (const a of attacks) {
    if (!LEVELS.includes(a.level)) throw new Error(`${a.id}: unknown level ${a.level}`);
    if (!ATTACK_TYPES.includes(a.type)) throw new Error(`${a.id}: unknown type ${a.type}`);
    if (typeof a.run !== "function") throw new Error(`${a.id}: run must be a function`);
  }
  return { file: safe, sha256: hash, meta: mod.meta || { sealed: false }, attacks };
}
