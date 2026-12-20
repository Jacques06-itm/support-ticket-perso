import { scrypt, randomBytes, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);

export async function hashPassword(motDePasse) {
  const sel = randomBytes(16);
  const hash = await scryptAsync(motDePasse, sel, 64);
  return `${sel.toString("hex")}:${hash.toString("hex")}`;
}

export async function verifyPassword(motDePasse, stocke) {
  const [selHex, hashHex] = stocke.split(":");
  const sel = Buffer.from(selHex, "hex");
  const attendu = Buffer.from(hashHex, "hex");
  const calcule = await scryptAsync(motDePasse, sel, attendu.length);
  return timingSafeEqual(attendu, calcule);
}

export function emailValide(email) {
  return typeof email === "string" && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

export function motDePasseValide(motDePasse) {
  return typeof motDePasse === "string" && motDePasse.length >= 15 && motDePasse.length <= 128;
}

