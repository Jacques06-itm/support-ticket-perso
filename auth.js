import { Router } from "express";
import { SignJWT, jwtVerify } from "jose";
import { randomBytes, createHash } from "node:crypto";
import { pool } from "./db.js";
import { hashPassword, verifyPassword } from "./security.js";

const SECRET = new TextEncoder().encode(process.env.JWT_SECRET ?? "");
if (SECRET.length < 32) {
  throw new Error("JWT_SECRET manquant ou trop court dans .env.");
}

const ISSUER = "support-ticket-perso";
const AUDIENCE = "support-ticket-perso-api";
const FAUX_HASH = await hashPassword("mot-de-passe-factice-123");

const empreinte = (texte) => createHash("sha256").update(texte).digest("hex");
const nouveauSecret = () => randomBytes(32).toString("base64url");

async function signerAcces(userId, sessionId) {
  return new SignJWT({ sid: sessionId })
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(String(userId))
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt()
    .setExpirationTime("15m")
    .sign(SECRET);
}

async function ouvrirSession(userId) {
  const refresh = nouveauSecret();
  const { rows } = await pool.query(
    `INSERT INTO sessions (user_id, refresh_hash, expires_at)
     VALUES ($1, $2, now() + interval '7 days') RETURNING id`,
    [userId, empreinte(refresh)]
  );
  return { accessToken: await signerAcces(userId, rows[0].id), refreshToken: refresh };
}

export async function exiger(req, res, next) {
  const [type, token] = (req.headers.authorization ?? "").split(" ");
  if (type !== "Bearer" || !token) {
    return res.status(401).json({ error: "Authentification requise." });
  }
  let payload;
  try {
    ({ payload } = await jwtVerify(token, SECRET, {
      issuer: ISSUER,
      audience: AUDIENCE,
      algorithms: ["HS256"],
    }));
  } catch {
    return res.status(401).json({ error: "Token invalide ou expiré." });
  }
  const { rows } = await pool.query(
    `SELECT u.id, u.email, u.role
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.id = $1 AND s.user_id = $2
       AND s.revoked_at IS NULL AND s.expires_at > now()
       AND u.status = 'ACTIVE'`,
    [payload.sid, Number(payload.sub)]
  );
  if (rows.length === 0) {
    return res.status(401).json({ error: "Token invalide ou expiré." });
  }
  req.user = rows[0];
  next();
}

export const authRouter = Router();

authRouter.post("/login", async (req, res) => {
  const email = String(req.body?.email ?? "").trim().toLowerCase();
  const motDePasse = String(req.body?.password ?? "");
  const refus = () => res.status(401).json({ error: "Email ou mot de passe incorrect." });

  if (motDePasse.length < 1 || motDePasse.length > 128) return refus();

  const { rows } = await pool.query(
    "SELECT id, password_hash, status FROM users WHERE email = $1",
    [email]
  );
  const user = rows[0];
  const correct = await verifyPassword(motDePasse, user?.password_hash ?? FAUX_HASH);

  if (!user || !user.password_hash || user.status !== "ACTIVE" || !correct) {
    return refus();
  }
  res.json(await ouvrirSession(user.id));
});

authRouter.post("/refresh", async (req, res) => {
  const refresh = String(req.body?.refreshToken ?? "");
  const h = empreinte(refresh);
  const refus = () => res.status(401).json({ error: "Session invalide ou expirée." });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const { rows } = await client.query(
      `SELECT s.id, s.user_id, s.previous_hash, s.revoked_at, s.expires_at, u.status
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.refresh_hash = $1 OR s.previous_hash = $1
       FOR UPDATE OF s`,
      [h]
    );
    const s = rows[0];
    if (!s || s.revoked_at || s.expires_at < new Date() || s.status !== "ACTIVE") {
      await client.query("ROLLBACK");
      return refus();
    }
    if (s.previous_hash === h) {
      await client.query("UPDATE sessions SET revoked_at = now() WHERE id = $1", [s.id]);
      await client.query("COMMIT");
      return refus();
    }
    const nouveau = nouveauSecret();
    await client.query(
      "UPDATE sessions SET previous_hash = refresh_hash, refresh_hash = $1 WHERE id = $2",
      [empreinte(nouveau), s.id]
    );
    await client.query("COMMIT");
    res.json({ accessToken: await signerAcces(s.user_id, s.id), refreshToken: nouveau });
  } catch (erreur) {
    await client.query("ROLLBACK").catch(() => {});
    throw erreur;
  } finally {
    client.release();
  }
});

authRouter.post("/logout", async (req, res) => {
  const h = empreinte(String(req.body?.refreshToken ?? ""));
  await pool.query(
    `UPDATE sessions SET revoked_at = now()
     WHERE (refresh_hash = $1 OR previous_hash = $1) AND revoked_at IS NULL`,
    [h]
  );
  res.json({ message: "Session fermée." });
});

authRouter.get("/me", exiger, (req, res) => {
  res.json(req.user);
});

