import { randomBytes, createHash } from "node:crypto";
import { pool } from "./db.js";
import { hashPassword, emailValide, motDePasseValide } from "./security.js";
import { envoyerEmail } from "./mail.js";

const empreinte = (texte) => createHash("sha256").update(texte).digest("hex");

const compteurs = new Map();
function autorise(cle, max, fenetreMs) {
  const maintenant = Date.now();
  const recents = (compteurs.get(cle) ?? []).filter((t) => maintenant - t < fenetreMs);
  if (recents.length >= max) {
    compteurs.set(cle, recents);
    return false;
  }
  recents.push(maintenant);
  compteurs.set(cle, recents);
  return true;
}

async function preparerEmailReset(email) {
  const { rows } = await pool.query(
    "SELECT id FROM users WHERE email = $1 AND status = 'ACTIVE'",
    [email]
  );
  if (rows.length === 0) return;

  const code = randomBytes(32).toString("base64url");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
      [rows[0].id]
    );
    await client.query(
      `INSERT INTO password_resets (user_id, code_hash, expires_at)
       VALUES ($1, $2, now() + interval '20 minutes')`,
      [rows[0].id, empreinte(code)]
    );
    await client.query("COMMIT");
  } catch (erreur) {
    await client.query("ROLLBACK").catch(() => {});
    throw erreur;
  } finally {
    client.release();
  }

  const statut = await envoyerEmail({
    to: email,
    subject: "Réinitialisation de votre mot de passe Support Ticket",
    text:
      "Un changement de mot de passe a été demandé pour votre compte.\n\n" +
      "Code valable 20 minutes, à usage unique :\n" +
      `${code}\n\n` +
      "Envoyez ce code dans token avec newPassword et confirmPassword à POST /auth/reset-password.\n" +
      "Si vous n'avez rien demandé, ignorez cet email : votre mot de passe reste inchangé. Ne partagez pas ce code.",
  });
  if (statut === "failed") {
    await pool.query("UPDATE password_resets SET used_at = now() WHERE code_hash = $1", [empreinte(code)]);
  }
}

export async function demanderReset(req, res) {
  const email = String(req.body?.email ?? "").trim().toLowerCase();
  if (!emailValide(email)) {
    return res.status(400).json({ error: "Adresse email invalide." });
  }
  if (!autorise(`ip:${req.ip}`, 20, 15 * 60 * 1000) || !autorise(`mail:${email}`, 3, 60 * 60 * 1000)) {
    return res.status(429).json({ error: "Trop de demandes. Réessayez plus tard." });
  }

  res.status(202).json({
    message: "Si un compte actif existe pour cette adresse, un e-mail a été envoyé.",
  });

  try {
    await preparerEmailReset(email);
  } catch (erreur) {
    console.error("Échec du traitement de la réinitialisation :", erreur.message);
  }
}

export async function reinitialiser(req, res) {
  if (!autorise(`reset:${req.ip}`, 20, 15 * 60 * 1000)) {
    return res.status(429).json({ error: "Trop de tentatives. Réessayez plus tard." });
  }
  const refus = () =>
    res.status(400).json({ error: "Code invalide, expiré ou déjà utilisé." });

  const token = String(req.body?.token ?? "");
  const nouveau = req.body?.newPassword;
  const confirmation = req.body?.confirmPassword;

  if (token.length < 20 || token.length > 100) return refus();
  if (nouveau !== confirmation) {
    return res.status(400).json({ error: "Les deux mots de passe sont différents." });
  }
  if (!motDePasseValide(nouveau)) {
    return res.status(400).json({ error: "Le mot de passe doit faire entre 15 et 128 caractères." });
  }

  const hash = await hashPassword(nouveau);
  const client = await pool.connect();
  let email;
  try {
    await client.query("BEGIN");
    const { rows } = await client.query(
      `SELECT r.id, r.user_id, u.email
       FROM password_resets r JOIN users u ON u.id = r.user_id
       WHERE r.code_hash = $1 AND r.used_at IS NULL
         AND r.expires_at > now() AND u.status = 'ACTIVE'
       FOR UPDATE OF r`,
      [empreinte(token)]
    );
    if (rows.length === 0) {
      await client.query("ROLLBACK");
      return refus();
    }
    const { user_id } = rows[0];
    email = rows[0].email;
    await client.query("UPDATE users SET password_hash = $1 WHERE id = $2", [hash, user_id]);
    await client.query("UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL", [user_id]);
    await client.query("UPDATE invitations SET used_at = now() WHERE user_id = $1 AND used_at IS NULL", [user_id]);
    await client.query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", [user_id]);
    await client.query("COMMIT");
  } catch (erreur) {
    await client.query("ROLLBACK").catch(() => {});
    throw erreur;
  } finally {
    client.release();
  }

  envoyerEmail({
    to: email,
    subject: "Votre mot de passe Support Ticket a été modifié",
    text: "Le mot de passe de votre compte vient d'être modifié. Si ce n'était pas vous, contactez un administrateur.",
  });
  res.json({ message: "Mot de passe modifié. Reconnectez-vous." });
}

