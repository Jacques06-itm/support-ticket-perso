import { Router } from "express";
import { randomBytes, createHash } from "node:crypto";
import { pool } from "./db.js";
import { hashPassword, emailValide, motDePasseValide } from "./security.js";
import { exiger } from "./auth.js";
import { envoyerEmail } from "./mail.js";

const ROLES = ["SUPER_ADMIN", "ADMIN", "AGENT", "USER"];
const empreinte = (texte) => createHash("sha256").update(texte).digest("hex");

function reserveA(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Permission insuffisante." });
    }
    next();
  };
}

function formaterUser(ligne) {
  return {
    id: ligne.id,
    email: ligne.email,
    role: ligne.role,
    status: ligne.status,
    createdAt: ligne.created_at,
  };
}

async function creerInvitation(client, userId) {
  await client.query(
    "UPDATE invitations SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
    [userId]
  );
  const code = randomBytes(32).toString("base64url");
  await client.query(
    `INSERT INTO invitations (user_id, code_hash, expires_at)
     VALUES ($1, $2, now() + interval '24 hours')`,
    [userId, empreinte(code)]
  );
  return code;
}

function envoyerInvitation(email, code) {
  return envoyerEmail({
    to: email,
    subject: "Votre invitation à Support Ticket",
    text:
      "Vous avez été invité à rejoindre Support Ticket.\n\n" +
      "Code d'invitation (valable 24 heures, usage unique) :\n" +
      `${code}\n\n` +
      "Pour accepter, envoyez ce code dans le champ token de POST /auth/accept-invitation, " +
      "avec password et confirmPassword (15 à 128 caractères).\n\n" +
      "Ne partagez pas ce code. Si vous n'attendiez pas cette invitation, ignorez ce message.",
  });
}

export const usersRouter = Router();
usersRouter.use(exiger);

usersRouter.post("/", reserveA("SUPER_ADMIN"), async (req, res) => {
  const email = String(req.body?.email ?? "").trim().toLowerCase();
  const role = req.body?.role;
  if (!emailValide(email)) {
    return res.status(400).json({ error: "Adresse email invalide." });
  }
  if (!ROLES.includes(role)) {
    return res.status(400).json({ error: "Rôle invalide." });
  }

  let user;
  let code;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const resultat = await client.query(
      `INSERT INTO users (email, role, status) VALUES ($1, $2, 'INVITED')
       RETURNING id, email, role, status, created_at`,
      [email, role]
    );
    user = resultat.rows[0];
    code = await creerInvitation(client, user.id);
    await client.query("COMMIT");
  } catch (erreur) {
    await client.query("ROLLBACK").catch(() => {});
    if (erreur.code === "23505") {
      return res.status(409).json({ error: "Cet email est déjà utilisé." });
    }
    throw erreur;
  } finally {
    client.release();
  }

  const statut = await envoyerInvitation(email, code);
  res.status(201).json({ user: formaterUser(user), invitation: { status: statut } });
});

usersRouter.get("/", reserveA("SUPER_ADMIN", "ADMIN"), async (req, res) => {
  const { rows } = await pool.query(
    "SELECT id, email, role, status, created_at FROM users ORDER BY id"
  );
  res.json(rows.map(formaterUser));
});

usersRouter.post("/:id/invitation", reserveA("SUPER_ADMIN"), async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    return res.status(400).json({ error: "Identifiant invalide." });
  }
  const { rows } = await pool.query("SELECT id, email, status FROM users WHERE id = $1", [id]);
  if (rows.length === 0) {
    return res.status(404).json({ error: "Compte introuvable." });
  }
  if (rows[0].status !== "INVITED") {
    return res.status(409).json({ error: "Seuls les comptes invités peuvent recevoir une invitation." });
  }
  const code = await creerInvitation(pool, id);
  const statut = await envoyerInvitation(rows[0].email, code);
  res.json({ invitation: { status: statut } });
});

usersRouter.patch("/:id/status", reserveA("SUPER_ADMIN"), async (req, res) => {
  const id = Number(req.params.id);
  const cible = req.body?.status;
  if (!Number.isInteger(id)) {
    return res.status(400).json({ error: "Identifiant invalide." });
  }
  if (!["ACTIVE", "DISABLED"].includes(cible)) {
    return res.status(400).json({ error: "Statut invalide (ACTIVE ou DISABLED)." });
  }

  const client = await pool.connect();
  const refuser = async (code, message) => {
    await client.query("ROLLBACK");
    return res.status(code).json({ error: message });
  };
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(1001)");
    const { rows } = await client.query(
      `SELECT id, role, status, password_hash IS NOT NULL AS a_mot_de_passe
       FROM users WHERE id = $1 FOR UPDATE`,
      [id]
    );
    const u = rows[0];
    if (!u) return await refuser(404, "Compte introuvable.");

    let nouveau;
    if (cible === "DISABLED") {
      if (u.status === "DISABLED") return await refuser(409, "Compte déjà désactivé.");
      if (u.role === "SUPER_ADMIN" && u.status === "ACTIVE") {
        const autres = await client.query(
          "SELECT 1 FROM users WHERE role = 'SUPER_ADMIN' AND status = 'ACTIVE' AND id <> $1 LIMIT 1",
          [id]
        );
        if (autres.rowCount === 0) {
          return await refuser(409, "Impossible de désactiver le dernier Super Admin actif.");
        }
      }
      nouveau = "DISABLED";
      await client.query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", [id]);
      await client.query("UPDATE invitations SET used_at = now() WHERE user_id = $1 AND used_at IS NULL", [id]);
      await client.query("UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL", [id]);
    } else {
      if (u.status !== "DISABLED") {
        return await refuser(409, "Seul un compte désactivé peut être réactivé.");
      }
      nouveau = u.a_mot_de_passe ? "ACTIVE" : "INVITED";
    }

    const maj = await client.query(
      "UPDATE users SET status = $1 WHERE id = $2 RETURNING id, email, role, status, created_at",
      [nouveau, id]
    );
    await client.query("COMMIT");
    res.json({ user: formaterUser(maj.rows[0]) });
  } catch (erreur) {
    await client.query("ROLLBACK").catch(() => {});
    throw erreur;
  } finally {
    client.release();
  }
});usersRouter.patch("/:id/status", reserveA("SUPER_ADMIN"), async (req, res) => {
  const id = Number(req.params.id);
  const cible = req.body?.status;
  if (!Number.isInteger(id)) {
    return res.status(400).json({ error: "Identifiant invalide." });
  }
  if (!["ACTIVE", "DISABLED"].includes(cible)) {
    return res.status(400).json({ error: "Statut invalide (ACTIVE ou DISABLED)." });
  }

  const client = await pool.connect();
  const refuser = async (code, message) => {
    await client.query("ROLLBACK");
    return res.status(code).json({ error: message });
  };
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(1001)");
    const { rows } = await client.query(
      `SELECT id, role, status, password_hash IS NOT NULL AS a_mot_de_passe
       FROM users WHERE id = $1 FOR UPDATE`,
      [id]
    );
    const u = rows[0];
    if (!u) return await refuser(404, "Compte introuvable.");

    let nouveau;
    if (cible === "DISABLED") {
      if (u.status === "DISABLED") return await refuser(409, "Compte déjà désactivé.");
      if (u.role === "SUPER_ADMIN" && u.status === "ACTIVE") {
        const autres = await client.query(
          "SELECT 1 FROM users WHERE role = 'SUPER_ADMIN' AND status = 'ACTIVE' AND id <> $1 LIMIT 1",
          [id]
        );
        if (autres.rowCount === 0) {
          return await refuser(409, "Impossible de désactiver le dernier Super Admin actif.");
        }
      }
      nouveau = "DISABLED";
      await client.query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", [id]);
      await client.query("UPDATE invitations SET used_at = now() WHERE user_id = $1 AND used_at IS NULL", [id]);
      await client.query("UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL", [id]);
    } else {
      if (u.status !== "DISABLED") {
        return await refuser(409, "Seul un compte désactivé peut être réactivé.");
      }
      nouveau = u.a_mot_de_passe ? "ACTIVE" : "INVITED";
    }

    const maj = await client.query(
      "UPDATE users SET status = $1 WHERE id = $2 RETURNING id, email, role, status, created_at",
      [nouveau, id]
    );
    await client.query("COMMIT");
    res.json({ user: formaterUser(maj.rows[0]) });
  } catch (erreur) {
    await client.query("ROLLBACK").catch(() => {});
    throw erreur;
  } finally {
    client.release();
  }
});


export async function accepterInvitation(req, res) {
  const refus = () =>
    res.status(400).json({ error: "Invitation invalide, expirée ou déjà utilisée." });

  const token = String(req.body?.token ?? "");
  const password = req.body?.password;
  const confirmation = req.body?.confirmPassword;

  if (token.length < 20 || token.length > 100) return refus();
  if (password !== confirmation) {
    return res.status(400).json({ error: "Les deux mots de passe sont différents." });
  }
  if (!motDePasseValide(password)) {
    return res.status(400).json({ error: "Le mot de passe doit faire entre 15 et 128 caractères." });
  }

  const h = empreinte(token);
  const condition = `i.code_hash = $1 AND i.used_at IS NULL
                     AND i.expires_at > now() AND u.status = 'INVITED'`;

  const avant = await pool.query(
    `SELECT 1 FROM invitations i JOIN users u ON u.id = i.user_id WHERE ${condition}`,
    [h]
  );
  if (avant.rowCount === 0) return refus();

  const hash = await hashPassword(password);

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const { rows } = await client.query(
      `SELECT i.id, i.user_id FROM invitations i JOIN users u ON u.id = i.user_id
       WHERE ${condition} FOR UPDATE OF i`,
      [h]
    );
    if (rows.length === 0) {
      await client.query("ROLLBACK");
      return refus();
    }
    await client.query(
      "UPDATE users SET password_hash = $1, status = 'ACTIVE' WHERE id = $2",
      [hash, rows[0].user_id]
    );
    await client.query("UPDATE invitations SET used_at = now() WHERE id = $1", [rows[0].id]);
    await client.query("COMMIT");
  } catch (erreur) {
    await client.query("ROLLBACK").catch(() => {});
    throw erreur;
  } finally {
    client.release();
  }
  res.json({ message: "Compte activé. Vous pouvez vous connecter." });
}

