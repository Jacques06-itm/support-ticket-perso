import express from "express";
import { pool, initDb } from "./db.js";
import { authRouter, exiger } from "./auth.js";
import { usersRouter, accepterInvitation } from "./users.js";
import { demanderReset, reinitialiser } from "./reset.js";
import { messagesRouter } from "./messages.js";

const app = express();
app.use(express.json());
app.use("/auth", authRouter);
app.post("/auth/accept-invitation", accepterInvitation);
app.post("/auth/forgot-password", demanderReset);
app.post("/auth/reset-password", reinitialiser);
app.use("/users", usersRouter);
app.use("/messages", messagesRouter);

const STATUTS = ["OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"];
const PEUT_CHANGER_STATUT = ["SUPER_ADMIN", "ADMIN", "AGENT"];

function formater(ligne) {
  return {
    id: ligne.id,
    title: ligne.title,
    description: ligne.description,
    status: ligne.status,
    ownerId: ligne.owner_id,
    createdAt: ligne.created_at,
    updatedAt: ligne.updated_at,
  };
}

function visibilite(user, numeroParametre) {
  if (user.role === "USER") {
    return { sql: `owner_id = $${numeroParametre}`, params: [user.id] };
  }
  if (user.role === "AGENT") {
    return { sql: "owner_id IS NOT NULL", params: [] };
  }
  return { sql: "TRUE", params: [] };
}

app.get("/", (req, res) => {
  res.json({ message: "API en marche" });
});

app.post("/tickets", exiger, async (req, res) => {
  const title = String(req.body?.title ?? "").trim();
  const description = String(req.body?.description ?? "").trim();

  if (title.length < 1 || title.length > 150) {
    return res.status(400).json({ error: "Titre invalide (1 à 150 caractères)." });
  }
  if (description.length < 1 || description.length > 5000) {
    return res.status(400).json({ error: "Description invalide (1 à 5000 caractères)." });
  }

  const { rows } = await pool.query(
    "INSERT INTO tickets (title, description, owner_id) VALUES ($1, $2, $3) RETURNING *",
    [title, description, req.user.id]
  );
  res.status(201).json(formater(rows[0]));
});

app.get("/tickets", exiger, async (req, res) => {
  const v = visibilite(req.user, 1);
  const { rows } = await pool.query(
    `SELECT * FROM tickets WHERE ${v.sql} ORDER BY created_at DESC, id DESC`,
    v.params
  );
  res.json(rows.map(formater));
});

app.get("/tickets/:id", exiger, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    return res.status(400).json({ error: "Identifiant invalide." });
  }
  const v = visibilite(req.user, 2);
  const { rows } = await pool.query(
    `SELECT * FROM tickets WHERE id = $1 AND ${v.sql}`,
    [id, ...v.params]
  );
  if (rows.length === 0) {
    return res.status(404).json({ error: "Ticket introuvable." });
  }
  res.json(formater(rows[0]));
});

app.patch("/tickets/:id/status", exiger, async (req, res) => {
  if (!PEUT_CHANGER_STATUT.includes(req.user.role)) {
    return res.status(403).json({ error: "Permission insuffisante." });
  }
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) {
    return res.status(400).json({ error: "Identifiant invalide." });
  }
  const status = req.body?.status;
  if (!STATUTS.includes(status)) {
    return res.status(400).json({ error: "Statut invalide." });
  }
  const v = visibilite(req.user, 3);
  const { rows } = await pool.query(
    `UPDATE tickets SET status = $1, updated_at = now()
     WHERE id = $2 AND ${v.sql} RETURNING *`,
    [status, id, ...v.params]
  );
  if (rows.length === 0) {
    return res.status(404).json({ error: "Ticket introuvable." });
  }
  res.json(formater(rows[0]));
});

app.use((err, req, res, next) => {
  console.error(err.message);
  res.status(500).json({ error: "Erreur interne." });
});


await initDb();
app.listen(3000, (erreur) => {
  if (erreur) {
    console.error("Impossible de démarrer :", erreur.message);
    process.exit(1);
  }
  console.log("API sur http://localhost:3000");
});




