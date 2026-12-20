import { Router } from "express";
import { pool } from "./db.js";
import { exiger } from "./auth.js";
import { envoyerEmail } from "./mail.js";

export const messagesRouter = Router();
messagesRouter.use(exiger);

const envoisRecents = [];

messagesRouter.post("/broadcast", async (req, res) => {
  if (req.user.role !== "SUPER_ADMIN") {
    return res.status(403).json({ error: "Permission insuffisante." });
  }

  const sujet = String(req.body?.subject ?? "Bonjour").trim();
  const texte = String(req.body?.text ?? "BONJOUR").trim();
  if (sujet.length < 1 || sujet.length > 150) {
    return res.status(400).json({ error: "Sujet invalide (1 à 150 caractères)." });
  }
  if (texte.length < 1 || texte.length > 2000) {
    return res.status(400).json({ error: "Message invalide (1 à 2000 caractères)." });
  }

  const { rows } = await pool.query(
    "SELECT email FROM users WHERE status = 'ACTIVE' ORDER BY id"
  );
  const destinataires = rows.map((ligne) => ligne.email);
  if (destinataires.length > 100) {
    return res.status(400).json({ error: "Trop de destinataires (100 au maximum)." });
  }

  if (req.body?.confirm !== true) {
    return res.json({
      apercu: true,
      sujet,
      texte,
      destinataires,
      message: "Rien n'a été envoyé. Renvoyez la requête avec confirm: true pour envoyer.",
    });
  }

  const maintenant = Date.now();
  while (envoisRecents.length > 0 && maintenant - envoisRecents[0] > 60 * 60 * 1000) {
    envoisRecents.shift();
  }
  if (envoisRecents.length >= 3) {
    return res.status(429).json({ error: "Trop d'envois groupés. Réessayez dans une heure." });
  }
  envoisRecents.push(maintenant);

  const resultats = [];
  for (const email of destinataires) {
    const statut = await envoyerEmail({
      to: email,
      subject: sujet,
      text: `${texte}\n\n— Message envoyé par l'administrateur de Support Ticket.`,
    });
    resultats.push({ email, status: statut });
  }
  res.json({
    total: resultats.length,
    acceptes: resultats.filter((r) => r.status === "accepted" || r.status === "local").length,
    echecs: resultats.filter((r) => r.status === "failed").length,
    resultats,
  });
});