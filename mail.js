import { mkdir, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";

export async function envoyerEmail({ to, subject, text }) {
  const mode = process.env.MAIL_MODE ?? "local";
  try {
    if (mode === "brevo") {
      const reponse = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
          "api-key": process.env.BREVO_API_KEY ?? "",
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({
          sender: {
            name: process.env.MAIL_FROM_NAME ?? "Support Ticket",
            email: process.env.MAIL_FROM_EMAIL,
          },
          to: [{ email: to }],
          subject,
          textContent: text,
        }),
        signal: AbortSignal.timeout(10000),
      });
      if (!reponse.ok) {
        const detail = (await reponse.text()).slice(0, 200);
        console.error(`Brevo a refusé l'envoi (HTTP ${reponse.status}) : ${detail}`);
        return "failed";
      }
      return "accepted";
    }

    await mkdir("work/mail-outbox", { recursive: true });
    await writeFile(
      `work/mail-outbox/${Date.now()}-${randomUUID()}.json`,
      JSON.stringify({ to, subject, text }, null, 2)
    );
    return "local";
  } catch (erreur) {
    console.error("Échec de l'envoi d'e-mail :", erreur.message);
    return "failed";
  }
}