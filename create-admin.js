import readline from "node:readline";
import { pool, initDb } from "./db.js";
import { hashPassword, emailValide, motDePasseValide } from "./security.js";

function demander(texte, masque = false) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: true,
    });
    rl.question(texte, (reponse) => {
      rl.close();
      if (masque) console.log();
      resolve(reponse);
    });
    if (masque) {
      rl._writeToOutput = (s) => rl.output.write("*".repeat(s.length > 2 ? 0 : 1));
    }
  });
}

await initDb();

const existant = await pool.query("SELECT 1 FROM users WHERE role = 'SUPER_ADMIN' LIMIT 1");
if (existant.rowCount > 0) {
  console.log("Un Super Admin existe déjà. Rien à faire.");
  await pool.end();
  process.exit(0);
}

const email = (await demander("Email du premier Super Admin : ")).trim().toLowerCase();
if (!emailValide(email)) {
  console.log("Adresse email invalide.");
  await pool.end();
  process.exit(1);
}

const mdp = await demander("Mot de passe (15 à 128 caractères) : ", true);
const confirmation = await demander("Confirme le mot de passe : ", true);

if (mdp !== confirmation) {
  console.log("Les deux mots de passe sont différents.");
  await pool.end();
  process.exit(1);
}
if (!motDePasseValide(mdp)) {
  console.log("Le mot de passe doit faire entre 15 et 128 caractères.");
  await pool.end();
  process.exit(1);
}

const hash = await hashPassword(mdp);
await pool.query(
  "INSERT INTO users (email, password_hash, role, status) VALUES ($1, $2, 'SUPER_ADMIN', 'ACTIVE')",
  [email, hash]
);
console.log("Super Admin créé. Le mot de passe n'est ni affiché ni enregistré en clair.");
await pool.end();
