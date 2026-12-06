
const Database = require('better-sqlite3');
const path = require('path');

const dbPath = path.resolve(process.env.DATABASE_PATH || path.join(__dirname, 'webauthn.db'));
const db = new Database(dbPath);

// Activation de la vérification des clés étrangères
db.pragma('foreign_keys = ON');

// Table des utilisateurs
db.exec(`
CREATE TABLE IF NOT EXISTS users (
id INTEGER PRIMARY KEY AUTOINCREMENT,
username TEXT NOT NULL UNIQUE,
webauthn_user_id TEXT NOT NULL UNIQUE
);
`);

// Table des Passkeys
db.exec(`
CREATE TABLE IF NOT EXISTS passkeys (
id INTEGER PRIMARY KEY AUTOINCREMENT,
user_id INTEGER NOT NULL,
credential_id TEXT NOT NULL UNIQUE,
public_key BLOB NOT NULL,
counter INTEGER NOT NULL DEFAULT 0,
transports TEXT,
device_type TEXT,
backed_up INTEGER DEFAULT 0,
created_at INTEGER NOT NULL DEFAULT 0,
FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
`);

const passkeyColumns = db.prepare('PRAGMA table_info(passkeys)').all();
if (!passkeyColumns.some((column) => column.name === 'created_at')) {
  db.exec('ALTER TABLE passkeys ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0');
  db.exec("UPDATE passkeys SET created_at = CAST(strftime('%s', 'now') AS INTEGER) WHERE created_at = 0");
}

db.exec(`
CREATE TABLE IF NOT EXISTS sessions (
id INTEGER PRIMARY KEY AUTOINCREMENT,
token_hash TEXT NOT NULL UNIQUE,
user_id INTEGER NOT NULL,
expires_at INTEGER NOT NULL,
FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions(expires_at);
`);

console.log('Base de données ouverte :', dbPath);

module.exports = db;