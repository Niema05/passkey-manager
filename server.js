require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require('@simplewebauthn/server');
const db = require('./database');

const app = express();
app.use(express.json({ limit: '32kb' }));
app.use(express.static('public'));
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

const PORT = process.env.PORT || 3000;
const rpName = process.env.RP_NAME || 'Passkey Manager';
const rpID = process.env.RP_ID || 'localhost';
const origin = process.env.ORIGIN || 'http://localhost:3000';
const sessionCookie = 'passkey_session';
const sessionDuration = 7 * 24 * 60 * 60 * 1000;
const secureCookie = process.env.NODE_ENV === 'production';

const regChallenges = new Map();
const authChallenges = new Map();

const getUser = db.prepare('SELECT * FROM users WHERE username = ?');
const getUserById = db.prepare('SELECT * FROM users WHERE id = ?');
const insertUser = db.prepare('INSERT INTO users (username, webauthn_user_id) VALUES (?, ?)');
const getPasskeysByUser = db.prepare('SELECT * FROM passkeys WHERE user_id = ? ORDER BY id');
const getPasskeyByCredId = db.prepare('SELECT * FROM passkeys WHERE credential_id = ?');
const insertPasskey = db.prepare(`
  INSERT INTO passkeys (user_id, credential_id, public_key, counter, transports, device_type, backed_up, created_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, unixepoch())`);
const updateCounter = db.prepare('UPDATE passkeys SET counter = ? WHERE credential_id = ?');
const deletePasskey = db.prepare('DELETE FROM passkeys WHERE credential_id = ? AND user_id = ?');
const insertSession = db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)');
const getSession = db.prepare('SELECT user_id, expires_at FROM sessions WHERE token_hash = ?');
const deleteSession = db.prepare('DELETE FROM sessions WHERE token_hash = ?');
const deleteExpiredSessions = db.prepare('DELETE FROM sessions WHERE expires_at <= ?');

function normalizeUsername(value) {
  if (typeof value !== 'string') return '';
  return value.trim();
}

function getSessionToken(req) {
  const cookie = req.headers.cookie
    ?.split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${sessionCookie}=`));
  return cookie ? cookie.slice(sessionCookie.length + 1) : null;
}

function getAuthenticatedUser(req) {
  const token = getSessionToken(req);
  if (!token) return null;

  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const session = getSession.get(tokenHash);
  if (!session) return null;
  if (session.expires_at <= Date.now()) {
    deleteSession.run(tokenHash);
    return null;
  }
  return getUserById.get(session.user_id) || null;
}

function setSession(res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const expiresAt = Date.now() + sessionDuration;
  deleteExpiredSessions.run(Date.now());
  insertSession.run(tokenHash, userId, expiresAt);
  res.setHeader('Set-Cookie', `${sessionCookie}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${sessionDuration / 1000}${secureCookie ? '; Secure' : ''}`);
}

function clearSession(req, res) {
  const token = getSessionToken(req);
  if (token) {
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    deleteSession.run(tokenHash);
  }
  res.setHeader('Set-Cookie', `${sessionCookie}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie ? '; Secure' : ''}`);
}

function requireSameOrigin(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD') return next();
  if (req.get('origin') !== origin) {
    return res.status(403).json({ error: 'Requête refusée : origine invalide.' });
  }
  next();
}

function requireUser(req, res, next) {
  const user = getAuthenticatedUser(req);
  if (!user) return res.status(401).json({ error: 'Connectez-vous pour continuer.' });
  req.user = user;
  next();
}

function passkeyPayload(passkey) {
  return {
    credential_id: passkey.credential_id,
    device_type: passkey.device_type,
    backed_up: Boolean(passkey.backed_up),
    created_at: passkey.created_at,
  };
}

app.use('/api', requireSameOrigin);

app.get('/api/me', (req, res) => {
  const user = getAuthenticatedUser(req);
  if (!user) return res.status(401).json({ error: 'Aucune session active.' });
  res.json({ username: user.username });
});

app.post('/api/register/options', async (req, res) => {
  try {
    const username = normalizeUsername(req.body.username);
    if (!/^[a-zA-Z0-9._-]{3,30}$/.test(username)) {
      return res.status(400).json({ error: 'Choisissez un identifiant de 3 à 30 caractères (lettres, chiffres, point, tiret ou soulignement).' });
    }

    const authenticatedUser = getAuthenticatedUser(req);
    const existingUser = getUser.get(username);
    if (authenticatedUser && authenticatedUser.username !== username) {
      return res.status(403).json({ error: 'Vous êtes déjà connecté à un autre compte.' });
    }
    if (existingUser && (!authenticatedUser || authenticatedUser.id !== existingUser.id)) {
      return res.status(409).json({ error: 'Cet identifiant existe déjà. Connectez-vous avec sa Passkey.' });
    }

    const userId = existingUser
      ? Buffer.from(existingUser.webauthn_user_id, 'base64url')
      : crypto.randomBytes(32);
    const existingPasskeys = existingUser ? getPasskeysByUser.all(existingUser.id) : [];
    const options = await generateRegistrationOptions({
      rpName,
      rpID,
      userName: username,
      userID: userId,
      attestationType: 'none',
      excludeCredentials: existingPasskeys.map((passkey) => ({
        id: passkey.credential_id,
        transports: passkey.transports ? JSON.parse(passkey.transports) : undefined,
      })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    });

    regChallenges.set(username, {
      challenge: options.challenge,
      webauthnUserId: userId.toString('base64url'),
      userId: existingUser?.id ?? null,
    });
    res.json(options);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Impossible de préparer la création de la Passkey.' });
  }
});

app.post('/api/register/verify', async (req, res) => {
  try {
    const username = normalizeUsername(req.body.username);
    const pending = regChallenges.get(username);
    if (!pending) {
      return res.status(400).json({ verified: false, error: 'Aucune création de Passkey en attente.' });
    }
    regChallenges.delete(username);

    const authenticatedUser = getAuthenticatedUser(req);
    let user;
    if (pending.userId) {
      if (!authenticatedUser || authenticatedUser.id !== pending.userId) {
        return res.status(401).json({ verified: false, error: 'Reconnectez-vous avant de continuer.' });
      }
      user = authenticatedUser;
    } else {
      if (authenticatedUser || getUser.get(username)) {
        return res.status(409).json({ verified: false, error: 'Cet identifiant existe déjà. Connectez-vous avec sa Passkey.' });
      }
    }

    const verification = await verifyRegistrationResponse({
      response: req.body.response,
      expectedChallenge: pending.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
    });
    if (!verification.verified) {
      return res.status(400).json({ verified: false, error: 'La vérification de la Passkey a échoué.' });
    }

    const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
    const savePasskey = (userId) => insertPasskey.run(
      userId,
      credential.id,
      Buffer.from(credential.publicKey),
      credential.counter,
      JSON.stringify(req.body.response.response.transports || credential.transports || []),
      credentialDeviceType,
      credentialBackedUp ? 1 : 0
    );

    if (pending.userId) {
      savePasskey(user.id);
    } else {
      const createAccount = db.transaction(() => {
        const result = insertUser.run(username, pending.webauthnUserId);
        savePasskey(result.lastInsertRowid);
        return result.lastInsertRowid;
      });
      user = getUserById.get(createAccount());
      setSession(res, user.id);
    }

    res.json({ verified: true, username: user.username });
  } catch (error) {
    console.error(error);
    res.status(400).json({ verified: false, error: 'Impossible de vérifier ou d’enregistrer cette Passkey.' });
  }
});

app.post('/api/login/options', async (req, res) => {
  try {
    const username = normalizeUsername(req.body.username);
    const user = getUser.get(username);
    if (!user) return res.status(404).json({ error: 'Compte introuvable.' });

    const passkeys = getPasskeysByUser.all(user.id);
    if (!passkeys.length) return res.status(404).json({ error: 'Aucune Passkey n’est enregistrée pour ce compte.' });

    const options = await generateAuthenticationOptions({
      rpID,
      userVerification: 'preferred',
      allowCredentials: passkeys.map((passkey) => ({
        id: passkey.credential_id,
        transports: passkey.transports ? JSON.parse(passkey.transports) : undefined,
      })),
    });
    authChallenges.set(username, options.challenge);
    res.json(options);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Impossible de préparer la connexion.' });
  }
});

app.post('/api/login/verify', async (req, res) => {
  try {
    const username = normalizeUsername(req.body.username);
    const expectedChallenge = authChallenges.get(username);
    authChallenges.delete(username);
    const user = getUser.get(username);
    if (!user || !expectedChallenge) {
      return res.status(400).json({ verified: false, error: 'Aucune connexion en attente. Recommencez.' });
    }

    const passkey = getPasskeyByCredId.get(req.body.response?.id);
    if (!passkey || passkey.user_id !== user.id) {
      return res.status(401).json({ verified: false, error: 'Cette Passkey ne correspond pas à ce compte.' });
    }

    const verification = await verifyAuthenticationResponse({
      response: req.body.response,
      expectedChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {
        id: passkey.credential_id,
        publicKey: new Uint8Array(passkey.public_key),
        counter: passkey.counter,
        transports: passkey.transports ? JSON.parse(passkey.transports) : undefined,
      },
    });
    if (!verification.verified) {
      return res.status(401).json({ verified: false, error: 'Authentification refusée.' });
    }

    updateCounter.run(verification.authenticationInfo.newCounter, passkey.credential_id);
    setSession(res, user.id);
    res.json({ verified: true, username: user.username });
  } catch (error) {
    console.error(error);
    res.status(400).json({ verified: false, error: 'Impossible de vérifier cette authentification.' });
  }
});

app.post('/api/logout', (req, res) => {
  clearSession(req, res);
  res.status(204).end();
});

app.get('/api/passkeys', requireUser, (req, res) => {
  res.json(getPasskeysByUser.all(req.user.id).map(passkeyPayload));
});

app.delete('/api/passkeys/:credentialId', requireUser, (req, res) => {
  const passkeys = getPasskeysByUser.all(req.user.id);
  if (passkeys.length <= 1) {
    return res.status(409).json({ error: 'Ajoutez une autre Passkey avant de supprimer la dernière.' });
  }
  const result = deletePasskey.run(req.params.credentialId, req.user.id);
  if (!result.changes) return res.status(404).json({ error: 'Passkey introuvable pour ce compte.' });
  res.status(204).end();
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Serveur démarré sur http://localhost:${PORT}`);
  });
}

module.exports = app;
