import {
  startRegistration,
  startAuthentication
} from 'https://esm.sh/@simplewebauthn/browser@14.0.0';

const usernameInput = document.getElementById('username');
const messageEl = document.getElementById('message');
const authPanel = document.getElementById('authPanel');
const accountPanel = document.getElementById('accountPanel');
const accountName = document.getElementById('accountName');
const container = document.getElementById('passkeysContainer');
const passkeyCount = document.getElementById('passkeyCount');

function showMessage(text, isError = false) {
  messageEl.textContent = text;
  messageEl.classList.toggle('message-error', isError);
  messageEl.classList.toggle('message-success', !isError);
}

async function request(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...options.headers,
    },
  });
  if (response.status === 204) return null;
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || 'Une erreur est survenue.');
    error.status = response.status;
    throw error;
  }
  return result;
}

async function perform(button, action) {
  button.disabled = true;
  try {
    await action();
  } catch (error) {
    showMessage(
      error.name === 'NotAllowedError' ? 'Opération annulée sur votre appareil.' : error.message,
      true
    );
  } finally {
    button.disabled = false;
  }
}

function username() {
  const value = usernameInput.value.trim();
  if (!/^[a-zA-Z0-9._-]{3,30}$/.test(value)) {
    showMessage('Saisissez un identifiant valide de 3 à 30 caractères.', true);
    usernameInput.focus();
    return null;
  }
  return value;
}

async function loadPasskeys() {
  const passkeys = await request('/api/passkeys');
  container.replaceChildren();
  passkeyCount.textContent = `${passkeys.length} ${passkeys.length > 1 ? 'clés' : 'clé'}`;

  passkeys.forEach((passkey) => {
    const item = document.createElement('article');
    item.className = 'passkey-item';

    const details = document.createElement('div');
    details.className = 'passkey-details';
    const name = document.createElement('strong');
    name.textContent = passkey.device_type === 'multiDevice' ? 'Passkey synchronisée' : 'Passkey liée à un appareil';
    const created = document.createElement('span');
    created.textContent = `Ajoutée le ${new Date(passkey.created_at * 1000).toLocaleDateString('fr-FR')}`;
    const backup = document.createElement('span');
    backup.textContent = passkey.backed_up ? 'Synchronisation activée' : 'Non synchronisée';
    details.append(name, created, backup);

    const revoke = document.createElement('button');
    revoke.className = 'button button-danger';
    revoke.type = 'button';
    revoke.textContent = 'Révoquer';
    revoke.setAttribute('aria-label', 'Révoquer cette Passkey');
    revoke.disabled = passkeys.length === 1;
    revoke.title = revoke.disabled ? 'Ajoutez une autre Passkey avant de supprimer la dernière.' : 'Supprimer cette Passkey';
    revoke.addEventListener('click', () => perform(revoke, async () => {
      if (!window.confirm('Cette Passkey ne pourra plus se connecter à votre compte. Continuer ?')) return;
      await request(`/api/passkeys/${encodeURIComponent(passkey.credential_id)}`, { method: 'DELETE' });
      await loadPasskeys();
      showMessage('Passkey révoquée.');
    }));

    item.append(details, revoke);
    container.appendChild(item);
  });
}

async function showAccount(user) {
  authPanel.hidden = true;
  accountPanel.hidden = false;
  usernameInput.value = user.username;
  accountName.textContent = user.username;
  await loadPasskeys();
}

async function showLogin() {
  accountPanel.hidden = true;
  authPanel.hidden = false;
  container.replaceChildren();
  passkeyCount.textContent = '';
  usernameInput.disabled = false;
}

document.getElementById('registerBtn').addEventListener('click', (event) => {
  perform(event.currentTarget, async () => {
    const name = username();
    if (!name) return;
    const options = await request('/api/register/options', {
      method: 'POST',
      body: JSON.stringify({ username: name }),
    });
    const response = await startRegistration({ optionsJSON: options });
    const result = await request('/api/register/verify', {
      method: 'POST',
      body: JSON.stringify({ username: name, response }),
    });
    await showAccount({ username: result.username });
    showMessage('Compte créé. Ajoutez une deuxième Passkey comme solution de secours.');
  });
});

document.getElementById('loginBtn').addEventListener('click', (event) => {
  perform(event.currentTarget, async () => {
    const name = username();
    if (!name) return;
    const options = await request('/api/login/options', {
      method: 'POST',
      body: JSON.stringify({ username: name }),
    });
    const response = await startAuthentication({ optionsJSON: options });
    const result = await request('/api/login/verify', {
      method: 'POST',
      body: JSON.stringify({ username: name, response }),
    });
    await showAccount({ username: result.username });
    showMessage('Vous êtes connecté.');
  });
});

document.getElementById('addPasskeyBtn').addEventListener('click', (event) => {
  perform(event.currentTarget, async () => {
    const name = usernameInput.value;
    const options = await request('/api/register/options', {
      method: 'POST',
      body: JSON.stringify({ username: name }),
    });
    const response = await startRegistration({ optionsJSON: options });
    await request('/api/register/verify', {
      method: 'POST',
      body: JSON.stringify({ username: name, response }),
    });
    await loadPasskeys();
    showMessage('Nouvelle Passkey ajoutée.');
  });
});

document.getElementById('logoutBtn').addEventListener('click', (event) => {
  perform(event.currentTarget, async () => {
    await request('/api/logout', { method: 'POST' });
    await showLogin();
    showMessage('Vous êtes déconnecté.');
  });
});

async function restoreSession() {
  try {
    await showAccount(await request('/api/me'));
  } catch (error) {
    await showLogin();
    if (error.status !== 401) showMessage(error.message, true);
  }
}

restoreSession();
