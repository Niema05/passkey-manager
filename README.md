# Passkey Manager

Application web de gestion de comptes sans mot de passe. Un utilisateur peut créer son compte avec une Passkey, se connecter, ajouter des clés de secours et révoquer celles qu'il n'utilise plus.

## Ce que l'application permet

- Créer un compte et s'authentifier avec WebAuthn / Passkeys.
- Garder la session dans un cookie `HttpOnly`, `SameSite=Strict`, avec expiration après 7 jours.
- Voir les Passkeys de son propre compte et leur état de synchronisation.
- Ajouter des Passkeys de secours et révoquer une clé sans supprimer la dernière.
- Stocker les clés publiques et les comptes dans SQLite; les clés privées restent sur les appareils des utilisateurs.

## Démarrer en local

Prérequis : Node.js 22+ et npm.

```bash
npm ci
cp .env.example .env
npm start
```

Ouvrir <http://localhost:3000>. Pour tester :

1. Créez un identifiant (3 à 30 caractères : lettres, chiffres, `.`, `_` ou `-`; les majuscules sont acceptées) et sélectionnez **Créer un compte**.
2. Autorisez la création de Passkey sur votre appareil.
3. Ajoutez une autre Passkey comme solution de secours depuis votre espace personnel.
4. Déconnectez-vous puis reconnectez-vous avec votre identifiant et votre Passkey.
5. Révoquez une ancienne clé depuis la liste; la dernière clé ne peut pas être supprimée.

Les comptes et clés enregistrés sont conservés dans le fichier local `webauthn.db`, créé au premier démarrage.

## Configuration

Copiez `.env.example` vers `.env` et adaptez les valeurs à votre environnement :

| Variable | Valeur locale | Rôle |
| --- | --- | --- |
| `PORT` | `3000` | Port du serveur. |
| `RP_NAME` | `Passkey Manager` | Nom présenté par le navigateur pendant l'opération WebAuthn. |
| `RP_ID` | `localhost` | Domaine de l'application, sans protocole ni port. |
| `ORIGIN` | `http://localhost:3000` | Origine exacte utilisée dans le navigateur. |
| `DATABASE_PATH` | `./webauthn.db` | Emplacement du fichier SQLite. |

`RP_ID` et `ORIGIN` doivent correspondre à l'adresse réelle. En production, utiliser un domaine stable en HTTPS et définir `NODE_ENV=production` pour activer l'attribut `Secure` du cookie.

## Stack

- Node.js et Express
- SQLite avec `better-sqlite3`
- [SimpleWebAuthn](https://simplewebauthn.dev/)

Lancer les tests automatisés avec `npm test`.

### macOS bloque le module SQLite

Ne forcez pas l'ouverture du binaire signalé par macOS. Compilez plutôt le module depuis les sources installées par npm, avec les outils de ligne de commande Xcode disponibles :

```bash
cd node_modules/better-sqlite3
npm exec --yes --package=node-gyp -- node-gyp rebuild --release --force_build=1
cd ../..
```

Le chargeur de cette version donne priorité au binaire précompilé. Sur un Mac Intel (`darwin-x64`), renommez-le pour que Node utilise la compilation locale, puis vérifiez :

```bash
mv node_modules/better-sqlite3/prebuilds/darwin-x64.node \
   node_modules/better-sqlite3/prebuilds/darwin-x64.node.blocked
node -e "require('better-sqlite3'); console.log('SQLite prêt')"
npm test
```

Sur Apple Silicon, remplacez `darwin-x64` par `darwin-arm64`. Ces fichiers sont dans `node_modules/` et ne sont pas publiés dans le dépôt. Une réinstallation avec `npm ci` peut restaurer le binaire précompilé : il faudra alors répéter la compilation et le renommage.

## Limites et déploiement

Cette application est adaptée à une utilisation locale ou à une démonstration contrôlée, mais elle n'est pas encore prête à héberger des comptes sensibles sur Internet. Les challenges WebAuthn sont conservés en mémoire : un redémarrage invalide les opérations en cours et plusieurs instances du serveur ne peuvent pas partager ces challenges. Il reste à ajouter notamment une limitation des tentatives, une politique de sauvegarde et de protection du fichier SQLite, ainsi qu'une supervision adaptée avant tout déploiement public.

Un utilisateur qui perd toutes ses Passkeys ne dispose pas de mécanisme de récupération de compte. Ajoutez une Passkey de secours avant de révoquer une clé existante.
