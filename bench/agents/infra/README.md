# infra : serveur Passbolt CE de test

Passbolt CE en Docker (projet compose `sdk-bench`), avec trois utilisateurs actifs aux clés
connues et un petit jeu de données, restaurable en ~4 s.

```bash
infra/up.sh            # démarre ; au tout premier lancement, génère les clés, initialise et fige le snapshot (~2 min 40, plus la compilation de la CLI)
infra/reset.sh         # remet l'état du snapshot (~4 s) ; --full restaure aussi la clé GPG serveur (~14 s)
infra/down.sh          # arrête, garde les volumes ; --purge efface volumes, snapshot et env.json
```

- URL : `https://127.0.0.1:9443` (127.0.0.1 seulement, certificat auto-signé : `tls_skip_verify`).
- Images : `passbolt/passbolt:latest-ce` (Passbolt CE 5.18.0,
  `sha256:a866a0c66db49ec6b222cab1dfd75c7e6accf09253a08e7117303b16908cee09` au 2026-12-04) et
  `mariadb:11.4`. Conteneurs `sdk-bench-passbolt` (mem_limit 640m) et `sdk-bench-db` (400m).
- RAM mesurée : ~100 Mo (passbolt) + ~130 Mo (mariadb) au repos, ~210 + 140 Mo avec 8 clients
  simultanés.

## Contenu (`env.json`)

`env.json` donne l'URL, les utilisateurs (id, clé privée, passphrase), groupes, dossiers,
ressources (avec leurs secrets en clair) et partages. Les UUID changent à chaque `--purge` : toujours
les lire dans `env.json`, qui correspond au snapshot.

| Utilisateur | Rôle |
|---|---|
| `ada@passbolt.test` | admin |
| `betty@passbolt.test` | user |
| `carol@passbolt.test` | user |

Clés : `keys/<user>_private.asc` et `keys/<user>_public.asc`, Ed25519 + sous-clé Curve25519,
générées par `gen_keys.sh` (gpg `--batch` dans un `GNUPGHOME` temporaire) au premier `up.sh`, quand
`keys/` est vide. Elles ne sont jamais commitées (`.gitignore`). Passphrases : variables
`BENCH_PASSPHRASE_ADA`, `BENCH_PASSPHRASE_BETTY`, `BENCH_PASSPHRASE_CAROL` si elles sont définies,
sinon aléatoires ; dans tous les cas écrites dans `keys/passphrases.json` (ignoré). Les clés RSA-2048
des fixtures du SDK sont refusées par Passbolt 5 (« key size must match security recommendations »).
Pour changer de clés : `down.sh --purge`, vider `keys/`, puis `up.sh`.

- Groupes : `ops` (manager ada, membre betty), `finance` (manager ada, membre carol).
- Dossiers d'ada : `Infrastructure` (partagé en lecture avec `ops`, sans son contenu), `Marketing`.
- Ressources (v4, `password-and-description`) : `GitHub`, `AWS root` (dans Infrastructure, lecture
  pour `ops`), `Prod database` (dans Infrastructure, non partagée), `Twitter` (dans Marketing,
  modification pour betty), `Office Wi-Fi` (lecture pour `ops`), toutes à ada ; `Betty mail` à betty.
- betty voit donc : AWS root, Betty mail, Office Wi-Fi, Twitter et le dossier Infrastructure.

Le serveur garde ses réglages par défaut d'une installation sans navigateur : aucune clé de
métadonnées partagée, ressources **v4 seulement** (`allow_creation_of_v5_resources=False`).

## Comment c'est fait

1. `bootstrap_users.py` : `cake passbolt register_user` dans le conteneur, qui imprime l'URL
   `/setup/start/<user_id>/<token>`, puis `POST /setup/complete/<user_id>.json` avec le token et la
   clé publique. Aucun navigateur, aucun mail.
2. `seed_data.py` : crée groupes, dossiers, ressources et partages avec la CLI Rust de ce dépôt
   (`passbolt`, compilée par le script avec `cargo build -p passbolt-cli --release --locked` et
   `CARGO_TARGET_DIR=bench/agents/.target` ; `PASSBOLT_CLI` désigne un binaire existant à la place),
   puis écrit `env.json`.
3. `snapshot.sh` : `mariadb-dump` de toute la base (`snapshot/db.sql.gz`) et archive de
   `/etc/passbolt/gpg` et `/etc/passbolt/jwt` (`snapshot/server_gpg.tar`).
4. `reset.sh` : DROP de toutes les tables, rechargement du dump, `cake cache clear_all`. La clé
   serveur n'est restaurée (avec redémarrage) que si elle diffère du snapshot.

MariaDB tourne sans durabilité (`innodb-flush-log-at-trx-commit=0`, sans doublewrite) pour accélérer
le reset : ne pas y mettre de données à garder.
