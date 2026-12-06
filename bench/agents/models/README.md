# models/ : runtime LLM local (ollama, CPU)

Endpoint OpenAI-compatible : `http://localhost:11434/v1` (conteneur `sdk-bench-ollama`).
Toutes les valeurs ci-dessous ont été mesurées sur cette machine le 4 décembre 2026 (WSL2, 32 threads,
pas de GPU, charge de fond des autres projets entre 1 et 19 de load average). Données brutes : `probe-results/`.

## Démarrer / arrêter

```bash
models/up.sh            # démarre le conteneur, pull les modèles de models.json (si absents),
                        # vérifie leur digest, (re)crée les modèles dérivés bench-*
docker compose -f models/docker-compose.yml stop    # arrêt ; les poids restent dans le volume
```

`docker-compose.yml` : image `ollama/ollama` 0.40.21 épinglée par digest, `127.0.0.1:11434`,
volume nommé `sdk-bench-ollama-models`, CPU seulement, `restart: "no"`, `mem_limit: 4500m`,
`OLLAMA_MAX_LOADED_MODELS=1`, `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_KEEP_ALIVE=10m`,
`OLLAMA_CONTEXT_LENGTH=20480`, `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0` (cache KV divisé par 2).

## Modèles retenus

Utiliser les noms `bench-*` (jamais les tags bruts : voir « contexte » plus bas).

| Modèle (`--model`) | Base (digest) | Famille | Poids Q4_K_M | RAM conteneur (anon) | Prefill à froid | Génération |
|---|---|---|---|---|---|---|
| `bench-qwen2.5-coder-3b` | `qwen2.5-coder:3b` (f72c60cabf62) | Qwen 2.5 Coder, Alibaba | 1,9 Go | 2,6–2,7 Go | 53–76 tok/s | 8–10 tok/s |
| `bench-llama3.2-3b` | `llama3.2:3b` (a80c4f17acd5) | Llama 3.2, Meta | 2,0 Go | 3,5–3,6 Go | 39–62 tok/s | 5–7 tok/s |
| `bench-gemma3-4b` | `gemma3:4b` (68ceab7e468a), **texte seul** | Gemma 3, Google | 2,5 Go (+0,85 Go de projecteur vision retiré) | 3,4–3,8 Go | 88–102 tok/s | 7,4–8 tok/s |

Fourchettes = sdk `before` (≈5–6 k tokens de contexte) et `after` (≈10–11,6 k), mesurées avec
`probe_ctx.py` sur le vrai `context.md` et les vrais énoncés, disposés comme dans `harness/run.py`.

Pourquoi ceux-là : trois familles différentes, tous les trois sous ~3–4 Go une fois chargés avec un
contexte de 20 k, un spécialiste code (Qwen Coder) et deux généralistes très répandus.

Écartés (mesurés, dans `models.json` → `alternates`) :
- `phi4-mini` (Microsoft, 3,8 B) : 3,8 Go résidents rien qu'à 16 k de contexte, conteneur à 4,3 Go sur 4,4,
  trop près de la limite avec ~5 Go libres sur l'hôte.
- `granite3.3:2b` (IBM) : tient (2,4 Go) mais prefill le plus lent (47 tok/s) et tokenizer le moins efficace
  (+17 % de tokens sur `context.md`, 11 251 tokens pour `after`).
- `qwen3:4b` : pullé mais non testé, mode « thinking » activé par défaut, ruineux en tokens sur CPU.

## Vérifications faites (toutes OK pour les 3 modèles)

- `/v1/chat/completions` répond et renvoie `usage.prompt_tokens` et `usage.completion_tokens`.
  `prompt_tokens` compte TOUT le prompt, y compris la partie servie depuis le cache
  (`usage.prompt_tokens_details.cached_tokens` en plus).
- `seed` + `temperature` respectés : deux appels identiques (même seed, T=0,2 et T=0,6) donnent la même sortie ;
  une autre seed donne une autre sortie (sauf phi4-mini sur un prompt trivial).
- Contexte de 6 k tokens avec une « aiguille » au tout début : retrouvée par les 5 modèles, pas de troncature.
- Nombre de tokens de `context.md` par tokenizer (`count_tokens.py`, `probe-results/context-tokens.jsonl`) :

  | | qwen | llama | gemma | (o200k, sdk/) |
  |---|---|---|---|---|
  | before | 5 060 | 5 053 | 5 968 | 5 073 |
  | after | 9 656 | 9 633 | 11 267 | 9 676 |

## Pièges (lire avant de lancer le run)

1. **Troncature silencieuse du contexte.** Si le prompt dépasse `num_ctx`, ollama le coupe à environ
   `num_ctx/2` en gardant les 4 premiers tokens, répond **200**, et `prompt_tokens` renvoie le nombre
   **après** coupe. Le modèle perd la doc et répond quand même (`probe-results/truncation-check.txt`).
   Seule trace : `msg="truncating input prompt"` dans `docker logs sdk-bench-ollama`.
   - `/v1/chat/completions` **ignore** `num_ctx` (testé : `options.num_ctx` et `num_ctx` à la racine sans effet).
     `/api/chat` le respecte via `options.num_ctx`.
   - D'où les modèles dérivés `bench-*` (`modelfiles/*.Modelfile`, `PARAMETER num_ctx 20480`) en plus de
     `OLLAMA_CONTEXT_LENGTH=20480` côté serveur.
   - Pourquoi 20 480 et pas 16 384 : pire cas gemma `after` à la 3e tentative ≈ 11,6 k (système + doc + tâche)
     + 2 × (réponse ≤ 2 048 + retour d'erreur ≤ ~1 000) + 2 048 générés ≈ 19,9 k.
   - Détection côté harness : `prompt_tokens` d'une tentative inférieur à celui de la précédente, ou inférieur au
     compte de `context.md` ci-dessus = troncature.
   - `harness/run.py` enregistre `--num-ctx` (défaut 16384) : **passer `--num-ctx 20480`** pour que les JSONL
     disent la vérité (l'application réelle est côté serveur).
2. **Un seul client à la fois.** Un seul slot, un seul modèle chargé : deux clients sur deux modèles différents
   font décharger/recharger le modèle à chaque requête (observé pendant les tests : un **HTTP 500** et des
   durées doublées). Pendant le run complet, rien d'autre ne doit appeler `:11434` ; enchaîner les modèles
   (tout qwen, puis tout llama, puis tout gemma), pas les entrelacer.
3. **Le cache de préfixe change tout le budget temps.** Le premier appel d'un bloc (modèle, version) paie le prefill
   complet : 95–135 s pour `before`, 210–300 s pour `after`. Les appels suivants qui commencent par le même
   système + `context.md` réutilisent le cache (prefill < 2 s pour 10 k tokens). Conséquences :
   - garder `context.md` en tête du prompt et la tâche après (c'est le cas dans `harness/run.py`) ;
   - `llm_s` d'une tentative dépend de l'état du cache : ne pas le comparer entre runs ;
   - `OLLAMA_KEEP_ALIVE=10m` (et non 2 min) pour que le modèle ne soit pas déchargé entre deux tentatives
     (reset + exécution + correction peuvent dépasser 2 min), ce qui reperdrait le cache.
4. **Seed reproductible, mais pas au bit près entre état de cache froid et chaud.** Même requête, même seed :
   identique tant que l'état du cache est le même (deux appels consécutifs), **différente** entre modèle froid et
   préfixe en cache, pour les 3 modèles (`determinism_check.py`, `probe-results/determinism-cold-vs-warm.txt`).
   Les reps restent des échantillons valides ; mais relancer un seul run isolé ne reproduira pas forcément
   la même sortie.
5. **gemma3:4b charge son encodeur vision** (~933 Mio) même pour du texte. `bench-gemma3-4b` est construit
   depuis le seul blob de poids texte, avec le gabarit et les paramètres d'origine (`modelfiles/bench-gemma3-4b.Modelfile`) :
   −0,9 Go de RAM, prompts texte inchangés.
6. **Paramètres d'échantillonnage par défaut propres à chaque modèle.** Le harness fixe `temperature` et `seed` ;
   `top_k`/`top_p` restent ceux du modèle (gemma : `top_k 64`, `top_p 0.95` ; qwen et llama : défauts ollama).
7. **gemma est bavard** : 444–512 tokens par réponse dans les tests (plafond à 512), contre 150–290 pour qwen et
   llama. Avec `--max-tokens 2048`, une tentative gemma peut atteindre ~4–5 min.
8. **RAM** : ~5 Go libres sur l'hôte, swap déjà plein. `mem_limit` protège les autres projets ; à la limite,
   le conteneur swappe et ralentit (pas d'OOM observé). Mémoire réelle = `anon` du cgroup
   (`docker exec sdk-bench-ollama cat /sys/fs/cgroup/memory.stat`) ; `docker stats` compte aussi le cache de pages.
9. **Débits bruités** : l'hôte partage ses 32 threads avec d'autres projets. Exemple qwen, même contexte ~6 k :
   gen 6,0 tok/s sous charge (load 28) contre 9,6 plus tard. Nombre de threads laissé au défaut d'ollama
   (~16 actifs observés) ; un essai 8/12/24 threads n'a rien montré de concluant (fait sous charge, en partie
   en concurrence avec un smoke test du harness, donc non retenu).

## Estimation du temps d'un run complet

Hypothèses (mesurées) par tentative, préfixe en cache : génération de la réponse (qwen ~200 tok à 8–10 tok/s,
llama ~180 tok à 5–7, gemma ~480 tok à 7,5), prefill de l'historique ajouté (≤ ~1 k tokens, 5–25 s),
exécution + correction + reset (2–6 s observés dans `results/smoke`). Soit **~30 s (qwen), ~40 s (llama),
~75 s (gemma)** par tentative, plus un prefill à froid par bloc (modèle, version), négligeable sur le total.
Nombre moyen de tentatives par run inconnu à l'avance : pris entre 1,5 et 3 (2,2 au centre).

Runs par modèle = tâches × 2 versions × reps. Avec les **10 tâches** actuelles de `tasks/tasks.yaml` :

| reps | runs/modèle | qwen | llama | gemma | total 3 modèles |
|---|---|---|---|---|---|
| 3 | 60 | ~1 h 05 (45 min–1 h 30) | ~1 h 30 (1 h–2 h) | ~2 h 45 (1 h 50–3 h 45) | **~5 h 20 (3 h 35–7 h 15)** |
| 5 | 100 | ~1 h 50 | ~2 h 25 | ~4 h 35 | **~8 h 50 (6–12 h)** |

(Avec 8 tâches : × 0,8.) Pire cas gemma (3 tentatives à 2 048 tokens à chaque run) : bien au-delà, ~15 h pour reps 3.

**Proposition : reps = 3** (une soirée, ~5 h), 30 runs par couple (modèle, version), IC de Wilson d'environ ±17 points
à 50 %. reps = 5 (±14 points) seulement si une nuit entière est disponible. Envisager `--max-tokens 1024`
si les scripts produits tiennent dedans (à vérifier sur les smoke tests), surtout pour gemma.

## Fichiers

| Fichier | Rôle |
|---|---|
| `docker-compose.yml` | conteneur ollama |
| `up.sh` | démarrage idempotent, pull, vérification de digest, création des `bench-*` |
| `modelfiles/` | Modelfiles des modèles dérivés (5, dont les 2 écartés) |
| `models.json` | modèles retenus et écartés : tag, digest, taille, quantif, `num_ctx`, mesures (généré par `make_models_json.py`) |
| `probe.py`, `probe-all.sh` | test de fumée : usage, seed, aiguille à 6 k, débits ; ne mesure que si aucun autre client n'est actif |
| `probe_ctx.py`, `probe-ctx-all.sh` | mesure réaliste avec `sdk/<v>/context.md` et `tasks/tasks.yaml` |
| `count_tokens.py` | compte les tokens d'un fichier avec le tokenizer du modèle (sans prefill) |
| `determinism_check.py` | seed : froid vs cache chaud |
| `probe-results/` | sorties brutes. `*-with-vision-projector.json` = gemma avant retrait du projecteur ; `bench-qwen2.5-coder-3b`, `bench-llama3.2-3b`, `bench-phi4-mini`, `bench-granite3.3-2b` de `probe.py` mesurés à `num_ctx` 16 384 (avant passage à 20 480) |
