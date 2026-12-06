# harness/ : boucle agent, classification, rapport

Trois scripts, sans framework : `run.py` (boucle), `classify.py` (classes d'erreur), `report.py` (agrégats). Dépendances : `httpx`, `pyyaml` (gérées par uv).

```bash
cd harness && uv sync
uv run pytest -q                                   # tests : faux serveur LLM, faux venv, faux check.py

# un run (le serveur Passbolt et ollama doivent tourner)
uv run python run.py --model bench-qwen2.5-coder-3b --sdk before --tasks all --reps 5 \
    --max-attempts 3 --out ../results/qwen-before.jsonl
uv run python run.py --model bench-qwen2.5-coder-3b --sdk after  --tasks all --reps 5 \
    --max-attempts 3 --out ../results/qwen-after.jsonl

uv run python classify.py ../results/*.jsonl              # table des comptes (classe finale des runs ratés)
uv run python classify.py ../results/*.jsonl --per-attempt --coarse
uv run python classify.py ../results/*.jsonl --dump attribute   # revue humaine d'une classe
uv run python report.py ../results/*.jsonl --out-dir ../results/report
```

`--tasks list_all,read_password` restreint les tâches. Relancer la même commande **reprend** : les runs `(model, sdk, task, rep)` déjà présents dans le JSONL sont sautés. La progression (tentative, classe, durée, ETA) s'affiche sur stderr.

**Erreur 5xx du serveur au login** (`Login initiation failed (500): An Internal Error Has Occurred`, environ 1 login sur 8 sur le serveur de test) : ce n'est pas une erreur du modèle. Si stderr ou stdout montre un 5xx au login, le harness remet le serveur à zéro et **rejoue le même code**, sans rappeler le modèle ni consommer de tentative, jusqu'à 3 fois (`--infra-retries`). Le nombre de rejeux est enregistré (`infra_retries` par tentative et par run). Si le 5xx persiste, le run est abandonné comme ci-dessous. La règle est `classify.is_infra_failure` (classe `infra`), restreinte au login : un 5xx sur un autre appel peut venir d'une requête malformée par le modèle et reste classé `sdk_error`.

Un run qui échoue pour une raison d'infrastructure (`reset.sh` en erreur, `check.py` qui plante ou renvoie `grader_error`, serveur LLM injoignable) **arrête le processus sans écrire de ligne** : il n'est jamais compté comme un échec du modèle, et la reprise le rejouera.

## Déroulé d'un run

Pour chaque `(tâche, rep)` :

1. Appel du modèle (hors verrou : c'est la partie longue).
1b. Sous un **`flock` exclusif sur `<racine>/.server.lock`** (le même que `tasks/run_references.py` et les autres agents ; aucun reset concurrent) : `infra/reset.sh`, `check.setup(task)`, exécution, `check.check(task, None, stdout, exit_code)`. Le verrou est relâché avant l'appel suivant au modèle.
2. Messages : `system` = `SYSTEM_PROMPT` (dans `run.py`, identique pour toutes les configurations) ; `user` = `# SDK documentation` + `sdk/<v>/context.md` + `# Task` + `statement` de `tasks.yaml`. Seul `context.md` change entre before et after.
3. Extraction du code de la réponse (voir plus bas). Pas de code → tentative en échec, classe `format`.
4. Exécution : `sdk/<v>/venv/bin/python solution.py`, dans un répertoire temporaire neuf (cwd et `HOME`), propre groupe de processus tué après **60 s**. Environnement : `os.environ | check.task_env(task)` (contrat de `tasks/README.md`), moins `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `VIRTUAL_ENV` qui détourneraient l'interpréteur du venv.
5. Jugement : `check.check(task, None, stdout, exit_code)`, appelé dans un sous-processus (`_check_runner.py`) qui lit l'état du serveur. Un verdict `grader_error: true` (probe ou seed en échec) n'est pas imputable au modèle : reset + **même code** rejoué, jusqu'à 3 fois (`grader_retries` dans le JSONL), puis abandon du run sans l'écrire.
6. Échec → feedback au modèle, nouvelle tentative, jusqu'à `--max-attempts` (3).

Le serveur est remis à zéro **avant chaque tentative** et pas seulement avant chaque run (la SPEC demande le second, ceci l'inclut) : sinon une première tentative qui crée une ressource à moitié ferait échouer la suivante sur un doublon, et la tentative 2 ne serait pas jugée dans les mêmes conditions que la 1. Une tentative sans code extrait ne touche pas le serveur.

## Ce qui est renvoyé au modèle (choix méthodologique)

Après un échec, le message `user` suivant contient :

- le code de sortie, ou la mention du timeout ;
- **stderr**, tronqué aux 3 000 derniers caractères (le traceback est en fin de flux) ;
- **stdout**, tronqué aux 1 000 derniers caractères, s'il est non vide ;
- **le motif du correcteur** (`reason` de `check.py`), **seulement si le script a échoué sans exception** (pas de traceback, pas de timeout) : sortie fausse, état serveur faux, code de sortie non nul géré par le script. Avec un traceback, le modèle n'a que le traceback, comme un développeur ;
- la consigne de renvoyer le script complet dans un unique bloc ```python.

Sans code extrait : « Your reply did not contain a ```python code block... ». Conséquence assumée : le motif du correcteur est une aide que n'aurait pas un développeur réel (il dit ce qui était attendu). Elle est identique entre before et after, donc la comparaison reste juste, mais le taux de réussite final (après 3 tentatives) est optimiste en valeur absolue. Le taux au premier coup n'en dépend pas.

## Paramètres d'échantillonnage

| Paramètre | Défaut | Note |
|---|---|---|
| `temperature` | 0.6 | Assez haute pour que les reps soient des échantillons distincts ; à 0, les reps seraient quasi identiques et l'intervalle de confiance mentirait sur n. |
| `seed` | `sha256("task:rep")` sur 31 bits, puis `sha256("task#a<n>:rep")` pour la tentative n ≥ 2 | Une seed par tentative (harness v2), identique pour tous les modèles et les deux versions : before et after sont appariés à seed égale. La v1, abandonnée, gardait la même seed pour les 3 tentatives d'un run. |
| `num_ctx` | 16384 | Avec `--api openai` (défaut), l'endpoint `/v1` d'ollama **ignore** ce paramètre : la valeur effective vient des Modelfiles `bench-*` (`PARAMETER num_ctx 16384`) et de `OLLAMA_CONTEXT_LENGTH`. Le champ `num_ctx_enforced_by` le dit. `--api ollama` passe par `/api/chat` et impose `num_ctx` à la requête. |
| `max_tokens` | 2048 | Budget de complétion par tentative. |
| timeout exécution | 60 s | `--exec-timeout`. |

Garde-fou : si le serveur annonce moins de `caractères du prompt / 8` tokens de prompt, le run porte `context_truncation_suspected: true` (contexte probablement tronqué en silence), signalé dans le log et dans le rapport.

## Extraction du code

`<think>…</think>` est retiré d'abord. Blocs ```` ```python ````, ```` ```py ````, ```` ```python3 ```` préférés ; à défaut un bloc sans langage ; un dernier bloc non fermé (réponse coupée par `max_tokens`) est accepté. Plusieurs blocs : le plus long est gardé. La méthode est enregistrée (`extraction` : `python_block`, `longest_of_python_blocks`, `untagged_block`, `no_block`, `empty_block`).

## Ligne JSONL (une par run)

`model, sdk, task, rep, seed, temperature, num_ctx, num_ctx_enforced_by, max_tokens, api, max_attempts, exec_timeout_s, reset_mode, success, first_try, attempts, prompt_tokens, completion_tokens` (sommes sur les tentatives, comptées par le serveur ; `null` si le serveur n'en donne pas), `infra_retries`, `grader_retries`, `error_class` (classe de la dernière tentative si échec final), `first_error_class, attempt_classes, duration_s, reset_s, context_truncation_suspected, started_at, harness_version, system_prompt_sha, context_sha, task_categories, task_env_vars, model_digest, sdk_commit`, et `attempts_detail[]` : `n, extraction, code, reply` (réponse brute), `finish_reason, prompt_tokens, completion_tokens, llm_s, exit_code, timed_out, stdout, stderr` (20 000 caractères max), `exec_s, check {pass, reason}, error_class, feedback` (le message exact renvoyé au modèle).

## Classification (`classify.py`)

Règles appliquées dans l'ordre, la première gagne (détail dans la docstring) :

| Classe | Règle | Groupe SPEC |
|---|---|---|
| `format` | pas de code extrait | autre |
| `infra` | 5xx du serveur au login (rejoué, ne devrait pas apparaître dans les résultats) | infra |
| `timeout` | tué après le timeout | autre |
| `import` | dernier traceback : `ImportError` / `ModuleNotFoundError` | import/nom inexistant |
| `attribute` | `AttributeError` | import/nom inexistant |
| `name` | `NameError` / `UnboundLocalError` | import/nom inexistant |
| `signature` | `TypeError` dont le message parle d'arguments (manquant, inattendu, arité, type d'argument) | signature/arguments |
| `sdk_error` | exception du SDK non gérée (nom qualifié du type contenant « passbolt » : `passbolt_ffi.passbolt_ffi.PassboltFfiError.Auth` avant, `InternalError` d'uniffi, etc.) | erreur incomprise |
| `other_exception` | tout autre traceback | autre |
| `exit_nonzero` | code non nul sans traceback (erreur attrapée par le script) | autre |
| `wrong_output` | code 0, le correcteur refuse | mauvais résultat |

Les classes sont recalculées à chaque lecture (`classify.py`, `report.py`) ; les fichiers de `results/` ne sont jamais modifiés. Revue humaine : un CSV `model,sdk,task,rep,attempt,error_class` (`attempt` = numéro 1-based ou `final`) passé par `--overrides` aux deux scripts.

## Rapport (`report.py`)

Par modèle × version : runs, taux au premier coup et final avec **intervalle de Wilson 95 %**, tentatives moyennes, tokens moyens par run, durée médiane, classes d'erreur finales, réussite par tâche. Différence after − before par modèle : écart en points, **IC de Newcombe** (score hybride, cohérent avec Wilson) et **p du test exact de Fisher** bilatéral. Sorties : `report.md`, `report.csv`, `diff.csv`, `chart.json` (une ligne par modèle : `before_first_try`, `after_final`, `*_ci` en %, prêt pour un histogramme groupé avec barres d'erreur).

Limites à garder en tête : les runs d'un même modèle partagent les tâches, ils ne sont pas indépendants (effet tâche), donc Wilson et Fisher sont optimistes ; la ligne `ALL` regroupe des modèles et reste descriptive. Le plan apparié (même seed pour before et after) permettrait un McNemar par paire `(task, rep)`, non retenu car à température 0.6 la paire partage peu.
