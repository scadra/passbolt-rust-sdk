# sdk-agent-bench: before vs after

Settings found in the data: temperature=0.6, num_ctx=20480, max_tokens=2048, max_attempts=3, exec_timeout_s=60.0, api=openai, reset_mode=per-attempt, harness_version=2

## Per model and SDK version

| model | sdk | runs | 1st try | 95 % CI | final | 95 % CI | mean attempts | prompt tok | completion tok | median s |
|---|---|---|---|---|---|---|---|---|---|---|
| meta-llama/llama-3.1-8b-instruct | before | 30 | 3 % (1/30) | 1 %–17 % | 17 % (5/30) | 7 %–34 % | 2.90 | 17123 | 867 | 24 |
| meta-llama/llama-3.1-8b-instruct | after | 30 | 17 % (5/30) | 7 %–34 % | 27 % (8/30) | 14 %–44 % | 2.57 | 26749 | 595 | 23 |
| meta-llama/llama-3.1-8b-instruct | after-2 | 30 | 10 % (3/30) | 3 %–26 % | 27 % (8/30) | 14 %–44 % | 2.70 | 29210 | 528 | 19 |
| meta-llama/llama-3.1-8b-instruct | after-3 | 30 | 27 % (8/30) | 14 %–44 % | 33 % (10/30) | 19 %–51 % | 2.40 | 27010 | 490 | 22 |
| meta-llama/llama-3.1-8b-instruct | after-4 | 30 | 27 % (8/30) | 14 %–44 % | 47 % (14/30) | 30 %–64 % | 2.30 | 26012 | 436 | 16 |
| meta-llama/llama-3.1-8b-instruct | after-5 | 30 | 27 % (8/30) | 14 %–44 % | 57 % (17/30) | 39 %–73 % | 2.27 | 26760 | 455 | 16 |
| mistralai/ministral-8b-2512 | before | 30 | 30 % (9/30) | 17 %–48 % | 63 % (19/30) | 46 %–78 % | 2.30 | 13922 | 1020 | 23 |
| mistralai/ministral-8b-2512 | after | 30 | 57 % (17/30) | 39 %–73 % | 90 % (27/30) | 74 %–97 % | 1.60 | 16806 | 546 | 13 |
| mistralai/ministral-8b-2512 | after-2 | 30 | 60 % (18/30) | 42 %–75 % | 90 % (27/30) | 74 %–97 % | 1.57 | 16846 | 436 | 12 |
| mistralai/ministral-8b-2512 | after-3 | 30 | 67 % (20/30) | 49 %–81 % | 100 % (30/30) | 89 %–100 % | 1.37 | 15609 | 378 | 10 |
| mistralai/ministral-8b-2512 | after-4 | 30 | 63 % (19/30) | 46 %–78 % | 100 % (30/30) | 89 %–100 % | 1.43 | 16466 | 420 | 10 |
| mistralai/ministral-8b-2512 | after-5 | 30 | 57 % (17/30) | 39 %–73 % | 93 % (28/30) | 79 %–98 % | 1.53 | 18389 | 432 | 13 |
| ALL | before | 60 | 17 % (10/60) | 9 %–28 % | 40 % (24/60) | 29 %–53 % | 2.60 | 15523 | 944 | 23 |
| ALL | after | 60 | 37 % (22/60) | 26 %–49 % | 58 % (35/60) | 46 %–70 % | 2.08 | 21778 | 571 | 20 |
| ALL | after-2 | 60 | 35 % (21/60) | 24 %–48 % | 58 % (35/60) | 46 %–70 % | 2.13 | 23028 | 482 | 17 |
| ALL | after-3 | 60 | 47 % (28/60) | 35 %–59 % | 67 % (40/60) | 54 %–77 % | 1.88 | 21310 | 434 | 12 |
| ALL | after-4 | 60 | 45 % (27/60) | 33 %–58 % | 73 % (44/60) | 61 %–83 % | 1.87 | 21239 | 428 | 12 |
| ALL | after-5 | 60 | 42 % (25/60) | 30 %–54 % | 75 % (45/60) | 63 %–84 % | 1.90 | 22575 | 444 | 13 |

## Difference after − before

Newcombe hybrid score 95 % CI, two-sided Fisher exact p. The ALL row pools models and is descriptive only.

| model | Δ 1st try | 95 % CI | Fisher p | Δ final | 95 % CI | Fisher p |
|---|---|---|---|---|---|---|
| meta-llama/llama-3.1-8b-instruct | +13 pts | -3 to +30 | 0.195 | +10 pts | -11 to +30 | 0.532 |
| mistralai/ministral-8b-2512 | +27 pts | +2 to +47 | 0.0673 | +27 pts | +5 to +46 | 0.0303 |
| ALL | +20 pts | +4 to +35 | 0.0223 | +18 pts | +0 to +35 | 0.0674 |

## Final error class of failed runs

| model | sdk | autre | erreur incomprise | import/nom inexistant | mauvais résultat | signature/arguments |
|---|---|---|---|---|---|---|
| meta-llama/llama-3.1-8b-instruct | before | 2 | 8 | 3 | 2 | 10 |
| meta-llama/llama-3.1-8b-instruct | after | 8 | 6 | 2 | 5 | 1 |
| meta-llama/llama-3.1-8b-instruct | after-2 | 7 | 10 | 0 | 2 | 3 |
| meta-llama/llama-3.1-8b-instruct | after-3 | 5 | 5 | 1 | 9 | 0 |
| meta-llama/llama-3.1-8b-instruct | after-4 | 6 | 2 | 0 | 6 | 2 |
| meta-llama/llama-3.1-8b-instruct | after-5 | 7 | 2 | 0 | 2 | 2 |
| mistralai/ministral-8b-2512 | before | 3 | 5 | 0 | 0 | 3 |
| mistralai/ministral-8b-2512 | after | 1 | 0 | 1 | 1 | 0 |
| mistralai/ministral-8b-2512 | after-2 | 0 | 0 | 0 | 3 | 0 |
| mistralai/ministral-8b-2512 | after-3 | 0 | 0 | 0 | 0 | 0 |
| mistralai/ministral-8b-2512 | after-4 | 0 | 0 | 0 | 0 | 0 |
| mistralai/ministral-8b-2512 | after-5 | 0 | 0 | 1 | 1 | 0 |
| ALL | before | 5 | 13 | 3 | 2 | 13 |
| ALL | after | 9 | 6 | 3 | 6 | 1 |
| ALL | after-2 | 7 | 10 | 0 | 5 | 3 |
| ALL | after-3 | 5 | 5 | 1 | 9 | 0 |
| ALL | after-4 | 6 | 2 | 0 | 6 | 2 |
| ALL | after-5 | 7 | 2 | 1 | 3 | 2 |

## Final success per task

| task | model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|---|
| create_resource | meta-llama/llama-3.1-8b-instruct | 1/3 | 1/3 | 0/3 | 1/3 | 2/3 | 2/3 |
| create_resource | mistralai/ministral-8b-2512 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | meta-llama/llama-3.1-8b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 1/3 | 0/3 |
| folder_share | mistralai/ministral-8b-2512 | 0/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | meta-llama/llama-3.1-8b-instruct | 2/3 | 2/3 | 3/3 | 2/3 | 3/3 | 2/3 |
| list_all | mistralai/ministral-8b-2512 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | meta-llama/llama-3.1-8b-instruct | 1/3 | 2/3 | 3/3 | 0/3 | 2/3 | 3/3 |
| list_favorites | mistralai/ministral-8b-2512 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | meta-llama/llama-3.1-8b-instruct | 0/3 | 3/3 | 1/3 | 2/3 | 1/3 | 3/3 |
| list_owned | mistralai/ministral-8b-2512 | 2/3 | 1/3 | 1/3 | 3/3 | 3/3 | 1/3 |
| not_found | meta-llama/llama-3.1-8b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 2/3 | 1/3 |
| not_found | mistralai/ministral-8b-2512 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| read_password | meta-llama/llama-3.1-8b-instruct | 1/3 | 0/3 | 0/3 | 2/3 | 2/3 | 2/3 |
| read_password | mistralai/ministral-8b-2512 | 1/3 | 3/3 | 2/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | meta-llama/llama-3.1-8b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| share_group_update | mistralai/ministral-8b-2512 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | meta-llama/llama-3.1-8b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 2/3 |
| share_user_read | mistralai/ministral-8b-2512 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wrong_passphrase | meta-llama/llama-3.1-8b-instruct | 0/3 | 0/3 | 1/3 | 3/3 | 1/3 | 2/3 |
| wrong_passphrase | mistralai/ministral-8b-2512 | 0/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 |
