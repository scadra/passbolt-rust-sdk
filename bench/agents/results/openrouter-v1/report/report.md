# sdk-agent-bench: before vs after

Settings found in the data: temperature=0.6, num_ctx=20480, max_tokens=2048, max_attempts=3, exec_timeout_s=60.0, api=openai, reset_mode=per-attempt, harness_version=2

## Per model and SDK version

| model | sdk | runs | 1st try | 95 % CI | final | 95 % CI | mean attempts | prompt tok | completion tok | median s |
|---|---|---|---|---|---|---|---|---|---|---|
| google/gemma-3-4b-it | before | 30 | 0 % (0/30) | 0 %–11 % | 0 % (0/30) | 0 %–11 % | 3.00 | 20810 | 1176 | 21 |
| google/gemma-3-4b-it | after | 30 | 13 % (4/30) | 5 %–30 % | 30 % (9/30) | 17 %–48 % | 2.60 | 31861 | 1430 | 27 |
| google/gemma-3-4b-it | after-2 | 30 | 27 % (8/30) | 14 %–44 % | 40 % (12/30) | 25 %–58 % | 2.47 | 30764 | 911 | 27 |
| google/gemma-3-4b-it | after-3 | 30 | 30 % (9/30) | 17 %–48 % | 40 % (12/30) | 25 %–58 % | 2.40 | 31627 | 994 | 29 |
| google/gemma-3-4b-it | after-4 | 30 | 37 % (11/30) | 22 %–54 % | 50 % (15/30) | 33 %–67 % | 2.17 | 28586 | 902 | 38 |
| google/gemma-3-4b-it | after-5 | 30 | 30 % (9/30) | 17 %–48 % | 50 % (15/30) | 33 %–67 % | 2.30 | 31612 | 867 | 43 |
| meta-llama/llama-3.2-3b-instruct | before | 30 | 0 % (0/30) | 0 %–11 % | 0 % (0/30) | 0 %–11 % | 3.00 | 17928 | 997 | 36 |
| meta-llama/llama-3.2-3b-instruct | after | 30 | 0 % (0/30) | 0 %–11 % | 0 % (0/30) | 0 %–11 % | 3.00 | 32136 | 982 | 36 |
| meta-llama/llama-3.2-3b-instruct | after-2 | 30 | 0 % (0/30) | 0 %–11 % | 0 % (0/30) | 0 %–11 % | 3.00 | 33247 | 980 | 37 |
| meta-llama/llama-3.2-3b-instruct | after-3 | 30 | 0 % (0/30) | 0 %–11 % | 23 % (7/30) | 12 %–41 % | 2.97 | 34604 | 958 | 43 |
| meta-llama/llama-3.2-3b-instruct | after-4 | 30 | 0 % (0/30) | 0 %–11 % | 13 % (4/30) | 5 %–30 % | 2.97 | 34305 | 1003 | 25 |
| meta-llama/llama-3.2-3b-instruct | after-5 | 30 | 3 % (1/30) | 1 %–17 % | 23 % (7/30) | 12 %–41 % | 2.80 | 33398 | 812 | 21 |
| mistralai/ministral-3b-2512 | before | 30 | 37 % (11/30) | 22 %–54 % | 70 % (21/30) | 52 %–83 % | 1.93 | 11492 | 746 | 16 |
| mistralai/ministral-3b-2512 | after | 30 | 37 % (11/30) | 22 %–54 % | 63 % (19/30) | 46 %–78 % | 2.13 | 22617 | 619 | 18 |
| mistralai/ministral-3b-2512 | after-2 | 30 | 40 % (12/30) | 25 %–58 % | 73 % (22/30) | 56 %–86 % | 1.90 | 20682 | 557 | 18 |
| mistralai/ministral-3b-2512 | after-3 | 30 | 90 % (27/30) | 74 %–97 % | 90 % (27/30) | 74 %–97 % | 1.20 | 13670 | 291 | 12 |
| mistralai/ministral-3b-2512 | after-4 | 30 | 93 % (28/30) | 79 %–98 % | 100 % (30/30) | 89 %–100 % | 1.10 | 12538 | 281 | 11 |
| mistralai/ministral-3b-2512 | after-5 | 30 | 87 % (26/30) | 70 %–95 % | 100 % (30/30) | 89 %–100 % | 1.13 | 13470 | 293 | 12 |
| ALL | before | 90 | 12 % (11/90) | 7 %–21 % | 23 % (21/90) | 16 %–33 % | 2.64 | 16743 | 973 | 20 |
| ALL | after | 90 | 17 % (15/90) | 10 %–26 % | 31 % (28/90) | 22 %–41 % | 2.58 | 28871 | 1010 | 26 |
| ALL | after-2 | 90 | 22 % (20/90) | 15 %–32 % | 38 % (34/90) | 28 %–48 % | 2.46 | 28231 | 816 | 24 |
| ALL | after-3 | 90 | 40 % (36/90) | 30 %–50 % | 51 % (46/90) | 41 %–61 % | 2.19 | 26634 | 748 | 29 |
| ALL | after-4 | 90 | 43 % (39/90) | 34 %–54 % | 54 % (49/90) | 44 %–64 % | 2.08 | 25143 | 729 | 21 |
| ALL | after-5 | 90 | 40 % (36/90) | 30 %–50 % | 58 % (52/90) | 47 %–67 % | 2.08 | 26160 | 657 | 20 |

## Difference after − before

Newcombe hybrid score 95 % CI, two-sided Fisher exact p. The ALL row pools models and is descriptive only.

| model | Δ 1st try | 95 % CI | Fisher p | Δ final | 95 % CI | Fisher p |
|---|---|---|---|---|---|---|
| google/gemma-3-4b-it | +13 pts | -1 to +30 | 0.112 | +30 pts | +12 to +48 | 0.00194 |
| meta-llama/llama-3.2-3b-instruct | +0 pts | -11 to +11 | 1 | +0 pts | -11 to +11 | 1 |
| mistralai/ministral-3b-2512 | +0 pts | -23 to +23 | 1 | -7 pts | -29 to +17 | 0.785 |
| ALL | +4 pts | -6 to +15 | 0.525 | +8 pts | -5 to +20 | 0.315 |

## Final error class of failed runs

| model | sdk | autre | erreur incomprise | import/nom inexistant | mauvais résultat | signature/arguments |
|---|---|---|---|---|---|---|
| google/gemma-3-4b-it | before | 2 | 4 | 1 | 0 | 23 |
| google/gemma-3-4b-it | after | 5 | 1 | 4 | 7 | 4 |
| google/gemma-3-4b-it | after-2 | 6 | 0 | 4 | 7 | 1 |
| google/gemma-3-4b-it | after-3 | 14 | 0 | 2 | 0 | 2 |
| google/gemma-3-4b-it | after-4 | 9 | 0 | 0 | 6 | 0 |
| google/gemma-3-4b-it | after-5 | 9 | 0 | 2 | 4 | 0 |
| meta-llama/llama-3.2-3b-instruct | before | 10 | 7 | 1 | 0 | 12 |
| meta-llama/llama-3.2-3b-instruct | after | 16 | 4 | 1 | 1 | 8 |
| meta-llama/llama-3.2-3b-instruct | after-2 | 16 | 3 | 1 | 4 | 6 |
| meta-llama/llama-3.2-3b-instruct | after-3 | 16 | 4 | 2 | 1 | 0 |
| meta-llama/llama-3.2-3b-instruct | after-4 | 16 | 3 | 1 | 4 | 2 |
| meta-llama/llama-3.2-3b-instruct | after-5 | 14 | 3 | 1 | 2 | 3 |
| mistralai/ministral-3b-2512 | before | 2 | 2 | 2 | 1 | 2 |
| mistralai/ministral-3b-2512 | after | 3 | 1 | 0 | 4 | 3 |
| mistralai/ministral-3b-2512 | after-2 | 3 | 0 | 0 | 5 | 0 |
| mistralai/ministral-3b-2512 | after-3 | 2 | 0 | 0 | 1 | 0 |
| mistralai/ministral-3b-2512 | after-4 | 0 | 0 | 0 | 0 | 0 |
| mistralai/ministral-3b-2512 | after-5 | 0 | 0 | 0 | 0 | 0 |
| ALL | before | 14 | 13 | 4 | 1 | 37 |
| ALL | after | 24 | 6 | 5 | 12 | 15 |
| ALL | after-2 | 25 | 3 | 5 | 16 | 7 |
| ALL | after-3 | 32 | 4 | 4 | 2 | 2 |
| ALL | after-4 | 25 | 3 | 1 | 10 | 2 |
| ALL | after-5 | 23 | 3 | 3 | 6 | 3 |

## Final success per task

| task | model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|---|
| create_resource | google/gemma-3-4b-it | 0/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| create_resource | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 1/3 | 1/3 |
| create_resource | mistralai/ministral-3b-2512 | 1/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | google/gemma-3-4b-it | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| folder_share | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| folder_share | mistralai/ministral-3b-2512 | 3/3 | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 |
| list_all | google/gemma-3-4b-it | 0/3 | 1/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 3/3 | 1/3 | 1/3 |
| list_all | mistralai/ministral-3b-2512 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | google/gemma-3-4b-it | 0/3 | 1/3 | 1/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 1/3 | 1/3 | 2/3 |
| list_favorites | mistralai/ministral-3b-2512 | 3/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | google/gemma-3-4b-it | 0/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 1/3 |
| list_owned | mistralai/ministral-3b-2512 | 0/3 | 2/3 | 1/3 | 2/3 | 3/3 | 3/3 |
| not_found | google/gemma-3-4b-it | 0/3 | 2/3 | 0/3 | 0/3 | 3/3 | 1/3 |
| not_found | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 1/3 | 0/3 | 0/3 |
| not_found | mistralai/ministral-3b-2512 | 2/3 | 3/3 | 1/3 | 3/3 | 3/3 | 3/3 |
| read_password | google/gemma-3-4b-it | 0/3 | 0/3 | 1/3 | 0/3 | 0/3 | 0/3 |
| read_password | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 2/3 | 1/3 | 2/3 |
| read_password | mistralai/ministral-3b-2512 | 2/3 | 0/3 | 0/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | google/gemma-3-4b-it | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| share_group_update | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| share_group_update | mistralai/ministral-3b-2512 | 1/3 | 1/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | google/gemma-3-4b-it | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 2/3 |
| share_user_read | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| share_user_read | mistralai/ministral-3b-2512 | 3/3 | 1/3 | 3/3 | 2/3 | 3/3 | 3/3 |
| wrong_passphrase | google/gemma-3-4b-it | 0/3 | 0/3 | 1/3 | 0/3 | 0/3 | 0/3 |
| wrong_passphrase | meta-llama/llama-3.2-3b-instruct | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| wrong_passphrase | mistralai/ministral-3b-2512 | 3/3 | 1/3 | 2/3 | 3/3 | 3/3 | 3/3 |
