# sdk-agent-bench: before vs after

Settings found in the data: temperature=0.6, num_ctx=20480, max_tokens=16384, max_attempts=3, exec_timeout_s=60.0, api=openai, reset_mode=per-attempt, harness_version=3

## Per model and SDK version

| model | sdk | runs | 1st try | 95 % CI | final | 95 % CI | mean attempts | prompt tok | completion tok | median s |
|---|---|---|---|---|---|---|---|---|---|---|
| anthropic/claude-haiku-5.5 | before | 30 | 77 % (23/30) | 59 %–88 % | 100 % (30/30) | 89 %–100 % | 1.23 | 11228 | 1542 | 15 |
| anthropic/claude-haiku-5.5 | after | 30 | 90 % (27/30) | 74 %–97 % | 100 % (30/30) | 89 %–100 % | 1.10 | 17909 | 1187 | 14 |
| anthropic/claude-haiku-5.5 | after-2 | 30 | 90 % (27/30) | 74 %–97 % | 100 % (30/30) | 89 %–100 % | 1.10 | 18362 | 1213 | 13 |
| anthropic/claude-haiku-5.5 | after-3 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 17698 | 881 | 11 |
| anthropic/claude-haiku-5.5 | after-4 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 17754 | 883 | 11 |
| anthropic/claude-haiku-5.5 | after-5 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 18514 | 810 | 11 |
| anthropic/claude-sonnet-5.5 | before | 30 | 93 % (28/30) | 79 %–98 % | 100 % (30/30) | 89 %–100 % | 1.07 | 9608 | 902 | 18 |
| anthropic/claude-sonnet-5.5 | after | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 16226 | 722 | 27 |
| anthropic/claude-sonnet-5.5 | after-2 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 16638 | 700 | 15 |
| anthropic/claude-sonnet-5.5 | after-3 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 17698 | 541 | 14 |
| anthropic/claude-sonnet-5.5 | after-4 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 17754 | 556 | 15 |
| anthropic/claude-sonnet-5.5 | after-5 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 18514 | 442 | 14 |
| deepseek/deepseek-v4.1-flash | before | 30 | 83 % (25/30) | 66 %–93 % | 100 % (30/30) | 89 %–100 % | 1.17 | 6726 | 2263 | 20 |
| deepseek/deepseek-v4.1-flash | after | 30 | 93 % (28/30) | 79 %–98 % | 100 % (30/30) | 89 %–100 % | 1.07 | 11157 | 1585 | 23 |
| deepseek/deepseek-v4.1-flash | after-2 | 30 | 93 % (28/30) | 79 %–98 % | 100 % (30/30) | 89 %–100 % | 1.10 | 11853 | 2168 | 21 |
| deepseek/deepseek-v4.1-flash | after-3 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11450 | 998 | 16 |
| deepseek/deepseek-v4.1-flash | after-4 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11490 | 1246 | 16 |
| deepseek/deepseek-v4.1-flash | after-5 | 30 | 97 % (29/30) | 83 %–99 % | 100 % (30/30) | 89 %–100 % | 1.03 | 12444 | 1202 | 14 |
| moonshotai/kimi-k3.1-pro | before | 30 | 90 % (27/30) | 74 %–97 % | 100 % (30/30) | 89 %–100 % | 1.10 | 6055 | 2155 | 50 |
| moonshotai/kimi-k3.1-pro | after | 30 | 97 % (29/30) | 83 %–99 % | 100 % (30/30) | 89 %–100 % | 1.03 | 10359 | 1579 | 47 |
| moonshotai/kimi-k3.1-pro | after-2 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 10301 | 1626 | 48 |
| moonshotai/kimi-k3.1-pro | after-3 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 10985 | 1124 | 41 |
| moonshotai/kimi-k3.1-pro | after-4 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11021 | 1288 | 45 |
| moonshotai/kimi-k3.1-pro | after-5 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11511 | 971 | 34 |
| openai/gpt-6-luna | before | 30 | 80 % (24/30) | 63 %–90 % | 100 % (30/30) | 89 %–100 % | 1.23 | 6794 | 1222 | 16 |
| openai/gpt-6-luna | after | 30 | 77 % (23/30) | 59 %–88 % | 100 % (30/30) | 89 %–100 % | 1.23 | 12441 | 950 | 16 |
| openai/gpt-6-luna | after-2 | 30 | 80 % (24/30) | 63 %–90 % | 100 % (30/30) | 89 %–100 % | 1.20 | 12446 | 895 | 13 |
| openai/gpt-6-luna | after-3 | 30 | 93 % (28/30) | 79 %–98 % | 100 % (30/30) | 89 %–100 % | 1.07 | 11767 | 802 | 13 |
| openai/gpt-6-luna | after-4 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11036 | 677 | 12 |
| openai/gpt-6-luna | after-5 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11536 | 629 | 11 |
| openai/gpt-6.1-terra | before | 30 | 90 % (27/30) | 74 %–97 % | 100 % (30/30) | 89 %–100 % | 1.13 | 6222 | 864 | 36 |
| openai/gpt-6.1-terra | after | 30 | 90 % (27/30) | 74 %–97 % | 100 % (30/30) | 89 %–100 % | 1.10 | 11060 | 664 | 28 |
| openai/gpt-6.1-terra | after-2 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 10305 | 598 | 23 |
| openai/gpt-6.1-terra | after-3 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11001 | 497 | 22 |
| openai/gpt-6.1-terra | after-4 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11036 | 461 | 17 |
| openai/gpt-6.1-terra | after-5 | 30 | 100 % (30/30) | 89 %–100 % | 100 % (30/30) | 89 %–100 % | 1.00 | 11536 | 401 | 14 |
| ALL | before | 180 | 86 % (154/180) | 80 %–90 % | 100 % (180/180) | 98 %–100 % | 1.16 | 7772 | 1492 | 24 |
| ALL | after | 180 | 91 % (164/180) | 86 %–94 % | 100 % (180/180) | 98 %–100 % | 1.09 | 13192 | 1115 | 23 |
| ALL | after-2 | 180 | 94 % (169/180) | 89 %–97 % | 100 % (180/180) | 98 %–100 % | 1.07 | 13317 | 1200 | 18 |
| ALL | after-3 | 180 | 99 % (178/180) | 96 %–100 % | 100 % (180/180) | 98 %–100 % | 1.01 | 13433 | 807 | 16 |
| ALL | after-4 | 180 | 100 % (180/180) | 98 %–100 % | 100 % (180/180) | 98 %–100 % | 1.00 | 13349 | 852 | 15 |
| ALL | after-5 | 180 | 99 % (179/180) | 97 %–100 % | 100 % (180/180) | 98 %–100 % | 1.01 | 14009 | 743 | 14 |

## Difference after − before

Newcombe hybrid score 95 % CI, two-sided Fisher exact p. The ALL row pools models and is descriptive only.

| model | Δ 1st try | 95 % CI | Fisher p | Δ final | 95 % CI | Fisher p |
|---|---|---|---|---|---|---|
| anthropic/claude-haiku-5.5 | +13 pts | -6 to +32 | 0.299 | +0 pts | -11 to +11 | 1 |
| anthropic/claude-sonnet-5.5 | +7 pts | -6 to +21 | 0.492 | +0 pts | -11 to +11 | 1 |
| deepseek/deepseek-v4.1-flash | +10 pts | -7 to +28 | 0.424 | +0 pts | -11 to +11 | 1 |
| moonshotai/kimi-k3.1-pro | +7 pts | -8 to +23 | 0.612 | +0 pts | -11 to +11 | 1 |
| openai/gpt-6-luna | -3 pts | -24 to +17 | 1 | +0 pts | -11 to +11 | 1 |
| openai/gpt-6.1-terra | +0 pts | -17 to +17 | 1 | +0 pts | -11 to +11 | 1 |
| ALL | +6 pts | -1 to +12 | 0.139 | +0 pts | -2 to +2 | 1 |

## Final error class of failed runs

| model | sdk |  |
|---|---|
| anthropic/claude-haiku-5.5 | before |  |
| anthropic/claude-haiku-5.5 | after |  |
| anthropic/claude-haiku-5.5 | after-2 |  |
| anthropic/claude-haiku-5.5 | after-3 |  |
| anthropic/claude-haiku-5.5 | after-4 |  |
| anthropic/claude-haiku-5.5 | after-5 |  |
| anthropic/claude-sonnet-5.5 | before |  |
| anthropic/claude-sonnet-5.5 | after |  |
| anthropic/claude-sonnet-5.5 | after-2 |  |
| anthropic/claude-sonnet-5.5 | after-3 |  |
| anthropic/claude-sonnet-5.5 | after-4 |  |
| anthropic/claude-sonnet-5.5 | after-5 |  |
| deepseek/deepseek-v4.1-flash | before |  |
| deepseek/deepseek-v4.1-flash | after |  |
| deepseek/deepseek-v4.1-flash | after-2 |  |
| deepseek/deepseek-v4.1-flash | after-3 |  |
| deepseek/deepseek-v4.1-flash | after-4 |  |
| deepseek/deepseek-v4.1-flash | after-5 |  |
| moonshotai/kimi-k3.1-pro | before |  |
| moonshotai/kimi-k3.1-pro | after |  |
| moonshotai/kimi-k3.1-pro | after-2 |  |
| moonshotai/kimi-k3.1-pro | after-3 |  |
| moonshotai/kimi-k3.1-pro | after-4 |  |
| moonshotai/kimi-k3.1-pro | after-5 |  |
| openai/gpt-6-luna | before |  |
| openai/gpt-6-luna | after |  |
| openai/gpt-6-luna | after-2 |  |
| openai/gpt-6-luna | after-3 |  |
| openai/gpt-6-luna | after-4 |  |
| openai/gpt-6-luna | after-5 |  |
| openai/gpt-6.1-terra | before |  |
| openai/gpt-6.1-terra | after |  |
| openai/gpt-6.1-terra | after-2 |  |
| openai/gpt-6.1-terra | after-3 |  |
| openai/gpt-6.1-terra | after-4 |  |
| openai/gpt-6.1-terra | after-5 |  |
| ALL | before |  |
| ALL | after |  |
| ALL | after-2 |  |
| ALL | after-3 |  |
| ALL | after-4 |  |
| ALL | after-5 |  |

## Final success per task

| task | model | before | after | after-2 | after-3 | after-4 | after-5 |
|---|---|---|---|---|---|---|---|
| create_resource | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| create_resource | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| create_resource | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| create_resource | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| create_resource | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| create_resource | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| folder_share | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_all | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_favorites | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| list_owned | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| not_found | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| not_found | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| not_found | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| not_found | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| not_found | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| not_found | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| read_password | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| read_password | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| read_password | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| read_password | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| read_password | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| read_password | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_group_update | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| share_user_read | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wrong_passphrase | anthropic/claude-haiku-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wrong_passphrase | anthropic/claude-sonnet-5.5 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wrong_passphrase | deepseek/deepseek-v4.1-flash | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wrong_passphrase | moonshotai/kimi-k3.1-pro | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wrong_passphrase | openai/gpt-6-luna | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| wrong_passphrase | openai/gpt-6.1-terra | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
