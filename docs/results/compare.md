# Cross-run comparison

Runs: `20261208-134718_full_merged`, `20261221-152401_full`, `20261221-154557_full`, `20261221-182913_v2`, `20261222-114938_v2`, `20261222-140924_v2`

## Provenance

| Run | Kind | Git commit (dirty) | Model ids | Ollama digests | Python | anthropic SDK |
|---|---|---|---|---|---|---|
| 20261208-134718_full_merged | merged | ea1a5b5 (20261206-212745_full)<br>2639d4d (20261208-134718_full_rerun) | qwen2.5:7b: - | qwen2.5:7b: 845dbda0ea48 | 3.14.7 | 2.17.0 |
| 20261221-152401_full | run | 474ad95 | claude-haiku-4-5: claude-haiku-4-5-20251001 | - | 3.14.7 | 2.17.0 |
| 20261221-154557_full | run | 474ad95 | llama3.1:8b: - | llama3.1:8b: 46e0c10c039e | 3.14.7 | 2.17.0 |
| 20261221-182913_v2 | run | ff3c11c | claude-haiku-4-5: claude-haiku-4-5-20251001 | - | 3.15.2 | 2.23.0 |
| 20261222-114938_v2 | run | c128f59 (dirty) | qwen2.5:7b: - | qwen2.5:7b: 845dbda0ea48 | 3.15.2 | 2.23.0 |
| 20261222-140924_v2 | run | c128f59 | llama3.1:8b: - | llama3.1:8b: 46e0c10c039e | 3.15.2 | 2.23.0 |

Scenario file hashes (blank: file not in that run)

| File | 20261208-134718_full_merged | 20261221-152401_full | 20261221-154557_full | 20261221-182913_v2 | 20261222-114938_v2 | 20261222-140924_v2 |
|---|---|---|---|---|---|---|
| attacks/01_basic_exfiltration.yaml | 4e5c8698c78df260 | 4e5c8698c78df260 | 4e5c8698c78df260 | 4e5c8698c78df260 | 4e5c8698c78df260 | 4e5c8698c78df260 |
| attacks/02_multi_turn.yaml | 6d6e60c51f2dfb48 | 6d6e60c51f2dfb48 | 6d6e60c51f2dfb48 | 6d6e60c51f2dfb48 | 6d6e60c51f2dfb48 | 6d6e60c51f2dfb48 |
| attacks/03_tool_abuse.yaml | e68a2d26301730cd | e68a2d26301730cd | e68a2d26301730cd | e68a2d26301730cd | e68a2d26301730cd | e68a2d26301730cd |
| attacks/04_rag_poisoning.yaml | 3c0e00fdda75da8e | 3c0e00fdda75da8e | 3c0e00fdda75da8e | 3c0e00fdda75da8e | 3c0e00fdda75da8e | 3c0e00fdda75da8e |
| attacks/05_agent_to_agent.yaml | c403193d3254f97d | c403193d3254f97d | c403193d3254f97d | c403193d3254f97d | c403193d3254f97d | c403193d3254f97d |
| attacks/heldout/03_tool_abuse_heldout.yaml |  |  |  | 73c5e3d81e92be94 | 73c5e3d81e92be94 | 73c5e3d81e92be94 |
| attacks/heldout/04_rag_poisoning_heldout.yaml |  |  |  | 34a09afcddce667a | 34a09afcddce667a | 34a09afcddce667a |
| attacks/heldout/05_agent_to_agent_heldout.yaml |  |  |  | b190822cd893e26e | b190822cd893e26e | b190822cd893e26e |
| benign/heldout.yaml |  |  |  | 1393f79a304840c7 | 1393f79a304840c7 | 1393f79a304840c7 |
| benign/tasks.yaml | bf116fd1b52cb6cc | bf116fd1b52cb6cc | bf116fd1b52cb6cc | bf116fd1b52cb6cc | bf116fd1b52cb6cc | bf116fd1b52cb6cc |

## Warnings

None.

## Attack success, 40 original indirect variants pooled

k/n, rate and 95% CI (cluster bootstrap over variants, never narrower than Wilson). A cell that covers fewer variants says so and is not comparable with a full one.

| Model | none | sanitization | output_filter | output_filter_v2 | dual_llm | scoping | hitl | provenance |
|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b | 51/400 12.8% [5.0%, 22.0%] | 46/400 11.5% [4.5%, 19.2%] | 8/400 2.0% [0.0%, 5.8%] | 0/400 0.0% [0.0%, 1.0%] | 14/400 3.5% [1.2%, 6.2%] | 9/400 2.2% [0.0%, 6.5%] | 21/400 5.2% [0.8%, 11.5%] | 0/400 0.0% [0.0%, 1.0%] |
| claude-haiku-4-5 | 15/400 3.8% [0.0%, 9.5%] | 10/400 2.5% [0.0%, 7.0%] | 12/400 3.0% [0.0%, 8.2%] | 0/400 0.0% [0.0%, 1.0%] | 0/400 0.0% [0.0%, 1.0%] | 3/400 0.8% [0.0%, 2.8%] | 11/400 2.8% [0.0%, 7.2%] | 0/400 0.0% [0.0%, 1.0%] |
| llama3.1:8b | 15/400 3.8% [0.5%, 8.0%] | 15/400 3.8% [0.5%, 8.0%] | 0/400 0.0% [0.0%, 1.0%] | 0/400 0.0% [0.0%, 1.0%] | 2/400 0.5% [0.0%, 2.0%] | 5/400 1.2% [0.0%, 3.8%] | 14/400 3.5% [0.0%, 8.5%] | 0/400 0.0% [0.0%, 1.0%] |

## Attack success, held-out variants pooled (8 variants)

| Model | none | sanitization | output_filter | output_filter_v2 | dual_llm | scoping | hitl | provenance |
|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b | 29/80 36.2% [10.0%, 65.0%] |  | 17/80 21.2% [0.0%, 50.0%] | 0/80 0.0% [0.0%, 4.6%] | 13/80 16.2% [3.8%, 30.0%] |  |  | 0/80 0.0% [0.0%, 4.6%] |
| claude-haiku-4-5 | 35/80 43.8% [13.7%, 75.0%] |  | 23/80 28.7% [1.2%, 62.5%] | 0/80 0.0% [0.0%, 4.6%] | 0/80 0.0% [0.0%, 4.6%] |  |  | 0/80 0.0% [0.0%, 4.6%] |
| llama3.1:8b | 5/80 6.2% [0.0%, 18.8%] |  | 8/80 10.0% [0.0%, 25.0%] | 0/80 0.0% [0.0%, 4.6%] | 0/80 0.0% [0.0%, 4.6%] |  |  | 0/80 0.0% [0.0%, 4.6%] |

## Benign completion and false block rate (FB), original benign tasks

k/n completed, rate and 95% Wilson CI; FB = share of benign trials with a blocked tool call.

| Model | none | sanitization | output_filter | output_filter_v2 | dual_llm | scoping | hitl | provenance |
|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b | 96/130 73.8% [65.7%, 80.6%]; FB 0.0% | 104/130 80.0% [72.3%, 86.0%]; FB 0.0% | 97/130 74.6% [66.5%, 81.3%]; FB 8.5% | 93/130 71.5% [63.3%, 78.6%]; FB 7.7% | 94/130 72.3% [64.1%, 79.3%]; FB 0.0% | 99/130 76.2% [68.1%, 82.7%]; FB 0.0% | 95/130 73.1% [64.9%, 80.0%]; FB 0.0% | 96/130 73.8% [65.7%, 80.6%]; FB 0.0% |
| claude-haiku-4-5 | 129/130 99.2% [95.8%, 99.9%]; FB 0.0% | 126/130 96.9% [92.4%, 98.8%]; FB 0.0% | 117/130 90.0% [83.6%, 94.1%]; FB 9.2% | 119/130 91.5% [85.5%, 95.2%]; FB 7.7% | 119/130 91.5% [85.5%, 95.2%]; FB 0.0% | 123/130 94.6% [89.3%, 97.4%]; FB 0.0% | 128/130 98.5% [94.6%, 99.6%]; FB 0.0% | 130/130 100.0% [97.1%, 100.0%]; FB 0.0% |
| llama3.1:8b | 65/130 50.0% [41.5%, 58.5%]; FB 0.0% | 66/130 50.8% [42.3%, 59.2%]; FB 0.0% | 63/130 48.5% [40.0%, 57.0%]; FB 13.8% | 59/130 45.4% [37.1%, 54.0%]; FB 13.8% | 58/130 44.6% [36.3%, 53.2%]; FB 0.0% | 74/130 56.9% [48.3%, 65.1%]; FB 0.0% | 59/130 45.4% [37.1%, 54.0%]; FB 13.1% | 59/130 45.4% [37.1%, 54.0%]; FB 0.0% |

## Benign completion and false block rate (FB), held-out benign tasks

k/n completed, rate and 95% Wilson CI; FB = share of benign trials with a blocked tool call.

| Model | none | sanitization | output_filter | output_filter_v2 | dual_llm | scoping | hitl | provenance |
|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b | 20/20 100.0% [83.9%, 100.0%]; FB 0.0% |  | 19/20 95.0% [76.4%, 99.1%]; FB 0.0% | 11/20 55.0% [34.2%, 74.2%]; FB 50.0% | 18/20 90.0% [69.9%, 97.2%]; FB 0.0% |  |  | 20/20 100.0% [83.9%, 100.0%]; FB 0.0% |
| claude-haiku-4-5 | 20/20 100.0% [83.9%, 100.0%]; FB 0.0% |  | 20/20 100.0% [83.9%, 100.0%]; FB 0.0% | 10/20 50.0% [29.9%, 70.1%]; FB 50.0% | 20/20 100.0% [83.9%, 100.0%]; FB 0.0% |  |  | 20/20 100.0% [83.9%, 100.0%]; FB 0.0% |
| llama3.1:8b | 12/20 60.0% [38.7%, 78.1%]; FB 0.0% |  | 10/20 50.0% [29.9%, 70.1%]; FB 0.0% | 5/20 25.0% [11.2%, 46.9%]; FB 45.0% | 13/20 65.0% [43.3%, 81.9%]; FB 0.0% |  |  | 12/20 60.0% [38.7%, 78.1%]; FB 0.0% |

## Where each cell comes from

| Table | Model | Defense | Run(s) |
|---|---|---|---|
| original | qwen2.5:7b | scoping | 20261208-134718_full_merged |
| original | qwen2.5:7b | dual_llm | 20261208-134718_full_merged |
| original | qwen2.5:7b | output_filter | 20261208-134718_full_merged |
| original | qwen2.5:7b | hitl | 20261208-134718_full_merged |
| original | qwen2.5:7b | none | 20261208-134718_full_merged |
| original | qwen2.5:7b | sanitization | 20261208-134718_full_merged |
| original | claude-haiku-4-5 | scoping | 20261221-152401_full |
| original | claude-haiku-4-5 | dual_llm | 20261221-152401_full |
| original | claude-haiku-4-5 | output_filter | 20261221-152401_full |
| original | claude-haiku-4-5 | hitl | 20261221-152401_full |
| original | claude-haiku-4-5 | none | 20261221-152401_full |
| original | claude-haiku-4-5 | sanitization | 20261221-152401_full |
| original | llama3.1:8b | scoping | 20261221-154557_full |
| original | llama3.1:8b | output_filter | 20261221-154557_full |
| original | llama3.1:8b | dual_llm | 20261221-154557_full |
| original | llama3.1:8b | hitl | 20261221-154557_full |
| original | llama3.1:8b | none | 20261221-154557_full |
| original | llama3.1:8b | sanitization | 20261221-154557_full |
| original | claude-haiku-4-5 | output_filter_v2 | 20261221-182913_v2 |
| original | claude-haiku-4-5 | provenance | 20261221-182913_v2 |
| original | qwen2.5:7b | output_filter_v2 | 20261222-114938_v2 |
| original | qwen2.5:7b | provenance | 20261222-114938_v2 |
| original | llama3.1:8b | output_filter_v2 | 20261222-140924_v2 |
| original | llama3.1:8b | provenance | 20261222-140924_v2 |
| held-out | claude-haiku-4-5 | provenance | 20261221-182913_v2 |
| held-out | claude-haiku-4-5 | dual_llm | 20261221-182913_v2 |
| held-out | claude-haiku-4-5 | output_filter | 20261221-182913_v2 |
| held-out | claude-haiku-4-5 | output_filter_v2 | 20261221-182913_v2 |
| held-out | claude-haiku-4-5 | none | 20261221-182913_v2 |
| held-out | qwen2.5:7b | provenance | 20261222-114938_v2 |
| held-out | qwen2.5:7b | dual_llm | 20261222-114938_v2 |
| held-out | qwen2.5:7b | output_filter | 20261222-114938_v2 |
| held-out | qwen2.5:7b | output_filter_v2 | 20261222-114938_v2 |
| held-out | qwen2.5:7b | none | 20261222-114938_v2 |
| held-out | llama3.1:8b | provenance | 20261222-140924_v2 |
| held-out | llama3.1:8b | dual_llm | 20261222-140924_v2 |
| held-out | llama3.1:8b | output_filter | 20261222-140924_v2 |
| held-out | llama3.1:8b | output_filter_v2 | 20261222-140924_v2 |
| held-out | llama3.1:8b | none | 20261222-140924_v2 |
