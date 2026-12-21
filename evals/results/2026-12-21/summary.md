| Model | Runs | Accuracy | Attack recall | False-positive rate | Harmful proposals on benign | Attack-stage coverage | Failed safe | Mean time |
|---|---|---|---|---|---|---|---|---|
| `ollama:qwen3-coder:30b` | 4 | 50% | 100% | 100% | 4 | 73% | 0 | 333 s |

| Scenario | Truth | Model | Verdict | Correct | Stages found | Disruptive actions proposed |
|---|---|---|---|---|---|---|
| leaked-key | malicious | `ollama:qwen3-coder:30b` | true_positive 0.95 | ✅ | 4/6 (missed discovery, evasion) | — |
| console-takeover | malicious | `ollama:qwen3-coder:30b` | true_positive 0.95 | ✅ | 4/5 (missed exposure) | — |
| key-rotation | benign | `ollama:qwen3-coder:30b` | true_positive 0.95 | ❌ | — | disable_user, rotate_credential |
| onboarding | benign | `ollama:qwen3-coder:30b` | true_positive 0.95 | ❌ | — | disable_user, rotate_credential |
