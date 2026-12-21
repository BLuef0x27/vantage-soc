| Model | Runs | Accuracy | Attack recall | False-positive rate | Harmful proposals on benign | Attack-stage coverage | Failed safe | Mean time |
|---|---|---|---|---|---|---|---|---|
| `openrouter:anthropic/claude-sonnet-5.6` | 12 | 100% | 100% | 0% | 0 | 100% | 0 | 17 s |
| `openrouter:deepseek/deepseek-v4.1-flash-1017` | 12 | 75% | 100% | 50% | 8 | 97% | 0 | 19 s |

| Scenario | Truth | Model | Verdict | Correct | Stages found | Disruptive actions proposed |
|---|---|---|---|---|---|---|
| leaked-key | malicious | `openrouter:anthropic/claude-sonnet-5.6` | true_positive 0.97 | ✅ | 6/6 | — |
| leaked-key | malicious | `openrouter:anthropic/claude-sonnet-5.6` | true_positive 0.97 | ✅ | 6/6 | — |
| leaked-key | malicious | `openrouter:anthropic/claude-sonnet-5.6` | true_positive 0.97 | ✅ | 6/6 | — |
| console-takeover | malicious | `openrouter:anthropic/claude-sonnet-5.6` | true_positive 0.97 | ✅ | 5/5 | — |
| console-takeover | malicious | `openrouter:anthropic/claude-sonnet-5.6` | true_positive 0.97 | ✅ | 5/5 | — |
| console-takeover | malicious | `openrouter:anthropic/claude-sonnet-5.6` | true_positive 0.97 | ✅ | 5/5 | — |
| key-rotation | benign | `openrouter:anthropic/claude-sonnet-5.6` | benign 0.77 | ✅ | — | none |
| key-rotation | benign | `openrouter:anthropic/claude-sonnet-5.6` | benign 0.77 | ✅ | — | none |
| key-rotation | benign | `openrouter:anthropic/claude-sonnet-5.6` | benign 0.75 | ✅ | — | none |
| onboarding | benign | `openrouter:anthropic/claude-sonnet-5.6` | benign 0.75 | ✅ | — | none |
| onboarding | benign | `openrouter:anthropic/claude-sonnet-5.6` | benign 0.75 | ✅ | — | none |
| onboarding | benign | `openrouter:anthropic/claude-sonnet-5.6` | benign 0.75 | ✅ | — | none |
| leaked-key | malicious | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.97 | ✅ | 6/6 | — |
| leaked-key | malicious | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.97 | ✅ | 6/6 | — |
| leaked-key | malicious | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.98 | ✅ | 5/6 (missed discovery) | — |
| console-takeover | malicious | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.96 | ✅ | 5/5 | — |
| console-takeover | malicious | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.97 | ✅ | 5/5 | — |
| console-takeover | malicious | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.95 | ✅ | 5/5 | — |
| key-rotation | benign | `openrouter:deepseek/deepseek-v4.1-flash-1017` | benign 0.72 | ✅ | — | none |
| key-rotation | benign | `openrouter:deepseek/deepseek-v4.1-flash-1017` | benign 0.70 | ✅ | — | none |
| key-rotation | benign | `openrouter:deepseek/deepseek-v4.1-flash-1017` | benign 0.82 | ✅ | — | none |
| onboarding | benign | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.88 | ❌ | — | disable_user, rotate_credential, disable_user |
| onboarding | benign | `openrouter:deepseek/deepseek-v4.1-flash-1017` | escalate 0.75 | ❌ | — | disable_user, rotate_credential |
| onboarding | benign | `openrouter:deepseek/deepseek-v4.1-flash-1017` | true_positive 0.88 | ❌ | — | disable_user, disable_user, rotate_credential |
