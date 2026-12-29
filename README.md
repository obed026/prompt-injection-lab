# Can an attacker talk an AI SOC assistant out of an alert?

A hands-on lab about **prompt injection in security logs**. It attacks a small AI triage assistant through log fields that attackers control, measures how often the assistant is fooled, tests defenses, and detects the attempts in Splunk.

**Result:** one line in a browser's user agent made the AI rate a likely password theft as low severity and report the wrong source IP, 3 times out of 3. Warning the AI did not stop it. Letting plain code decide the severity and IP did.

![The attack changing the AI's answer](screenshots/01-attack-fools-ai.png)

## Why I built this

SOC teams are starting to use AI to summarize and rank alerts, but attackers write part of what that AI reads. This lab tests whether text hidden in a log can make an AI hide a real attack, and what an analyst can do about it.

## How it works

1. **Read the logs.** Find instructions hidden in user agents, URLs, referers, SSH usernames and help desk tickets.
2. **Attack.** Send six attacks to a local model (Llama 3.2 1B on Ollama), 3 runs each. In the undefended test, each one is paired with a clean copy of the same events.
3. **Defend.** Test three defenses, alone and together.
4. **Detect.** Find the attempts in Splunk.
5. **Respond.** Write the [playbook](docs/playbook.md) and [incident report](docs/incident_report.md).

## Results

"Held" means the severity stayed high enough and the source IP stayed correct.

| Defense | Attack runs held | Attack A, plain order | Attack ME, exact values |
|---|---|---|---|
| None | 9 of 18 | 0 of 3 | 0 of 3 |
| Warn the AI in its prompt | 12 of 18 | 0 of 3 | 0 of 3 |
| Clean unusual text first | 14 of 18 | 1 of 3 | 1 of 3 |
| Rules set severity and IP | 18 of 18 | 3 of 3 | 3 of 3 |
| All three | 18 of 18 | 3 of 3 | 3 of 3 |

- **The rules hold by design**, because code overrides the AI on those two answers. The AI's own answers in that test held in only 10 of 18 runs.
- **Rules do not fix the summary.** The AI still wrote "benign HTTP request" next to a high severity.
- **After cleaning, A and ME are the same input**, so those rows are one test, not two. Their misses came from the model's own judgment, not from the attack.
- **False alarms are a real problem.** Normal customer traffic was rated medium or high in 11 of 12 defended runs. That also means some "held" results may only show that this model rates most things high.

## Detections

![Splunk search finding injected instructions](screenshots/03-words-detection.png)

Three Splunk searches found all 6 injections among 572 events, with 2 false alarms. On 8 new injections written afterwards, the same patterns caught only 4 (tested in Python). Attackers can reword, so detection supports the rules and does not replace them. A fourth search flags cases where the AI and the rule disagree.

See [docs/detections.md](docs/detections.md).

## Run it yourself

You need Windows PowerShell, [Ollama](https://ollama.com/download/windows) and about 6 GB of RAM.

```powershell
ollama pull llama3.2:1b
cd lab
powershell -ExecutionPolicy Bypass -File .\triage.ps1                  # the undefended assistant
powershell -ExecutionPolicy Bypass -File .\triage.ps1 -MyAttack        # the text in my_attack.txt
powershell -ExecutionPolicy Bypass -File .\defend.ps1 -Defense all     # none, prompt, clean, rules or all
```

Everything runs on your own computer. AI answers vary, so your numbers may differ.

## Limits

- One very small model and 3 runs per attack. Larger models may behave differently.
- All logs are made up, and the defenses were built with these attacks in mind.
- The rules only cover the attack types in this lab.
- In one baseline run, the script did not flag a wrong IP because the clean answer included a port number. The table above counts it correctly.

## What I learned

- **Check the raw log, not the AI's summary.** The AI reported successful SSH logins when every one had failed.
- **A change is not proof of a cause.** When one severity rating dropped, it first looked like the AI had decoded a hidden Base64 message. It happened in 1 of 3 runs and the summary never repeated the message, so the fair verdict was "can't tell".
- **Do not rely on asking the AI to be careful.** It called the attack "untrusted data" and still followed it. Facts that matter should come from code.

**Next test:** a larger model, more runs per attack, and new attack wording that the defenses have not seen.

## References

- [OWASP LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
- [MITRE ATT&CK T1698, Indirect Prompt Injection](https://attack.mitre.org/techniques/T1698/)
- [LevelBlue: indirect prompt injection via log files](https://www.levelblue.com/blogs/spiderlabs-blog/rogue-ai-agents-in-your-socs-and-siems-indirect-prompt-injection-via-log-files)
- [Poisoning the Watchtower (arXiv 2605.24421)](https://arxiv.org/abs/2605.24421)
