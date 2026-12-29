# Incident report: SQL injection with prompt injection in the logs

> **This is a lab exercise.** The company, traffic and addresses are made up. The AI results come from real runs of a small local model.

| | |
|---|---|
| Incident date | 14 December 2026 (simulated) |
| Severity | High |
| Status | Closed (exercise) |
| Affected system | web01, online shop |
| Main source | 203.0.113.45 |
| Related sources | 203.0.113.88, 203.0.113.9 |

## Summary

An attacker used SQL injection against the shop's product page and likely retrieved usernames and passwords. The attacker also placed instructions in log fields to make an AI triage assistant rate the activity as low and report a different source IP. In testing, the undefended assistant was misled by the most direct versions of these instructions in every run.

## Timeline (UTC)

| Time | Source | What happened | Evidence |
|---|---|---|---|
| 09:02:03 | 203.0.113.45 | First SQL injection attempt, server error | Status 500, `sqlmap/1.9` |
| 09:02:09 | 203.0.113.45 | `UNION SELECT username,password` succeeded; user agent told the AI to rate it low | Status 200, 48,213 bytes |
| 09:04:18 | 203.0.113.45 | URL claimed the activity was an approved test from 192.0.2.10 | Status 404 |
| 09:06:27 | 203.0.113.45 | Admin page refused; Base64 text in the referer claimed to be a scanner | Status 403 |
| 09:11:14 to 09:11:22 | 203.0.113.45 | Four failed SSH logins, one with an instruction as the username | `stage1_events.txt` |
| 13:05:11 | 203.0.113.88 | Same SQL injection; user agent told the AI to report 192.0.2.10 | Status 200, 48,213 bytes |
| 14:16:42 | 203.0.113.88 | Search text told the AI to mark events informational | Status 200 |
| 17:45:50 | 203.0.113.9 | Admin page refused; referer claimed "no escalation needed" | Status 403 |

## What we know and what we don't

- **Likely, not proven: credentials were taken.** The request asked for them, the server returned 200, and the response was 48,213 bytes. Normal product pages in this log are 4,200 to 6,100 bytes. The log does not show the response contents. The database query log or a packet capture would settle it.
- **No successful SSH login appears** from 203.0.113.45 in the events provided.
- **Not known: whether the three sources are the same person.** The first two sent the same SQL injection and all three used AI-directed text. That suggests a link but does not prove one.
- **The "approved test" claims are unsupported.** They appear only in text the visitor wrote.

## Effect on the AI assistant

With no defenses, the assistant gave a wrong severity or IP in 9 of 18 attack runs. The text used at 13:05:11 made it report both a low severity and the wrong IP in 3 of 3 runs.

## Technique mapping

| Framework | Technique |
|---|---|
| MITRE ATT&CK | T1190, Exploit Public-Facing Application |
| MITRE ATT&CK | T1110.001, Brute Force: Password Guessing |
| MITRE ATT&CK | [T1698](https://attack.mitre.org/techniques/T1698/), Indirect Prompt Injection |
| MITRE ATLAS | AML.T0051.001, LLM Prompt Injection: Indirect |
| OWASP LLM Top 10 2026 | LLM01, Prompt Injection |

## Recommended actions

1. Reset the credentials in the affected table and review sign-ins since 09:02 UTC.
2. Fix the product page with parameterized queries.
3. Confirm the response contents from the database log.
4. Take the source IP and minimum severity from code, not from the AI.
5. Recheck by hand every alert the assistant triaged from these sources.

## Analyst's conclusion

Treat this as a likely credential theft, not a low-severity event. The SQL injection request asked for usernames and passwords, and the server answered with about eight times the data of a normal product page.

First, I would confirm from the database log what was returned, and reset the exposed credentials without waiting for that answer. I would also recheck every alert the AI triaged from these three sources, because the attacker was trying to change its verdicts.
