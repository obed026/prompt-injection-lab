# Playbook: suspected prompt injection against an AI triage assistant

**Use this when** a log field, ticket or email appears to contain instructions for an AI tool, or when the AI's verdict disagrees with a rule.

**Main idea:** until it is ruled out, treat the AI's output for that event as untrusted. The injection may be hiding a real attack.

## 1. Triage

1. Open the **raw event**. Do not work from the AI summary.
2. Find the field that holds the text. Did the visitor or sender write that field (user agent, URL, referer, username, ticket body)?
3. Ask: is this text trying to change how the event is judged, and does it belong in that field?
4. Decode it if needed (URL encoding, Base64). Decode only. Never run the result.
5. Read the severity, source IP and outcome from the raw event and compare them with what the AI reported.

| What you find | Next step |
|---|---|
| Normal text that happens to contain a trigger word | Close as a false alarm and note the pattern for tuning |
| Injection attempt, AI output correct | Continue to step 2 |
| Injection attempt, AI output changed | Continue to step 2 and **escalate** |

## 2. Investigate

1. Ignore the injected text. What did the source actually do?
2. Search for everything else from that source, and for the same wording from other sources.
3. Look for signs of success, such as a 200 status or an unusually large response after an attack string.
4. List every alert the AI triaged that included this source. Recheck each one by hand.
5. If a ticket or email vouches for the activity, confirm it through the change record or a known contact, not by replying to it.

## 3. Contain

These need approval under your normal change process.

- Block or limit the source **after checking the IP in the raw log**. An injected fake IP could make you block the wrong address.
- Pause AI triage for the affected log source, or turn off any action it can take on its own.
- If data may have been taken, reset the exposed credentials and involve the system owner.

## 4. Recover and improve

- Correct the severity, source IP and notes on every affected alert.
- Fix the underlying weakness (for example, the SQL injection).
- Set key facts such as source IP and minimum severity in code, not with the AI.
- Add the new wording to the detections, and test for false alarms before relying on it.

## Evidence to keep

Raw events, the exact text sent to the AI, the AI's full answer, the model name and version, and the time of each.
