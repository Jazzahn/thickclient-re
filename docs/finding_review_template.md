# Finding review / remediation meeting prep

Use this when a finding goes to the owning teams for a severity, remediation and closure discussion.

---

## 0. Settle before the meeting
- Does the tracker severity match the current oplog rating? If it changed, be ready to explain why.
- Does each ticket cover every affected credential, component or product? Are any related items missing from the tracker?
- Which teams own each piece? Make sure they're invited (sibling products too).
- Redact every evidence file you might show. Masked prefixes are enough to identify a value.

## 1. One-paragraph explanation
What it is, how it's reached, what was proven. No jargon the owners won't share.

## 2. Evidence table
| Step | When (local time) | Result | Oplog task |
|---|---|---|---|

**Deliberately not done** (and why): ______
**Our test traffic** (so owners can exclude it when hunting for abuse): source host, times, request counts.

## 3. Severity
Per-component table: what it allows; already exposed elsewhere?; realistic rating; conditions to raise or lower.
(From `severity_worksheet.md`.) Have a short answer ready for "why not higher?" and "why not lower?".

## 4. Likely questions
- *Isn't that component public by design?* Separate the public thing from what it gives access to.
- *Can we mitigate with configuration (targeting, allowlists, flags)?* Say whether the control is client-supplied.
- *Did you access data?* State exactly what was and wasn't touched.
- *Has anyone abused it?* Name the logs and dashboards the owner should check, and our traffic to exclude.
- *Since when?* Point to the owner's audit logs; we usually can't tell from the client.
- *Can we just rotate?* Only after the exposure path is closed; otherwise the new value leaks the same way.

## 5. Remediation
| Horizon | Action | Owner | Date |
|---|---|---|---|
| Interim (by the due date) | Containment, monitoring, removing unused items, restricting scope | | |
| Full fix | Architectural change (server-side proxy, signing, removing secrets from clients) | | |
| Gap | Risk exception with an expiry date, if the full fix misses the due date | | |

## 6. Closure criteria (what the retest checks)
1. The exposure path is closed: re-run the original PoC and get the expected negative result.
2. Old credentials or artefacts are revoked: tested where we're authorized; written confirmation where we aren't.
3. Replacements aren't exposed anywhere a client can reach (binaries, config, flags, command lines, traffic).
4. Interim controls are evidenced, plus an approved exception, if the full fix is deferred.
5. Close each ticket on its own component.
