# Test procedure template

One procedure per live test. Write it **before** running anything, get sign-off if the test touches production or a
third party, and keep it with the evidence.

---

## <Test name>: <finding it proves>
**Author / date:** ______   **Sign-off (if required):** ______   **Oplog task(s):** ______

### 1. Hypothesis
One sentence: "If X, then the client does Y, which shows Z."

### 2. Why we think it's true
- Code path: `File.cs:line` → `File.cs:line`
- Production state checked: toggles, remote config, packaging redirects (and how you checked)

### 3. Preconditions and scope
- Target build / version / host: ______
- Account: test account only; no customer data
- Touches production? Third parties? **Authorization:** ______
- Requests that will reach external systems (count them): ______

### 4. Safety design
- The PoC is harmless: it records names, lengths and prefixes, never full secrets; it answers 403, writes a marker file, pops calc, etc.
- Bind listeners to `127.0.0.1` only.
- No writes to production data stores (e.g. a liveness check that can't index anything).
- Values masked in console output and logs by default.

### 5. Steps: run A (the test)
1. Baseline snapshot (state you will restore).
2. Change: ______
3. Trigger: ______
4. Observe and record: ______ (times in local time **and** UTC)

### 6. Steps: run B (the control)
Same as A with exactly **one** variable changed: ______
Expected difference: ______

### 7. Pass / fail criteria
- **Confirmed** if: ______
- **Refuted** if: ______
- **Inconclusive** if: ______ (record it either way)

### 8. Evidence to collect
| Item | Contains secrets? | Destination |
|---|---|---|
| Listener / tool log | | |
| Screenshots (run A, run B) | | |
| App log excerpt | | |
| Hashes (`sha256sum` → SHA256SUMS.txt) | no | evidence folder |

### 9. Cleanup (tick each one when verified, not when "done")
- [ ] Config overrides removed
- [ ] Env vars removed (`reg query HKCU\Environment /v NAME` → not found)
- [ ] Test folders and throwaway keys deleted
- [ ] Hosts file / proxy rules / certificates reverted (or the retention decision recorded)
- [ ] App restored to its normal state (logout, version unchanged)
- [ ] Test artefacts in the target's systems removed (alerts, contexts, records)

### 10. Result
Outcome, times, counts, and the severity impact (see `severity_worksheet.md`).
