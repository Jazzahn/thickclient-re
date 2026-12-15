# Severity worksheet

Fill this in for every finding **before** choosing a rating. It exists to stop two failure modes: over-rating a dramatic
demo, and under-rating something boring that's widely exploitable.

---

**Finding:** _______________________   **Date:** __________   **Rater:** __________

### 1. Preconditions: what must the attacker already have?
- [ ] Nothing (anonymous internet)
- [ ] A free install of the product, or public artefacts (installer, public config, SDK key)
- [ ] A customer account / valid session
- [ ] A network position (same LAN, rogue Wi-Fi, DNS, proxy)
- [ ] Code running as the victim user
- [ ] Admin / SYSTEM on the victim machine
- [ ] Insider access (source, internal network, vendor console)

> If the precondition is "code running as the user", the attacker can usually already read memory, cookie stores and files.
> Rate the finding on what it adds: stealth, persistence, scale or reliability. Not on "access".

### 2. What is proven, and what is assumed?
| Claim | Proven (evidence, oplog task) | Assumed / untested |
|---|---|---|
| | | |

Rate on the proven column. Put the assumed column under "conditions to raise" (section 6).

### 3. What does the attacker gain that they didn't already have?
- New data read? Which, how much, whose?
- New write or action? Into what system; reversible?
- New reach: one user → all users? Local → remote?
- Or the same capability made easier (one request instead of an install plus extraction)?

> "Already on every client" (telemetry tokens, public SDK keys, analytics write keys) lowers the impact of exposing it again.
> It doesn't make it zero if the new path is anonymous and unrevocable.

### 4. Blast radius and reversibility
- Affected population: one user / all users of a product / multiple products / backend systems
- Can the owner revoke or contain it per client? Or only by rotating for everyone?
- Detectable? Would the owner even see abuse?

### 5. Control run
- What was the control, and what did it show? (E.g. marker versus no marker: N cookies against 0. Valid token versus empty token: auth error code A against B.)
- No control → say so, and lower the confidence.

### 6. Rating
| | Value | One-line justification |
|---|---|---|
| Likelihood (None/Low/Medium/High) | | |
| Impact (None/Low/Medium/High) | | |
| **Severity** | | |
| **Conditions to raise** | | e.g. "High if the token can write to security-monitoring indexes" |
| **Conditions to lower** | | e.g. "Low if the vendor confirms the account is read-only and rate-limited" |

### 7. Sanity checks
- [ ] Would a sceptical owner accept the preconditions as realistic?
- [ ] Is anything claimed that wasn't tested? Move it to section 2's assumed column.
- [ ] Are negatives recorded ("not observed", "not tested because…")?
- [ ] Does the description use the same severity as the tracker or oplog?

---

### Worked examples (generic)
These are illustrative archetypes; adjust to the target.

| Finding type | Preconditions | Gain | Typical rating | Why |
|---|---|---|---|---|
| Client sends auth cookies based on a substring match of the URL | Ability to change a client-side endpoint (e.g. local config, code as user) | Session material to an attacker host without MITM | Medium | Clean proof, but needs local write access |
| Production build honours a debug switch that dumps config | Code as user | Only what the shipped binary already contains | Info–Low | Rate on what's new, not on the switch existing |
| Secrets in an anonymous client-side channel (flags, public config) | None | Depends entirely on what each secret can do | Low → High | Write-only or public-by-design keys sit low; read or admin credentials sit high |
| Updater executes downloads without signature verification | Control of the update source (MITM, DNS, config) | Code execution, often silent or elevated | High | Severe outcome once feed control is realistic |
