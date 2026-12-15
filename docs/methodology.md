# Thick-client review methodology

Distilled from desktop-client engagements on modern and legacy .NET stacks. The examples are illustrative; the patterns
are ones that produced real findings.

---

## 1. Workflow

| Step | Do | Why |
|---|---|---|
| 0. Classify | Runtime, packaging, updater, config sources, flag sources, sibling products sharing a backend | Decides your tools. Managed code (.NET/Java) means code review, not assembly reversing |
| 1. Cheap coverage | `dotnet/dump_meta.py` over every assembly; extract embedded config resources; run `dotnet/sink_grep.py` | URLs, keys, env var names, SDK keys and the shape of the app, in minutes |
| 2. Decompile | `dotnet/decomp_all.sh <app> <out>` (start with what step 1 flagged) | Greppable source |
| 3. Sink triage | `dotnet/src_sinks.py <out> --tier 1 --max 0`, then read | Candidates, ranked |
| 4. Trace sources | For each sink, ask who controls the input; follow it to config, flags, server responses, files, env | Most bugs are an OK sink fed by an input the attacker can write |
| 5. Trust map | List every input, its writer, and the precedence order | One user-writable layer at the top of the order multiplies every other finding |
| 6. Check production state | Feature toggles, live remote config, packaging redirects | Don't design a test around a feature that's off in prod |
| 7. Prove with a control | Minimal harmless PoC plus a control run that changes one variable | The control is what makes the result defensible |
| 8. Rate honestly | `docs/severity_worksheet.md` | Prerequisites and "new versus already exposed" decide severity, not drama |
| 9. Record negatives | What you expected and didn't find | Saves the next tester time and stops over-claiming |

---

## 2. Bug patterns that paid off

### 2.1 Find the safe helper, then find who doesn't call it
Once developers have written the safe version somewhere, every place without it is probably a bug.
- One URL launcher checks the scheme; another calls `Launcher.OpenAsync(href)` on server-supplied HTML.
- Most log lines run identifiers through a `Redact(...)` helper; a few log the raw value.
- **How:** grep for the helper (`Mask`, `Sanitize`, `Validate`, `IsAllowed`, `Escape`), then for the raw operation it wraps, and diff the call sites.

### 2.2 String matching used as a security decision
`Contains` / `StartsWith` / `EndsWith` / `IndexOf` on a URL, host, certificate subject or path is almost always bypassable.
- `uri.Contains(cookieDomain)` deciding where session cookies go: `wss://attacker/?x=.company.com` receives them.
- `certificate.Subject.Contains("O=Example Corp")` overriding certificate validation: anyone can mint that subject.
- `downloadUrl.Contains("company.com")` as the allowlist for an installer that runs silently.
- **What correct looks like:** parse with `Uri`, require the scheme, and compare `Host` exactly or with a dot boundary (`host == d || host.EndsWith("." + d)`).

### 2.3 Validation that only looks like validation
Read the body of every `Verify*` / `Validate*` / `Check*` / `*Signature*`.
- A "signature check" that only tests whether the file is a valid PE, or that the signature block exists.
- A certificate callback that returns `true` on every path, or pinning that only applies if a key list was downloaded first.
- `catch { return true; }`: fail-open.
- Conditions that can never be true, which silently disable a check.

### 2.4 Configuration is attack surface
- Map the load order (built-in → remote → local file → env vars) and find the last writer. If a user-writable file or env var wins, every URL and toggle is attacker-controlled for code running as the user.
- Production builds that honour debug env switches (cookie logging, config dumps, alternate environments).
- Dev features (devtools, inspectable webviews) switched off only by remote config. Check whether disabling remote config turns them back on.
- **Client-side SDK keys are public by design** (feature-flag mobile keys, analytics write keys, RUM tokens), so anything they serve is public.

### 2.5 Updaters and plugin loaders
For any download → execute or load path, check:
- where the URL comes from;
- how its host is checked;
- whether the payload's signature is verified;
- where it's written (is that user-writable?);
- when it runs (elevated? silently? before login?).

Bundled update frameworks (Sparkle-style) are often configured with verification disabled.

### 2.6 Secrets: "embedded" isn't the same as "exposed"
For each credential:
1. Was it already on every client? Telemetry tokens have to be.
2. What can it do: read, write or administer?
3. Who can get it, and does the new path make that easier?

A write-only telemetry token that every client must hold is Medium at most. The same channel serving an admin credential is High.

### 2.7 Sibling products
Shared backends, shared feature-flag projects and shared libraries mean a value that's "unused" in one app may be live in another. Search the siblings before concluding anything.

---

## 3. Mistakes to avoid (all made at least once)

| Mistake | Habit that prevents it |
|---|---|
| Claimed sensitive log lines reached central telemetry | Trace the data to its actual sink: logger → provider → destination |
| Designed a test around a feature disabled in prod | Check toggles and the live remote config first |
| Looked for an output file where the code said | Packaging (MSIX/ClickOnce) redirects paths; confirm live |
| Assumed an input arrived over websockets | Trace where data actually enters before claiming an attack surface |
| Called a credential "unused" and guessed its privilege | Check sibling products; decompile the consumer before rating |
| Rated a token by what was possible | Rate what's proven; write down the conditions for raising the rating |

All of these come from inferring runtime behaviour from code. Static analysis finds candidates; dynamic checks settle them.

---

## 4. Triage tips for the scanners
- **A hit is a question.** Example: a bundled library's `ServerCertificateCustomValidationCallback = (...) => true` inside an `if (<option>)`. Find whether the app ever sets that option before reporting anything.
- **Third-party libraries** are excluded by default. Re-include them (`--exclude NONE`) when the app configures them: updaters, feature-flag SDKs, embedded browsers. The bug is usually in the configuration.
- **Obfuscated control flow** (`short num = -6287; switch (num2 == num)`) is noise. Strip lines matching `num =|num2|switch \(0\)|if \(num != 0\)` when reading.
- **Count before you read** (`--max 0`). Tune a pattern until every hit is worth reading; a broad pattern can drop from hundreds of hits to a handful.

---

## 5. Building the skill

**Tools**
- **ILSpy / ilspycmd** for reading. **dnSpyEx** for debugging: breakpoints on `Process.Start`, `Assembly.LoadFrom` or cookie builders answer questions faster than static tracing.
- **Burp Suite:** invisible proxying, per-process routing (Proxifier), websocket match-and-replace.
- **Sysinternals:** Procmon (config, plugin and update paths), Process Explorer (loaded modules; command lines carrying secrets).
- **NtObjectManager:** ACLs on install directories, pipes, package virtualization.
- **Semgrep** with custom C# rules: the next step up from `patterns.json`.

**Reading**
- *The Art of Software Security Assessment*: source/sink auditing.
- *Windows Security Internals* (Forshaw): tokens, ACLs, AppContainer.
- *Attacking Network Protocols* (Forshaw).
- OWASP Desktop App Security Top 10 and OWASP MASTG.

**Exercises**
1. DVTA (Damn Vulnerable Thick Client App): run section 1 end to end.
2. Seed bugs in your own code (always-true callback, `Contains` host check, unsigned updater, plugin loader), decompile it, and find them with `src_sinks.py`.
3. One-page threat models of open-source WPF/MAUI apps, two hours each.
4. dnSpyEx drill: break on `Assembly.LoadFrom` and walk back to the config value that chose the path.
5. Write every finding for a hostile reviewer (`docs/severity_worksheet.md`).
