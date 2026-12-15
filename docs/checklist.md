# Thick-client engagement checklist

**Setup**
- [ ] Scope and authorization written down: products, versions, accounts, third parties (vendor auth needed?)
- [ ] Cleanup tracker started (`cleanup_tracker_template.md`)
- [ ] Evidence store location agreed; token-bearing files go there, not into shared folders

**Recon**
- [ ] Runtime / packaging / updater / config sources / flag sources identified
- [ ] Sibling products sharing a backend, flag project or libraries identified
- [ ] `dump_meta.py` + `sink_grep.py` run; embedded config resources extracted
- [ ] Live remote config fetched (if public) and diffed against the embedded config
- [ ] Client-side SDK keys found (feature flags, analytics, RUM); `ld_exposure_check.py --dry-run` prepared

**Code review**
- [ ] Priority assemblies decompiled (`decomp_all.sh`)
- [ ] `src_sinks.py --tier 1` hits all read; tier 2 for trust decisions
- [ ] Trust-order chain drawn: every input, its writer, its precedence
- [ ] "Safe helper versus raw call" diff done for masking, URL launching and validation
- [ ] Bundled third-party libraries checked for how the app configures them

**Live testing**
- [ ] Each test has a written procedure with a control (`procedure_template.md`)
- [ ] Prod toggles and remote config checked before each test
- [ ] Every external request counted and timestamped (local and UTC) in the oplog
- [ ] Credentials validated only with no-write techniques (e.g. `hec_liveness.py`), and only when in scope

**Reporting**
- [ ] Each finding rated with `severity_worksheet.md`: proven versus assumed, conditions to raise and lower
- [ ] Negative results recorded
- [ ] Tracker severities match the oplog
- [ ] Remediation meeting prepped (`finding_review_template.md`)

**Close-out**
- [ ] Every cleanup item verified (not just "done"); retention decisions recorded
- [ ] Token-bearing files moved to the evidence store; local copies deleted
- [ ] Extra installs removed (sibling apps, SDKs, runtimes)
