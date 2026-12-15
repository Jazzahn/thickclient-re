# redteam-thickclient

A small kit for authorized Red Team reviews of desktop (thick) clients, focused on .NET apps. It's distilled from a real
engagement, scrubbed of client data.

**Principles built into every tool**
- **Masked by default.** Secrets print as `abcd...(len 36)`. Full values need an explicit `--unmasked`.
- **Minimal footprint.** Read-only by default; probes send the fewest possible requests and never write to target data stores.
- **Prove with a control.** The procedures pair every test with a run that changes one variable.
- **Authorization first.** Probes that touch external systems say so in their help text. Only run them in scope, and log every run.

## Layout
```
docs/      methodology.md            workflow, bug patterns, mistakes, skill building
           checklist.md              one-page engagement checklist
           severity_worksheet.md     rate on proven impact; conditions to raise/lower
           procedure_template.md     hypothesis / safety / run A / control B / cleanup
           cleanup_tracker_template.md
           finding_review_template.md  remediation-meeting prep and closure criteria
dotnet/    dump_meta.py              string literals + member names from assemblies, no decompile
           sink_grep.py              metadata triage (what to decompile first)
           decomp_all.sh             bulk ilspycmd with skip/resume
           src_sinks.py              tiered sink scanner for decompiled C#
           patterns.json             all patterns (src + meta) -- extend here
probes/    ld_exposure_check.py      LaunchDarkly client-side flags: are secrets served to anonymous contexts?
           hec_liveness.py           Splunk HEC token valid? (400 vs 401, nothing indexed)
           cookie_scope_listener.py  localhost listener: which cookies does the client send where?
           config_diff.py            runtime config dump vs embedded config: remote-only keys, overrides, secrets
common/    masking.py                shared mask / mask_text / mask_tree / looks_secret / flatten
```

## Quick start (static, no network)
```sh
python -I dotnet/dump_meta.py  ~/eng/meta "C:/Program Files/TargetApp"
python -I dotnet/sink_grep.py  ~/eng/meta
bash      dotnet/decomp_all.sh "C:/Program Files/TargetApp" ~/eng/decomp '^Vendor\.'
python -I dotnet/src_sinks.py  ~/eng/decomp --tier 1 --max 0     # counts
python -I dotnet/src_sinks.py  ~/eng/decomp --tier 1             # read
```

## Probes (external traffic: in scope only, and log each run)
```sh
python -I probes/ld_exposure_check.py --key mob-... --dry-run                       # shows the request; sends nothing
python -I probes/ld_exposure_check.py --key mob-... --kind 'app-kind={"key":"app-1","appid":"X"}'
python -I probes/hec_liveness.py --url https://http-inputs-<stack>.splunkcloud.com/services/collector --token <t> --dry-run
python -I probes/cookie_scope_listener.py --port 8443 --logdir C:/RTCookieTest     # localhost only
python -I probes/config_diff.py --dump ConfigDump.txt --baseline embedded_appsettings.json
```

## Requirements
Python 3.9+ (stdlib), `pefile` (dump_meta), `cryptography` (TLS listener), `curl` (probes; Windows' built-in curl.exe uses
the OS trust store), `ilspycmd` (`dotnet tool install -g ilspycmd`).

Run Python tools with `-I` (isolated mode), especially when pointing them at untrusted app folders.

## Contributing
- New sink pattern: add it to `dotnet/patterns.json` with a `check` hint. Tune it until hits are worth reading one by one.
- New probe: masked output, a `--dry-run` option, an AUTHORIZATION note in its docstring, a request count in its help text, and no writes to the target.
- Never commit engagement data: tokens, dumps, captures, client hostnames, account identifiers.
