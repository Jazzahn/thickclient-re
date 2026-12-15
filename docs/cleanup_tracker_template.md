# Cleanup tracker template

Start this on day one and update it as you go. At the end, every line needs a **verification**, not just "done".

| Item | Created (when / by which test) | Removal command or action | Verified how | Status |
|---|---|---|---|---|
| Hosts file entries | | edit hosts | `findstr <ip> C:\Windows\System32\drivers\etc\hosts` → none | |
| Intercepting proxy listeners / rules | | stop listener; delete Proxifier rules | `netstat -ano \| findstr :<port>` → none | |
| Trusted test CA (CurrentUser / LocalMachine Root) | | `certutil -delstore` / certmgr | `certutil -store Root <name>` → not found, **or** retention decision recorded | |
| Config overrides (e.g. localconfig\appsettings.json) | | delete file / folder | `dir` → not found | |
| User env vars | | `reg delete HKCU\Environment /v NAME /f` | `reg query` → not found | |
| HKCU COM / registry overrides | | `reg delete ...` | `reg query` → not found | |
| PoC binaries, generated scripts in %TEMP% | | delete | `dir` → not found | |
| Test listener folders (logs, throwaway keys) | | delete after moving evidence | `dir` → not found | |
| Dumps written by the app (watch MSIX LocalCache) | | move to evidence store, then delete | `dir` → not found | |
| Objects created in target systems (alerts, records, contexts) | | delete via UI/API | screenshot / API read | |
| Extra installs (sibling apps, SDKs, runtimes) | | uninstall | Apps & Features | |
| Token-bearing local files | | move to evidence store | `dir` → not found | |
| Session logouts | | log out in the app | app shows login | |

**Retained by decision** (record who decided and why): ______
