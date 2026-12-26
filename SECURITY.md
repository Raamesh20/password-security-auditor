# Security

This tool reads real passwords, so this page says exactly what happens to them.

## What leaves your computer

Only the leak lookup uses the internet. For each different password it sends the first 5 of 40
characters of the SHA-1 hash to Have I Been Pwned over HTTPS. The service returns every leaked
hash with that start, plus padding, and the comparison happens locally. The service can see your
IP address and the 5-character prefixes. Turn the lookup off to send nothing.

## Threats considered

| Threat | Protection |
| --- | --- |
| Another website calls the local service | Origin check, JSON only, no CORS headers |
| DNS rebinding | Host header must be `127.0.0.1`, `localhost` or `[::1]` |
| Another device on the network connects | Listens on `127.0.0.1` only |
| Passwords in logs or errors | Request logging is off, validation errors name fields only, passwords are hidden from `repr` |
| Passwords in reports or results | Never added to the result, and tested |
| Passwords in shell history | `pwaudit check` uses a hidden prompt and accepts no password argument |
| Script injection through account names | React and `html.escape`, plus a Content Security Policy |
| A failed lookup shown as safe | Reported as "not confirmed safe" |

## Not protected

- **Malware or another program under your account.** It can read the export file or call the service.
- **Memory.** Python cannot reliably wipe strings, so passwords may stay in memory until the
  process ends.
- **The export file.** It is plain text. Delete it, and remember that backups or cloud sync may
  have copied it.
- **The clipboard.** Generated passwords stay there until something else is copied.

## Reporting a problem

Open a GitHub issue. Do not include real passwords or export files.
