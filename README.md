# Password Security Auditor

**If one site leaks your password, what falls next?**

Open a password export and see how an attacker could move from one leaked account to the
others, and which password to change first. The audit runs on your own computer.

![Attack map: a leak at a small shop reaches the inbox, and the inbox reaches twelve more accounts](docs/images/attack-map.png)

## What it does

- **Attack map.** Follows shared passwords, small variations and email resets from any account.
- **Fix-first plan.** Ranks accounts by risk. Tick a fix and the score and map update.
- **Password check.** Shows the patterns an attacker would use, and the cracking time under seven
  ways a site might be attacked or store it.
- **Leak lookup.** Uses Have I Been Pwned without sending the password.
- **Company policy review.** Compares password rules with NIST SP 800-63B-4.
- **Reports and generator.** HTML reports without passwords, and secure passwords or passphrases.

| Overview | Password check |
| --- | --- |
| ![Overview with health score and fix list](docs/images/overview.png) | ![Password check with cracking times](docs/images/check.png) |

## Run it

Needs Python 3.10 or newer.

```
git clone https://github.com/Raamesh20/password-security-auditor.git
cd password-security-auditor
pip install .
pwaudit serve
```

Choose **Try fictional accounts** to look around without using your own passwords.

From the command line:

```
pwaudit check                                  # asks for the password, hidden
pwaudit audit vault.csv --report report.html
pwaudit audit vault.csv --offline --fail-under 80
pwaudit generate --words 5
```

It reads CSV exports from Chrome, Edge, Firefox, Safari, Bitwarden, LastPass, 1Password and
KeePass. Exports are plain text, so delete the file afterwards.

## Does the scoring work?

The [first version](legacy/) of this project scored passwords by length and character types. It
called `P@ssw0rd123!` excellent, although that password appears in leaks more than 30,000 times.
I compared both versions on the same passwords, with the leak lookup turned off:

| Rated strong | First version | Current |
| --- | --- | --- |
| Confirmed leaked passwords (79) | 93.7% | **0%** |
| Random 16 character passwords (150) | 100% | 100% |
| Random five word passphrases (150) | 100% | 100% |

The leaked set is made of dictionary words changed in five common ways, such as `Word1994!`, and
kept only if that exact password has leaked. It is small, and those are the patterns the current
scoring is designed to recognise, so read it as a check of a known weakness and not as general
accuracy. Repeat it with `python benchmark/compare.py`.

## Privacy

- Passwords stay in memory. They are never saved, logged or included in results or reports.
- The leak lookup sends the first 5 characters of a SHA-1 hash. `--offline` turns it off.
- The service listens on `127.0.0.1` and refuses requests from other websites.

[SECURITY.md](SECURITY.md) covers what this protects against and what it does not.

## How it is built

| Part | Built with |
| --- | --- |
| Audit engine and command line | Python, zxcvbn, httpx |
| Local service | FastAPI |
| Interface | React, TypeScript, Vite, hand-written CSS and SVG |

[docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) walks through the code and the main decisions.

To work on it:

```
pip install -e ".[dev]"
pytest
cd web
npm ci
npm test
npm run build
```

## Limits

- Risk weights are judgement calls, listed in [`risk.py`](src/pwaudit/risk.py).
- The map assumes no second factor. Accounts with two-step sign-in are safer than shown.
- Account types are guessed from site names.
- Cracking times assume one or more RTX 4090 cards. The Argon2id figure is a calculated upper limit
  on speed, not a benchmark.

## Credits

Guess estimates by [zxcvbn](https://github.com/dwolfhub/zxcvbn-python). Leak data from
[Have I Been Pwned](https://haveibeenpwned.com/Passwords). Speeds from the
[RTX 4090 hashcat benchmark](https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd) by
Chick3nman. Passphrase words from the [EFF large wordlist](https://www.eff.org/dice), CC BY 3.0 US.

By Raamesh Manirajan. [MIT licence](LICENSE).
