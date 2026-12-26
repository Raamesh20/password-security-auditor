# How it works

A guide to reading the code. Follow this order and each file builds on the last.

## The path of an audit

```
CSV file -> vault.py -> breach.py      has it leaked?
                     -> strength.py    how easily is it guessed?
                     -> similarity.py  who shares it, or a variation?
                     -> paths.py       what falls if this account leaks?
                     -> risk.py        what should be fixed first?
         -> audit.py joins the answers -> api.py, cli.py, report.py
```

### 1. `vault.py`: read the export
Matches column names used by common browsers and password managers. The `Entry` class hides its
password from `repr`, so it cannot appear in a log or traceback by accident.

### 2. `breach.py`: ask without telling
Uses k-anonymity. The password is hashed, 5 characters of the hash are sent, and the full match is
done locally. Four results are possible: found, not found, unknown and skipped. Unknown is separate
because a network failure must never look like good news.

### 3. `strength.py`: count guesses, not symbols
Character-type rules reward `P@ssw0rd123!`. Attackers do not try every combination. They try common
words, then predictable changes. zxcvbn estimates how many guesses that takes. The result is a
power of ten, so the score works on a log scale. A leaked password is capped at 5.

### 4. `similarity.py`: find variations
`base_form` removes what people usually change: capitals, symbol swaps, endings and the site name.
`Sunflower22` and `sunfl0wer!` both become `sunflower`. A second check finds passwords within two
edits (Levenshtein distance), with a cheap filter first because comparing all pairs is slow.

### 5. `paths.py`: the attack map
Accounts are points in a graph. Shared passwords, variations and email resets are the links.
Breadth-first search starts at the leaked account and moves outwards, so each account is reached by
a shortest route. Email matters most: whoever controls the inbox can reset accounts registered to it.

One detail: a fixed account loses its password links, but it can still be reset from a stolen inbox.
That is why securing the inbox usually changes the most.

### 6. `risk.py`: decide the order
Adds points for each problem, then multiplies by account type. The numbers are judgement calls. A
strong, unique, unleaked password always scores 0.

## The other modules

- **`attack.py`** divides guesses by speed. MD5 allows 164 billion guesses a second on one card,
  bcrypt at cost 12 about 1,400. The same password can last under a second or for centuries.
- **`generator.py`** uses `secrets`, because `random` is predictable. It redraws the whole password
  until every chosen kind appears. Forcing one of each into place would make some results more likely.
- **`policy.py`** holds 12 checks from NIST SP 800-63B-4.
- **`api.py`** starts with `_refusal`. Any website you visit can try to send requests to
  `127.0.0.1`, so the Host and Origin headers are checked first.

## The interface

- `App.tsx` holds the session in memory. Reloading the page forgets it.
- `model.ts` repeats `paths.py` and `risk.py` in TypeScript, so ticking a fix is instant and sends
  nothing. `model.test.ts` checks both versions give the same answers.
- `layout.ts` places the map as a radial tree. Each branch gets space in proportion to how many
  accounts hang from it.
- `Check.tsx` scores while you type but looks up leaks only when asked. Otherwise a hash prefix
  would be sent for every partly typed password.

`web/src/demo` is created by `scripts/build_demo.py` from the fictional accounts. After changing the
engine, run that script and then `npm run build`.
