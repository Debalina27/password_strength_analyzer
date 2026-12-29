# Password Strength Analyzer

Estimates how hard a password is to guess, explains why, and suggests how to fix it. Use it as a website or as a Python command-line tool.

Most simple checkers count character types, so they rate `Password1!` as strong. This one looks for the patterns attackers try first.

| Password | Character-type checklist | This tool |
|---|---|---|
| `Password1!` | Strong | Very weak |
| `Qwerty123!` | Strong | Very weak |
| `correct horse battery staple` | Weak | Medium |

(Don't use any of these. They are all public.)

## Features

- Detects common passwords, dictionary words, names, keyboard runs, sequences, repeats and dates
- Sees through capital letters, reversed words and symbol swaps such as `p@ssw0rd`
- Estimates average cracking time for online and offline attacks
- Flags personal details you supply, such as your name
- Optional breach check with [Have I Been Pwned](https://haveibeenpwned.com/Passwords)
- Secure random password generator
- Hidden input: the password is never displayed, stored or accepted as an argument

## Website

The `docs/` folder is a complete static website. It runs entirely in the visitor's browser, so there is no server that could see a password. Open `docs/index.html` to try it.

To publish it with GitHub Pages: **Settings > Pages > Deploy from a branch**, then choose `main` and `/docs`.

## Command line

Needs Python 3.9 or newer. There is nothing to install.

```bash
python main.py                              # analyze a password
python main.py --personal Alex Smith 1997   # also flag these details
python main.py --check-breach               # also search known breaches
python main.py --generate 20                # create a random password
```

Example output for `Password1!`:

```text
Strength: [#----] Very weak
Estimate: 16 bits, 10 characters

Average time to crack:
  Online, rate limited (100/hour): 15 days
  Offline, slow hash such as bcrypt (10 thousand/s): 4 seconds
  Offline, fast hash such as MD5 (100 billion/s): less than a second

Guessable parts:
  characters 1-9: common password

Suggestions:
  - Avoid common passwords. Swapping letters for symbols (p@ssw0rd) barely helps.
  - Make it longer. Length helps more than extra symbols.
  - Or generate one: python main.py --generate
```

## How it works

1. Find every guessable piece of the password and give it a cost in bits. For a dictionary word, that is based on its rank in the list.
2. Use dynamic programming to find the cheapest way to build the whole password. Anything unmatched counts as random characters.
3. Turn the total into a rating. Passwords under 8 characters are always "Very weak".

| Bits | Rating |
|---|---|
| under 30 | Very weak |
| 30-44 | Weak |
| 45-59 | Medium |
| 60-79 | Strong |
| 80 and up | Very strong |

The approach is inspired by [zxcvbn](https://github.com/dropbox/zxcvbn).

## Privacy

Everything runs locally unless you use the breach check. It sends only the first 5 characters of the password's SHA-1 hash, and the comparison happens on your machine.

## Limitations

The result is an estimate, not a guarantee. The word lists are mostly English, so words from other languages, unusual spellings and famous quotes can score higher than they should.

## Project structure

```text
main.py        command-line interface
analyzer.py    pattern detection and scoring
breach.py      Have I Been Pwned lookup
generator.py   random password generator
data/          word lists and their licence
docs/          website
build_web.py   rebuilds docs/words.js from data/
tests/         unit tests
```

`docs/analyzer.js` is a port of the Python code, so change the scoring in both.

## Tests

```bash
python -m unittest discover -s tests
```
