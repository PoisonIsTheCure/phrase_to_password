# phrase_to_password

A simple program to create strong passwords easily.

A deterministic password generator. The same phrase, code, site and settings always give the same password, so nothing has to be stored.

> Personal learning project. It has not had a security review. For everyday use across many accounts, a password manager with random passwords is safer.

## Use it

- **Browser:** open `index.html` on a computer. It runs entirely on your device, and its content security policy blocks all network requests.
- **Terminal:** run `python3 phrase_to_password.py`. It needs only Python 3.
- **iPhone and iPad:** open `phrase_to_password_pythonista.py` in Pythonista 3 and run it. It works offline.

All three versions give identical passwords.

## Inputs

| Input | Role |
|---|---|
| Phrase | Secret, any language |
| Code | Secret, 8 or more characters recommended |
| Site | Gives each site its own password |
| Length | 8 to 40, default 20 |
| Symbols | On by default |
| Version | Raise it to change one site's password |

## How it works

1. Clean the phrase: Unicode NFKC, plain quotes and dashes, single spaces.
2. Derive a 256-bit key with PBKDF2-HMAC-SHA-256, 1,000,000 rounds. The secret is the phrase and code; the salt is the site.
3. Expand the key into bytes with HMAC-SHA-256 over the length, symbols setting, version and a counter.
4. Map bytes to characters, skipping those that would cause bias, with at least one character of each kind. Look-alikes (`l I 1 O 0 o`) are left out.
5. Shuffle with Fisher-Yates, driven by the same bytes.

## Limits

- **Weak inputs give weak protection.** Song lyrics are guessable. A famous line with a 4-digit code can be cracked offline if one generated password leaks.
- **One secret covers everything.** Anyone with your phrase and code can recreate all your passwords.
- **No recovery.** A forgotten phrase or code is gone.
- **Keep check numbers private.** The check number helps spot typos, but it also helps an attacker rule out wrong guesses.
- **PBKDF2 is not memory-hard.** Argon2id resists GPUs better. PBKDF2 was chosen because browsers include it.

## Tests

```
python3 -m unittest discover tests
node tests/test_vectors.mjs
```

The recipe is frozen as `v1`. Any change to it changes every password, so a new recipe needs a new label. If a test vector fails, the change is wrong, not the vector.

Never commit a real phrase, code or password. The test vectors are made up.

## Similar projects

[LessPass](https://github.com/lesspass/lesspass) is an established tool built on the same idea.

## License

[MIT](LICENSE)
