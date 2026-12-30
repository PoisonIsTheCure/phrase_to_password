#!/usr/bin/env python3
"""Offline backup of the "Phrase to password" page (recipe v1).

Run:  python3 phrase_to_password.py
Needs only Python 3, no packages and no internet.
This file holds no secrets. Never write your phrase or code in it.

Recipe:
  secret = JSON [clean(phrase), NFKC(code)]
  salt   = JSON ["phrase-to-password", "v1", lowercase(clean(site))]
  key    = PBKDF2-HMAC-SHA-256(secret, salt, 1,000,000 rounds, 32 bytes)
  bytes  = HMAC-SHA-256(key, JSON ["pw", length, symbols, version, n]), n = 0, 1, 2...
  The bytes pick one character of each kind, fill the rest from all kinds,
  then do a Fisher-Yates shuffle. Bytes that would cause bias are skipped.
"""
import getpass
import hashlib
import hmac
import json
import re
import unicodedata

ROUNDS = 1_000_000
LOWER = "abcdefghijkmnpqrstuvwxyz"
UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
DIGITS = "23456789"
SYMBOLS = "!#$%&*+-=?@_"
# Exactly what JavaScript calls a space. Python's own list is slightly different.
SPACES = "[\t-\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+"


def nfkc(s):
    return unicodedata.normalize("NFKC", s)


def clean(s):
    s = nfkc(s)
    s = re.sub("[\u2018\u2019\u02bc]", "'", s)
    s = re.sub("[\u201c\u201d]", '"', s)
    s = re.sub("[\u2013\u2014]", "-", s)
    return re.sub(SPACES, " ", s).strip(" ")


def pack(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def make_password(phrase, code, site="", length=20, symbols=True, version=1):
    key = hashlib.pbkdf2_hmac(
        "sha256",
        pack([clean(phrase), nfkc(code)]),
        pack(["phrase-to-password", "v1", clean(site).lower()]),
        ROUNDS,
    )

    def stream():
        n = 0
        while True:
            yield from hmac.new(key, pack(["pw", length, symbols, version, n]), "sha256").digest()
            n += 1

    source = stream()

    def pick(limit):
        for b in source:
            if b < 256 - 256 % limit:
                return b % limit

    sets = [LOWER, UPPER, DIGITS] + ([SYMBOLS] if symbols else [])
    everything = "".join(sets)
    out = [s[pick(len(s))] for s in sets]
    while len(out) < length:
        out.append(everything[pick(len(everything))])
    for i in range(len(out) - 1, 0, -1):
        j = pick(i + 1)
        out[i], out[j] = out[j], out[i]

    c = hmac.new(key, b"check", "sha256").digest()
    return "".join(out), f"{(c[0] << 8 | c[1]) % 1000:03d}"


if __name__ == "__main__":
    phrase = input("Phrase: ")
    code = getpass.getpass("Code (hidden): ")
    site = input("Site (Enter for none): ")
    length = int(input("Length [20]: ") or 20)
    symbols = (input("Symbols? [Y/n]: ").strip().lower() or "y") != "n"
    version = int(input("Version [1]: ") or 1)
    if not 8 <= length <= 40:
        raise SystemExit("Length must be between 8 and 40.")
    password, check = make_password(phrase, code, site, length, symbols, version)
    print("\nPassword:", password)
    print("Check number:", check)
