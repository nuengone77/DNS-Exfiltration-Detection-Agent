"""F1 lexical features of a DNS subdomain (contract section 7, FEATURE_SPEC_VERSION 1.0).

Pure, deterministic, standard library only, so the Windows agent, the server,
the ML pipeline and the replay harness can all import it without pandas.

Input is `sub`: the part of the normalized qname left of the registered domain
(contract 7.1, produced by common.domain.split_qname). This module never sees the
registered domain itself, so no feature can depend on it.

Counting rules (contract 7.1 step 4):
- `n` = number of characters of `sub` WITHOUT the dots ("chars" below).
- Every feature except sub_len, sub_num_labels, max_label_len and mean_label_len is
  computed on `chars` (dots removed). Runs (feature 11 and 12) therefore continue
  across a dot ("ข้ามจุด"): see `_longest_run`.
- n == 0  =>  every feature is 0 (sub is not a candidate).
- Character classes are ASCII only: digit = 0-9, letter = a-z, vowel = aeiou,
  consonant = a-z minus aeiou. Any other character (e.g. "-", "_", or a non-ASCII
  character, see CR-001) is "other". str.isdigit()/isalpha() are NOT used because
  they accept non-ASCII characters such as "²" or "é".
"""

from __future__ import annotations

import math
from collections import Counter

FEATURE_SPEC_VERSION = "1.0"

# Contract 7.2 order. Never reorder: the model's column order depends on it.
FEATURE_NAMES: tuple[str, ...] = (
    "sub_len",                # 1  len(sub) including dots
    "sub_num_labels",         # 2  number of labels in sub
    "max_label_len",          # 3  longest label
    "mean_label_len",         # 4  mean label length
    "sub_entropy",            # 5  Shannon entropy (log2) of chars, -0.0 -> 0.0
    "digit_ratio",            # 6  digits / n
    "alpha_ratio",            # 7  a-z / n
    "other_ratio",            # 8  1 - digit_ratio - alpha_ratio
    "hex_ratio",              # 9  chars in 0-9a-f / n
    "vowel_ratio",            # 10 aeiou / letters (0 if no letters)
    "longest_digit_run",      # 11 longest run of digits (dots skipped)
    "longest_consonant_run",  # 12 longest run of consonants (digits and other chars break it)
    "unique_char_ratio",      # 13 distinct chars / n
    "charset_hex",            # 14 1 if every char in 0-9a-f
    "charset_base32",         # 15 1 if every char in a-z2-7
    "charset_b64url",         # 16 1 if every char in a-z0-9-_
)

DIGITS = frozenset("0123456789")
LETTERS = frozenset("abcdefghijklmnopqrstuvwxyz")
VOWELS = frozenset("aeiou")
CONSONANTS = LETTERS - VOWELS
HEX_CHARS = frozenset("0123456789abcdef")
BASE32_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz234567")
B64URL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")


def shannon_entropy(chars: str) -> float:
    """Shannon entropy in bits per character; 0.0 for "" (never -0.0).

    Hand checks: "aaaa" -> 0.0; "abcd" -> 4 * (-(1/4) * log2(1/4)) = 2.0.
    """
    n = len(chars)
    if n == 0:
        return 0.0
    h = -sum((c / n) * math.log2(c / n) for c in Counter(chars).values())
    return h if h > 0 else 0.0  # one distinct char gives -0.0; contract says 0.0


def _longest_run(chars: str, members: frozenset[str]) -> int:
    """Length of the longest run of consecutive characters that are in `members`."""
    best = run = 0
    for ch in chars:
        if ch in members:
            run += 1
            if run > best:
                best = run
        else:
            run = 0
    return best


def lexical_vector(sub: str) -> tuple[int | float, ...]:
    """The 16 features of `sub` as a tuple in FEATURE_NAMES order.

    `sub` must already be normalized and split (common.domain.split_qname); this
    function does not lowercase or strip it.
    """
    chars = sub.replace(".", "")
    n = len(chars)
    if n == 0:
        # Contract 7.1 step 4: every feature is 0.
        return (0, 0, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0, 0, 0.0, 0, 0, 0)

    labels = sub.split(".")
    label_lens = [len(lab) for lab in labels]

    n_digit = sum(1 for ch in chars if ch in DIGITS)
    n_alpha = sum(1 for ch in chars if ch in LETTERS)
    n_hex = sum(1 for ch in chars if ch in HEX_CHARS)
    n_vowel = sum(1 for ch in chars if ch in VOWELS)
    distinct = set(chars)

    return (
        len(sub),                                        # 1 sub_len (with dots)
        len(labels),                                     # 2 sub_num_labels
        max(label_lens),                                 # 3 max_label_len
        sum(label_lens) / len(labels),                   # 4 mean_label_len
        shannon_entropy(chars),                          # 5 sub_entropy
        n_digit / n,                                     # 6 digit_ratio
        n_alpha / n,                                     # 7 alpha_ratio
        # 8 other_ratio = 1 - digit_ratio - alpha_ratio, computed from counts so a
        # sub with no "other" chars gives exactly 0.0 (no -1e-16 float residue).
        (n - n_digit - n_alpha) / n,
        n_hex / n,                                       # 9 hex_ratio
        n_vowel / n_alpha if n_alpha else 0.0,           # 10 vowel_ratio
        _longest_run(chars, DIGITS),                     # 11 longest_digit_run
        _longest_run(chars, CONSONANTS),                 # 12 longest_consonant_run
        len(distinct) / n,                               # 13 unique_char_ratio
        int(distinct <= HEX_CHARS),                      # 14 charset_hex
        int(distinct <= BASE32_CHARS),                   # 15 charset_base32
        int(distinct <= B64URL_CHARS),                   # 16 charset_b64url
    )


def lexical_features(sub: str) -> dict[str, int | float]:
    """The 16 features of `sub` as an ordered dict {name: value} (FEATURE_NAMES order)."""
    return dict(zip(FEATURE_NAMES, lexical_vector(sub)))
