#!/usr/bin/env python3
"""Generate the embedded BIC ordinary-word dictionary.

Usage: scripts/generate_bic_wordlist.py [WORDLIST...]

The checked-in output (src/masking/bic_wordlist.inc) is derived from the
system Webster's Second International word list (/usr/share/dict/web2, whose
1934 copyright has lapsed) plus a small supplement of common modern terms.
Only word stems that can produce an 8- or 11-character BIC-shaped token under
the validator's inflection rules are kept. The resulting sorted stems are
front-coded and zlib-compressed to keep the generated source compact.
"""

from __future__ import annotations

import base64
import pathlib
import re
import sys
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
VALIDATORS = ROOT / "src/masking/validators.cpp"
OUTPUT = ROOT / "src/masking/bic_wordlist.inc"

# Common terms that postdate the 1934 Webster's dictionary or are absent from
# it. Only entries that reach BIC shape after the filter below are emitted.
MODERN_SUPPLEMENT = """
airbnb android appstore backup backups bandwidth bitcoin bitcoins blockchain
blog blogger bloggers blogging blogs broadband browser browsers callback
callbacks captcha chatbots checkbox checkboxes clipboard cloud clouds
clouding codebase codebases codec codecs coders coding config configs
cookies crypto currencies dashboard dashboards dataset datasets database
databases debug debugger debugging desktop desktops devops digital
download downloads dropdown dropdowns email emails emoji emojis endpoint
endpoints ethernet facebook filename filenames filesystem filesystems
firewall firewalls folder folders freeware gamepad gamepads github google
hackers hacking handout handouts hardware hashtag hashtags hostname
hostnames hotspot hotspots html http https inbox inboxes internet
intranet ipad iphone javascript keyboards keyword keywords laptop laptops
login logins logout logouts malware metadata microblog microblogs
microchip microchips microsoft modem modems multimedia netbook netbooks
netflix network networked networking networks notebook notebooks offline
online openid operator operators passcode passcodes password passwords
payments podcast podcaster podcasting podcasts popup popups postgres
printers printer programming proxy proxies python reboot reboots router
routers runtime runtimes screenshot screenshots search searchable
searches selfie selfies server servers smartphone smartphones social
software spam spams spreadsheet spreadsheets sql staging startup startups
storage stream streaming streams subdomain subdomains subtitle subtitles
syntax tablet tablets telegram tiktok tooltip tooltips touchscreen
touchscreens tweet tweeted tweets twitter upload uploaded uploading
uploads url urls username usernames video videos virtual vpn vr webcam
webcams webmaster webmasters webpage webpages website websites webinar
webinars weblog weblogs webpage webpages wifi wikipedia windows wireless
workflow workflows workstation workstations youtube
"""


def iso_pairs() -> set[str]:
    source = VALIDATORS.read_text(encoding="utf-8")
    body = source.split("codes =", 1)[1].split(";", 1)[0]
    codes = "".join(re.findall(r'"([A-Z]+)"', body))
    return {codes[i : i + 2] for i in range(0, len(codes), 2)}


def is_shape(word: str, pairs: set[str]) -> bool:
    return (
        len(word) in (8, 11)
        and word.isascii()
        and word.isalpha()
        and word.islower()
        and word[4:6].upper() in pairs
    )


def forward_variants(word: str) -> set[str]:
    out = {
        word,
        word + "s",
        word + "es",
        word + "ed",
        word + "ing",
        word + "er",
        word + "est",
        word + "ly",
    }
    if len(word) > 1 and word.endswith("y") and word[-2] not in "aeiou":
        out |= {
            word[:-1] + "ies",
            word[:-1] + "ied",
            word[:-1] + "ier",
            word[:-1] + "iest",
        }
    if word.endswith("e"):
        out |= {
            word + "d",
            word[:-1] + "ing",
            word[:-1] + "er",
            word[:-1] + "est",
        }
    if (
        len(word) >= 3
        and word[-1] not in "aeiouywxy"
        and word[-2] in "aeiou"
        and word[-3] not in "aeiou"
    ):
        out |= {
            word + word[-1] + "ed",
            word + word[-1] + "ing",
            word + word[-1] + "er",
            word + word[-1] + "est",
        }
    return {variant for variant in out if variant.isascii() and variant.isalpha()}


def load_sources(paths: list[pathlib.Path]) -> set[str]:
    words: set[str] = set()
    for path in paths:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            word = raw.strip().lower()
            if len(word) >= 4 and len(word) <= 11 and word.isascii() and word.isalpha():
                words.add(word)
    for word in MODERN_SUPPLEMENT.split():
        word = word.strip().lower()
        if len(word) >= 4 and len(word) <= 11 and word.isascii() and word.isalpha():
            words.add(word)
    return words


def front_code(words: list[str]) -> bytes:
    encoded = bytearray()
    previous = ""
    for word in words:
        prefix = 0
        while (
            prefix < len(previous)
            and prefix < len(word)
            and previous[prefix] == word[prefix]
        ):
            prefix += 1
        suffix = word[prefix:]
        if prefix > 15 or len(suffix) > 15:
            raise ValueError(f"word too long for front coding: {word!r}")
        encoded.append((prefix << 4) | len(suffix))
        encoded.extend(suffix.encode("ascii"))
        previous = word
    return bytes(encoded)


def main() -> int:
    sources = [pathlib.Path(arg) for arg in sys.argv[1:]]
    if not sources:
        sources = [pathlib.Path("/usr/share/dict/web2")]
    pairs = iso_pairs()
    all_words = load_sources(sources)
    stems = sorted(
        word
        for word in all_words
        if is_shape(word, pairs)
        or any(is_shape(variant, pairs) for variant in forward_variants(word))
    )
    raw = front_code(stems)
    compressed = zlib.compress(raw, 9)
    encoded = base64.b64encode(compressed).decode("ascii")
    lines = [encoded[i : i + 96] for i in range(0, len(encoded), 96)]
    output = (
        "// Generated by scripts/generate_bic_wordlist.py. Do not edit by hand.\n"
        "// Source: Webster's Second International (1934, copyright lapsed) plus\n"
        "// a short modern-word supplement. Format: base64(zlib(front-coded\n"
        "// sorted lowercase stems)); each front-coded entry starts with a byte\n"
        "// containing (prefix_length << 4) | suffix_length.\n"
        f"static constexpr std::size_t kBicDictionaryRawSize = {len(raw)};\n"
        f"static constexpr std::size_t kBicDictionaryStemCount = {len(stems)};\n"
        'static constexpr char kBicDictionaryBase64[] = R"BIC(\n'
        + "\n".join(lines)
        + "\n)BIC\";\n"
    )
    OUTPUT.write_text(output, encoding="utf-8")
    print(
        f"{len(stems)} stems, {len(raw)} raw bytes, {len(compressed)} compressed bytes"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
