#!/usr/bin/env python3
"""
!!!  SPOILERS  !!!  This script solves every Fogwhistle CTF challenge.

It plays fair: it only reads the files the website publishes (pages, scripts, challenge
files, and the challenge text in js/challenges.js), the same things a player can see.
It never looks at dev/build.py. Each answer it finds is hashed with SHA-256 and compared
with the hash the website checks against, so "OK" means the site would accept it.

It also runs a leak check: no flag may appear as plain text anywhere on the site, except in
the few places where finding it there IS the puzzle.

Usage:
  python dev/solve.py           solve and verify everything (exit code 1 if anything fails)
  python dev/solve.py --show    ...and print the flags and how each was found

Standard library only.
"""
import base64
import hashlib
import html
import json
import re
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLAG_RE = re.compile(r"FLAG\{[^{}\s]+\}")

# Where a plain-text flag is allowed to sit, because finding it there is the puzzle.
ALLOWED_PLAINTEXT = {
    "under-the-hull": {"harbor/index.html"},
    "no-robots-allowed": {"harbor/harbormaster-private/index.html"},
    "postcard": {"files/postcard.png"},
}
# Not part of the public website (spoilers, docs, tooling).
PRIVATE = ("dev/", "docs/", ".git/", "SPOILERS.md", "README.md")


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def challenge_data():
    text = read("js/challenges.js")
    match = re.search(r"window\.FOGWHISTLE\s*=\s*(\{.*\});\s*$", text, re.S)
    return json.loads(match.group(1))


def challenge_text(cid):
    """The cipher text shown in a challenge's description, the way a player sees it."""
    for c in challenge_data()["challenges"]:
        if c["id"] == cid:
            block = re.search(r'<pre class="cipher">(.*?)</pre>', c["description"], re.S)
            return html.unescape(block.group(1)) if block else None
    raise KeyError(cid)


def visible_text(page):
    page = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.S | re.I)
    return html.unescape(re.sub(r"<[^>]+>", " ", page))


# --------------------------------------------------------------------------- web

def solve_under_the_hull():
    page = read("harbor/index.html")
    for comment in re.findall(r"<!--(.*?)-->", page, re.S):
        m = FLAG_RE.search(comment)
        if m:
            return m.group(), "an HTML comment in the harbor website's source (harbor/index.html)"


def solve_no_robots_allowed():
    for line in read("harbor/robots.txt").splitlines():
        m = re.match(r"\s*Disallow:\s*(\S+)", line, re.I)
        if not m:
            continue
        page = ROOT / "harbor" / m.group(1).strip("/") / "index.html"
        if page.exists():
            found = FLAG_RE.search(visible_text(page.read_text(encoding="utf-8")))
            if found:
                return found.group(), f"robots.txt disallows {m.group(1)}; that page shows the flag"


def portal_session_flags():
    login = read("harbor/portal/login.js")
    user = re.search(r'USERNAME\s*=\s*"([^"]+)"', login).group(1)
    secret = re.search(r'SECRET\s*=\s*"([^"]+)"', login).group(1)
    password = base64.b64decode(secret[::-1]).decode()
    dash = read("harbor/portal/dashboard.js")
    key = int(re.search(r"c \^ (0x[0-9a-fA-F]+)", dash).group(1), 16)
    arrays = {name: [int(x) for x in body.split(",")] for name, body in re.findall(r"var (MOTD|VAULT) = \[([^\]]*)\]", dash)}
    role = re.search(r'role === "([^"]+)"', dash).group(1)
    unscramble = lambda codes: "".join(chr(c ^ key) for c in codes)
    return user, password, role, unscramble(arrays["MOTD"]), unscramble(arrays["VAULT"])


def solve_staff_only():
    user, password, _, motd, _ = portal_session_flags()
    return motd, f"login.js holds the password reversed + base64: log in as {user} / {password}"


def solve_promotion():
    _, _, role, _, vault = portal_session_flags()
    return vault, f'dashboard.js trusts the role in localStorage: set "role" to "{role}"'


# --------------------------------------------------------------------------- crypto

def caesar(text, shift):
    out = []
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def solve_message_in_a_bottle():
    note = challenge_text("message-in-a-bottle")
    for shift in range(1, 26):
        m = FLAG_RE.search(caesar(note, shift))
        if m:
            return m.group(), f"brute force: shifting every letter by {shift} (or back {26 - shift}) gives English"


def solve_barnacles():
    def b64(t):
        if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", t) or len(t) % 4:
            raise ValueError
        return base64.b64decode(t, validate=True).decode("utf-8")

    def hexd(t):
        return bytes.fromhex(t).decode("utf-8")

    steps = (("reverse", lambda t: t[::-1]), ("base64", b64), ("hex", hexd))

    def peel(text, path):
        if FLAG_RE.fullmatch(text):
            return text, path
        if len(path) >= 8:
            return None
        for name, fn in steps:
            if name == "reverse" and path[-1:] == ["reverse"]:
                continue
            try:
                nxt = fn(text)
            except (ValueError, UnicodeDecodeError):
                continue
            found = peel(nxt.strip(), path + [name])
            if found:
                return found
        return None

    flag, path = peel(challenge_text("barnacles").strip(), [])
    return flag, "peel the layers: " + " -> ".join(path)


def vigenere_decrypt(text, key):
    shifts = [ord(k) - 65 for k in key.upper()]
    out, i = [], 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base - shifts[i % len(shifts)]) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def solve_keepers_journal():
    journal = challenge_text("keepers-journal")
    # "A name I could never forget": try every word on the Harbor Authority's staff page as the key.
    words = sorted(set(re.findall(r"\b[A-Za-z]{3,}\b", visible_text(read("harbor/staff.html")))))
    for word in words:
        m = FLAG_RE.search(vigenere_decrypt(journal, word))
        if m:
            # Cross-check with the known plaintext "FLAG": key letter = cipher - plain.
            cipher_flag = re.search(r"([A-Za-z]{4})\{", journal).group(1)
            crib = "".join(chr((ord(c) - ord(p)) % 26 + 65) for c, p in zip(cipher_flag.upper(), "FLAG"))
            assert crib in (word.upper() * 3), "known-plaintext check failed"
            return m.group(), f'Vigenere key "{word}" (the keeper\'s cat on the staff page); the FLAG crib gives key letters {crib}'


def solve_static_on_the_beacon():
    data = bytes.fromhex(re.sub(r"\s+", "", challenge_text("static-on-the-beacon")))
    known = b"FLAG{"
    for keylen in range(1, len(known) + 1):
        key = bytes(c ^ p for c, p in zip(data[:keylen], known))
        plain = bytes(b ^ key[i % keylen] for i, b in enumerate(data))
        try:
            text = plain.decode("ascii")
        except UnicodeDecodeError:
            continue
        if FLAG_RE.fullmatch(text):
            return text, f'known plaintext: first bytes XOR "FLAG" = key "{key.decode()}" (repeating, {keylen} bytes)'


# --------------------------------------------------------------------------- forensics

def png_chunks(data):
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    pos = 8
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        yield ctype, data[pos + 8:pos + 8 + length], pos
        pos += 12 + length
        if ctype == b"IEND":
            yield b"(end)", b"", pos
            return


def decode_png(data):
    """Minimal PNG decoder: 8-bit RGB or RGBA, not interlaced. Returns (width, height, channels, rows)."""
    idat = b""
    for ctype, body, _ in png_chunks(data):
        if ctype == b"IHDR":
            width, height, depth, color, _, _, interlace = struct.unpack(">IIBBBBB", body)
        elif ctype == b"IDAT":
            idat += body
    assert depth == 8 and interlace == 0 and color in (2, 6), "unsupported PNG"
    bpp = 3 if color == 2 else 4
    raw = zlib.decompress(idat)
    stride = width * bpp
    rows, prev, i = [], bytearray(stride), 0
    for _ in range(height):
        ftype = raw[i]
        line = bytearray(raw[i + 1:i + 1 + stride])
        i += 1 + stride
        for x in range(stride):
            a = line[x - bpp] if x >= bpp else 0
            b = prev[x]
            c = prev[x - bpp] if x >= bpp else 0
            if ftype == 1:
                line[x] = (line[x] + a) & 0xFF
            elif ftype == 2:
                line[x] = (line[x] + b) & 0xFF
            elif ftype == 3:
                line[x] = (line[x] + ((a + b) >> 1)) & 0xFF
            elif ftype == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xFF
        rows.append(line)
        prev = line
    return width, height, bpp, rows


def solve_postcard():
    data = (ROOT / "files/postcard.png").read_bytes()
    end = [pos for ctype, _, pos in png_chunks(data) if ctype == b"(end)"][0]
    trailer = data[end:].decode("latin-1")
    m = FLAG_RE.search(trailer)
    return m.group(), f"{len(data) - end} bytes of text appended after the PNG's IEND chunk"


def solve_lighthouse_at_dusk():
    width, height, bpp, rows = decode_png((ROOT / "files/lighthouse-at-dusk.png").read_bytes())
    names = "RGB"
    for channels in ((0,), (1,), (2,), (0, 1, 2)):
        bits = [(row[x * bpp + ch] & 1) for row in rows for x in range(width) for ch in channels]
        out = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) - 7, 8))
        m = FLAG_RE.search(out[:4000].decode("latin-1"))
        if m:
            return m.group(), f"lowest bit of the {'+'.join(names[c] for c in channels)} channel, pixel by pixel, 8 bits per byte"


def solve_storm_night():
    lines = read("files/portal-storm.log").splitlines()
    fails = Counter(re.search(r"\bip=(\S+)", l).group(1) for l in lines if "action=login result=fail" in l)
    intruder, count = fails.most_common(1)[0]
    for line in lines:
        if f"ip={intruder} " in line and "action=create_user" in line and "payload=" in line:
            payload = json.loads(base64.b64decode(line.split("payload=")[1]))
            for value in payload.values():
                if isinstance(value, str) and FLAG_RE.fullmatch(value):
                    return value, (
                        f"{intruder} failed {count} logins, got in, created user "
                        f"\"{payload.get('username')}\"; the DEBUG payload (base64 JSON) logged its password"
                    )


# --------------------------------------------------------------------------- reversing

def solve_foghorn_override():
    js = read("lighthouse/foghorn.js")
    target = bytes.fromhex(re.search(r"'([0-9a-f]{20,})'", js).group(1))
    key = [int(k, 16) for k in re.search(r"=\[(0x[0-9a-f]+(?:,0x[0-9a-f]+)+)\];", js).group(1).split(",")]
    mul = int(re.search(r"\*(0x[0-9a-f]+)\)&0xff", js).group(1), 16)
    step = int(re.search(r"\(_0x\w+\*(0x[0-9a-f]+)\)%", js).group(1), 16)
    n = len(target)
    code = "".join(chr(((target[(i * step) % n] - i * mul) & 0xFF) ^ key[i % len(key)]) for i in range(n))
    # Run the check forwards, exactly like foghorn.js does, to be sure.
    assert all((((ord(ch) ^ key[i % len(key)]) + i * mul) & 0xFF) == target[(i * step) % n] for i, ch in enumerate(code))
    return code, f"invert the check: char[i] = ((stored[(i*{step}) % {n}] - i*{mul}) mod 256) XOR key[i % {len(key)}]"


SOLVERS = {
    "under-the-hull": solve_under_the_hull,
    "no-robots-allowed": solve_no_robots_allowed,
    "staff-only": solve_staff_only,
    "promotion": solve_promotion,
    "message-in-a-bottle": solve_message_in_a_bottle,
    "barnacles": solve_barnacles,
    "keepers-journal": solve_keepers_journal,
    "static-on-the-beacon": solve_static_on_the_beacon,
    "postcard": solve_postcard,
    "lighthouse-at-dusk": solve_lighthouse_at_dusk,
    "storm-night": solve_storm_night,
    "foghorn-override": solve_foghorn_override,
}


def solve_all():
    """Returns {challenge id: (flag or None, explanation)}."""
    results = {}
    for cid, solver in SOLVERS.items():
        try:
            found = solver()
            results[cid] = found if found else (None, "no flag found")
        except Exception as e:  # report and keep going
            results[cid] = (None, f"{type(e).__name__}: {e}")
    return results


def leak_check(flags):
    problems = []
    for path in sorted(ROOT.rglob("*")):
        rel = path.relative_to(ROOT).as_posix()
        if not path.is_file() or rel.startswith(PRIVATE) or rel in PRIVATE:
            continue
        data = path.read_bytes()
        for cid, flag in flags.items():
            if flag and flag.encode() in data and rel not in ALLOWED_PLAINTEXT.get(cid, set()):
                problems.append(f"{rel} contains the flag for {cid} in plain text")
    return problems


def main():
    show = "--show" in sys.argv
    data = challenge_data()
    hashes = {c["id"]: c["hash"] for c in data["challenges"]}
    titles = {c["id"]: c["title"] for c in data["challenges"]}
    cats = {c["id"]: c["category"] for c in data["challenges"]}

    print("Fogwhistle CTF solver: solving every challenge from the published files only.\n")
    missing = set(hashes) - set(SOLVERS)
    results = solve_all()
    ok = 0
    for cid in hashes:
        flag, how = results.get(cid, (None, "no solver"))
        good = bool(flag) and hashlib.sha256(flag.encode()).hexdigest() == hashes[cid]
        ok += good
        print(f"  [{'OK' if good else 'FAIL'}] {titles[cid]:<25} {cats[cid]:<10} {how}")
        if show and flag:
            print(f"         {flag}")
    problems = leak_check({cid: r[0] for cid, r in results.items()})
    print()
    if problems:
        print("Leak check FAILED:")
        for p in problems:
            print("  - " + p)
    else:
        print("Leak check passed: no flag appears in plain text except where finding it is the puzzle.")
    if missing:
        print("No solver for: " + ", ".join(sorted(missing)))
    print(f"{ok}/{len(hashes)} challenges solved and verified against the site's SHA-256 hashes.")
    sys.exit(0 if ok == len(hashes) and not problems and not missing else 1)


if __name__ == "__main__":
    main()
