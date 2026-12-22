#!/usr/bin/env python3
"""
!!!  SPOILERS  !!!  This file contains every flag and every answer.

Builds the generated parts of Fogwhistle CTF:

  js/challenges.js            challenge data for the site: text, points, SHA-256 hashes of the
                              flags, plus hints and lessons (base64, so nobody spoils them by
                              accident while reading the site's source)
  files/postcard.png          } challenge files
  files/lighthouse-at-dusk.png}
  files/portal-storm.log      }
  harbor/portal/login.js      } filled in from dev/templates/
  harbor/portal/dashboard.js  }
  lighthouse/foghorn.js       }

Usage:  python dev/build.py        (needs Pillow for the two images: pip install pillow)

The output is deterministic: running it again produces byte-identical files.
To check that every challenge can really be solved, run dev/solve.py, which works
only from the published files (it never reads this one).
"""
import base64
import hashlib
import html
import io
import json
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = Path(__file__).resolve().parent / "templates"

# --------------------------------------------------------------------------- flags

FLAGS = {
    "under-the-hull": "FLAG{html_comments_ship_to_everyone}",
    "no-robots-allowed": "FLAG{robots_txt_is_a_map_not_a_lock}",
    "staff-only": "FLAG{client_side_checks_are_suggestions}",
    "promotion": "FLAG{never_trust_the_client_with_roles}",
    "message-in-a-bottle": "FLAG{twenty_five_keys_is_not_enough}",
    "barnacles": "FLAG{encoding_is_not_encryption}",
    "keepers-journal": "FLAG{pets_make_poor_passwords}",
    "static-on-the-beacon": "FLAG{known_plaintext_breaks_xor}",
    "postcard": "FLAG{data_after_the_end_marker}",
    "lighthouse-at-dusk": "FLAG{hidden_in_the_lowest_bits}",
    "storm-night": "FLAG{logs_should_never_hold_secrets}",
    "foghorn-override": "FLAG{obfuscation_only_slows_you_down}",
}
DECOY_FOGHORN = "FLAG{f0ghorn_v1_0verride}"

# Flags that live as plain text in hand-written pages, because finding them there IS the puzzle.
PLAIN_IN_PAGES = {
    "under-the-hull": "harbor/index.html",
    "no-robots-allowed": "harbor/harbormaster-private/index.html",
}

PORTAL_PASSWORD = "tidepool-42"
CAESAR_SHIFT = 7
VIGENERE_KEY = "BARNACLE"
XOR_KEY = b"BUOY"
FOGHORN_KEY = [0x2F, 0x91, 0x4C, 0xD3, 0x67]
FOGHORN_MUL = 13
FOGHORN_STEP = 7
DASHBOARD_XOR = 0x2A

BOTTLE_NOTE = """To whoever finds this bottle:

The old sysadmin of Fogwhistle hid all his notes with
a Caesar cipher. Every letter moves the same number of
places down the alphabet. He said nobody would crack it.

Here is your proof that somebody did:
FLAG{twenty_five_keys_is_not_enough}

- a friend at the lighthouse"""

JOURNAL = """Keeper's journal, the fourteenth of November.

The storm is getting worse. The foghorn keeps sounding on
its own and the lamp flickered twice after midnight.
Somebody has been poking around the staff portal again.

I write this journal in code so prying eyes cannot read it.
Note to self: FLAG{pets_make_poor_passwords}

Also: change my portal password. Barnacle says it is far
too easy to guess."""

POSTCARD_TRAILER = (
    "\n\n-- Fogwhistle Harbor Authority: postcard print file --\n"
    "Wish you were here!  P.S. Ezra hid this note after the end of the image.\n"
    "FLAG{data_after_the_end_marker}\n"
)

DUSK_NOTE = (
    "Keeper's note, tucked into the blue: if you can read this, you found the hidden layer. "
    "FLAG{hidden_in_the_lowest_bits} -- O.W.   "
)


# --------------------------------------------------------------------------- small helpers

def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def write_text(rel, text):
    path = ROOT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"  wrote {rel} ({path.stat().st_size:,} bytes)")


def write_bytes(rel, data):
    path = ROOT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(f"  wrote {rel} ({len(data):,} bytes)")


def fill_template(name, values):
    text = (TEMPLATES / name).read_text(encoding="utf-8")
    for key, value in values.items():
        marker = f"@{key}@"
        assert marker in text, f"{marker} missing from {name}"
        text = text.replace(marker, value)
    assert "@" not in text.replace("@media", ""), f"unfilled marker left in {name}"
    return text


# --------------------------------------------------------------------------- ciphers and encodings

def caesar(text, shift):
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def vigenere(text, key, decrypt=False):
    """Classic Vigenere: only letters use up key letters; case is kept."""
    shifts = [ord(k) - 65 for k in key.upper()]
    out, i = [], 0
    for ch in text:
        base = 97 if "a" <= ch <= "z" else 65 if "A" <= ch <= "Z" else None
        if base is None:
            out.append(ch)
            continue
        s = shifts[i % len(shifts)] * (-1 if decrypt else 1)
        out.append(chr((ord(ch) - base + s) % 26 + base))
        i += 1
    return "".join(out)


def onion(flag):
    """flag -> base64 -> hex -> base64 -> reversed.  The = padding ends up at the front."""
    layer1 = base64.b64encode(flag.encode()).decode()
    layer2 = layer1.encode().hex()
    layer3 = base64.b64encode(layer2.encode()).decode()
    assert layer3.endswith("="), "outer layer needs = padding so the reversal is noticeable"
    return layer3[::-1]


def xor_bytes(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def hex_block(data, per_line=16):
    rows = [data[i:i + per_line] for i in range(0, len(data), per_line)]
    return "\n".join(" ".join(f"{b:02x}" for b in row) for row in rows)


def foghorn_target(flag):
    n = len(flag)
    assert n % FOGHORN_STEP != 0, "step must be coprime with the flag length"
    target = [0] * n
    for i, ch in enumerate(flag):
        target[(i * FOGHORN_STEP) % n] = ((ord(ch) ^ FOGHORN_KEY[i % len(FOGHORN_KEY)]) + i * FOGHORN_MUL) & 0xFF
    assert len(set((i * FOGHORN_STEP) % n for i in range(n))) == n
    return bytes(target)


def js_hex_escape(text):
    return "".join(f"\\x{ord(c):02x}" for c in text)


# --------------------------------------------------------------------------- images

def make_images():
    try:
        from PIL import Image, ImageDraw, ImageFilter, ImageFont
    except ImportError:
        sys.exit("Pillow is needed for the images: pip install pillow")

    def mix(c1, c2, t):
        return tuple(int(round(a + (b - a) * t)) for a, b in zip(c1, c2))

    def gradient_color(stops, t):
        for (ta, ca), (tb, cb) in zip(stops, stops[1:]):
            if t <= tb:
                return mix(ca, cb, 0 if tb == ta else (t - ta) / (tb - ta))
        return stops[-1][1]

    def vgradient(draw, x0, y0, x1, y1, stops):
        h = max(1, y1 - y0 - 1)
        for y in range(y0, y1):
            draw.line([(x0, y), (x1 - 1, y)], fill=gradient_color(stops, (y - y0) / h))

    def hexc(s, a=None):
        c = tuple(int(s[i:i + 2], 16) for i in (1, 3, 5))
        return c if a is None else c + (a,)

    def lighthouse(d, cx, base_y, height, white, red, dark, glass, shade):
        """Draws a striped lighthouse; returns the centre of the lamp."""
        top_y = base_y - height
        bot, top = height * 0.15, height * 0.085

        def half(y):
            return top + (bot - top) * (y - top_y) / height

        d.polygon([(cx - bot, base_y), (cx + bot, base_y), (cx + top, top_y), (cx - top, top_y)], fill=white)
        bands = 6
        for i in range(1, bands, 2):
            ya, yb = top_y + height * i / bands, top_y + height * (i + 1) / bands
            d.polygon([(cx - half(ya), ya), (cx + half(ya), ya), (cx + half(yb), yb), (cx - half(yb), yb)], fill=red)
        d.polygon([(cx + bot * 0.3, base_y), (cx + bot, base_y), (cx + top, top_y), (cx + top * 0.3, top_y)], fill=shade)
        for f in (0.28, 0.52, 0.76):
            y = top_y + height * f
            d.rectangle([cx - height * 0.012, y, cx + height * 0.012, y + height * 0.045], fill=dark)
        d.rectangle([cx - bot * 0.22, base_y - height * 0.09, cx + bot * 0.22, base_y], fill=dark)
        g = height * 0.028
        d.rectangle([cx - top * 1.55, top_y - g, cx + top * 1.55, top_y], fill=dark)
        lamp_h = height * 0.12
        lamp_top = top_y - g - lamp_h
        d.rectangle([cx - top * 1.05, lamp_top, cx + top * 1.05, top_y - g], fill=glass)
        for f in (-0.5, 0.0, 0.5):
            x = cx + top * 1.05 * f
            d.line([(x, lamp_top), (x, top_y - g)], fill=dark, width=max(1, int(height * 0.008)))
        d.polygon([(cx - top * 1.35, lamp_top), (cx + top * 1.35, lamp_top), (cx, lamp_top - height * 0.1)], fill=red)
        r = height * 0.014
        d.ellipse([cx - r, lamp_top - height * 0.1 - r * 1.6, cx + r, lamp_top - height * 0.1 + r * 0.4], fill=dark)
        return cx, lamp_top + lamp_h / 2

    def gull(d, x, y, s, color):
        d.line([(x - s, y - s * 0.4), (x - s * 0.45, y - s * 0.1), (x, y)], fill=color, width=2)
        d.line([(x, y), (x + s * 0.45, y - s * 0.1), (x + s, y - s * 0.4)], fill=color, width=2)

    def boat(d, x, y, s, hull, sail1, sail2):
        d.polygon([(x - 30 * s, y), (x + 34 * s, y), (x + 24 * s, y + 11 * s), (x - 22 * s, y + 11 * s)], fill=hull)
        d.line([(x, y), (x, y - 52 * s)], fill=hull, width=max(1, int(2 * s)))
        d.polygon([(x + 2 * s, y - 50 * s), (x + 2 * s, y - 4 * s), (x + 30 * s, y - 4 * s)], fill=sail1)
        d.polygon([(x - 2 * s, y - 40 * s), (x - 2 * s, y - 4 * s), (x - 22 * s, y - 4 * s)], fill=sail2)

    def font(size):
        return ImageFont.load_default(size=size)

    # ---------------- postcard: a sunny harbor, with a note after the end of the PNG ----------------
    rng = random.Random(42)
    W, H = 720, 480
    card = Image.new("RGB", (W, H), hexc("#f4ecd8"))
    scene = Image.new("RGB", (W - 28, H - 28))
    sw, sh = scene.size
    horizon = 300
    d = ImageDraw.Draw(scene, "RGBA")
    vgradient(d, 0, 0, sw, horizon, [(0, hexc("#6fb1de")), (0.6, hexc("#b9dcef")), (1, hexc("#f7e3c4"))])
    sun = Image.new("RGBA", scene.size, (0, 0, 0, 0))
    sd = ImageDraw.Draw(sun)
    for rr, a in ((64, 40), (50, 60), (40, 90)):
        sd.ellipse([440 - rr, 72 - rr, 440 + rr, 72 + rr], fill=(255, 246, 214, a))
    sun = sun.filter(ImageFilter.GaussianBlur(10))
    scene.paste(sun, (0, 0), sun)
    glow = Image.new("RGBA", scene.size, (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    for cx, cy, scale in ((105, 178, 1.0), (300, 140, 0.8), (520, 205, 0.6)):
        for dx, dy, rx, ry in ((0, 0, 46, 20), (-34, 8, 30, 15), (36, 6, 34, 16), (8, -12, 30, 18)):
            gd.ellipse([cx + (dx - rx) * scale, cy + (dy - ry) * scale, cx + (dx + rx) * scale, cy + (dy + ry) * scale],
                       fill=(255, 255, 255, 235))
    glow = glow.filter(ImageFilter.GaussianBlur(1.6))
    scene.paste(glow, (0, 0), glow)
    d = ImageDraw.Draw(scene, "RGBA")
    d.ellipse([440 - 30, 72 - 30, 440 + 30, 72 + 30], fill=hexc("#fff4d2"))
    d.polygon([(0, horizon), (0, 262), (60, 248), (130, 258), (210, 240), (290, 262), (340, horizon)], fill=hexc("#7fa6b5"))
    vgradient(d, 0, horizon, sw, sh, [(0, hexc("#4f93bb")), (1, hexc("#1f557c"))])
    for _ in range(120):
        x, y = rng.randrange(0, sw), rng.randrange(horizon + 6, sh)
        ln = 6 + (y - horizon) * 0.12
        d.line([(x, y), (x + ln, y)], fill=(170, 214, 236, 150), width=1 + (y - horizon) // 70)
    d.polygon([(420, sh), (470, 330), (520, 300), (590, 290), (650, 300), (sw, 318), (sw, sh)], fill=hexc("#5b5e66"))
    d.polygon([(470, sh), (500, 345), (560, 318), (620, 326), (sw, 340), (sw, sh)], fill=hexc("#474a52"))
    lighthouse(d, 580, 298, 205, hexc("#fbf7ef"), hexc("#d8473f"), hexc("#2c3340"), hexc("#ffe08a"), (0, 0, 0, 45))
    boat(d, 165, 368, 1.0, hexc("#3b3f4a"), hexc("#fffaf0"), hexc("#f2b544"))
    boat(d, 330, 405, 0.75, hexc("#7a3b2e"), hexc("#fffaf0"), hexc("#fffaf0"))
    for x, y, s in ((470, 150, 9), (500, 172, 7), (452, 186, 6), (395, 228, 6)):
        gull(d, x, y, s, hexc("#2c3340"))
    text_layer = Image.new("RGBA", scene.size, (0, 0, 0, 0))
    td = ImageDraw.Draw(text_layer)
    td.text((34, 26), "Greetings from", font=font(28), fill=hexc("#1d3a5c"), stroke_width=3, stroke_fill=(255, 255, 255))
    td.text((30, 58), "FOGWHISTLE", font=font(70), fill=hexc("#d8473f"), stroke_width=5, stroke_fill=(255, 255, 255))
    td.text((36, 140), "a tiny harbor town in the fog", font=font(18), fill=hexc("#1d3a5c"), stroke_width=2,
            stroke_fill=(255, 255, 255))
    scene.paste(text_layer, (0, 0), text_layer)
    card.paste(scene, (14, 14))
    cd = ImageDraw.Draw(card)
    cd.rectangle([9, 9, W - 10, H - 10], outline=hexc("#d9ccae"), width=1)
    buf = io.BytesIO()
    card.save(buf, "PNG", optimize=True)
    png = buf.getvalue()
    assert png.endswith(b"IEND\xaeB`\x82")
    write_bytes("files/postcard.png", png + POSTCARD_TRAILER.encode("ascii"))

    # ---------------- lighthouse at dusk: a note hidden in the blue channel's lowest bit ----------------
    rng = random.Random(1114)
    W, H = 640, 400
    horizon = 270
    img = Image.new("RGB", (W, H))
    d = ImageDraw.Draw(img, "RGBA")
    vgradient(d, 0, 0, W, horizon, [(0, hexc("#121735")), (0.42, hexc("#382c62")), (0.78, hexc("#a24f6c")),
                                     (1, hexc("#f2a065"))])
    for _ in range(90):
        x, y = rng.randrange(0, W), rng.randrange(0, int(horizon * 0.62))
        a = rng.randint(120, 255)
        r = 1 if rng.random() < 0.85 else 2
        d.ellipse([x, y, x + r, y + r], fill=(255, 250, 235, a))
    moon = Image.new("L", (W, H), 0)
    md = ImageDraw.Draw(moon)
    md.ellipse([92, 48, 132, 88], fill=255)
    md.ellipse([102, 42, 142, 82], fill=0)
    img.paste(hexc("#f6ecd0"), (0, 0), moon)
    d = ImageDraw.Draw(img, "RGBA")
    d.polygon([(0, horizon), (0, 238), (50, 228), (120, 236), (190, 250), (250, 262), (300, horizon)], fill=hexc("#2b2348"))
    vgradient(d, 0, horizon, W, H, [(0, hexc("#5a3f6a")), (0.35, hexc("#2c2a52")), (1, hexc("#101429"))])
    for _ in range(140):
        x, y = rng.randrange(0, W), rng.randrange(horizon + 4, H)
        ln = 5 + (y - horizon) * 0.1
        warm = abs(x - 300) < 140 and y < horizon + 50
        color = (242, 160, 101, 110) if warm else (150, 140, 200, 70)
        d.line([(x, y), (x + ln, y)], fill=color, width=1)
    beam = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    bd = ImageDraw.Draw(beam)
    lamp = (545, 92)
    for k in range(16):
        spread = 4 + k * 3.2
        bd.polygon([lamp, (-40, lamp[1] - spread * 2.2), (-40, lamp[1] + spread * 1.4)], fill=(255, 226, 140, 12))
        bd.polygon([lamp, (W + 40, lamp[1] - spread * 0.8), (W + 40, lamp[1] + spread * 0.9)], fill=(255, 226, 140, 5))
    for rr, a in ((46, 26), (30, 46), (18, 80), (10, 140)):
        bd.ellipse([lamp[0] - rr, lamp[1] - rr, lamp[0] + rr, lamp[1] + rr], fill=(255, 220, 130, a))
    beam = beam.filter(ImageFilter.GaussianBlur(2.5))
    img.paste(beam, (0, 0), beam)
    d = ImageDraw.Draw(img, "RGBA")
    d.polygon([(390, H), (430, 262), (470, 240), (520, 226), (600, 222), (W, 230), (W, H)], fill=hexc("#1b1730"))
    d.polygon([(410, H), (450, 300), (520, 282), (W, 290), (W, H)], fill=hexc("#141126"))
    lighthouse(d, 545, 226, 150, hexc("#e9dfd6"), hexc("#b23b46"), hexc("#1b1730"), hexc("#ffe7a3"), (20, 10, 40, 90))
    for i in range(13):
        y = horizon + 5 + i * 9
        w = 8 + i * 3.2
        d.line([(290 - w, y), (290 + w, y)], fill=(250, 190, 120, max(18, 110 - i * 7)), width=2)
    for x, y, s in ((300, 120, 7), (330, 136, 5)):
        gull(d, x, y, s, hexc("#1b1730"))
    d.text((W - 44, H - 22), "O.W.", font=font(13), fill=(230, 215, 200, 160))

    # Hide the note: one bit per pixel, in the lowest bit of the BLUE value, row by row,
    # most significant bit of each byte first. The note repeats until the picture is full.
    bits_needed = W * H
    note = DUSK_NOTE.encode("ascii")
    stream = (note * (bits_needed // (len(note) * 8) + 1))
    px = img.load()
    for i in range(bits_needed):
        bit = (stream[i // 8] >> (7 - i % 8)) & 1
        x, y = i % W, i // W
        r, g, b = px[x, y]
        px[x, y] = (r, g, (b & 0xFE) | bit)
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    write_bytes("files/lighthouse-at-dusk.png", buf.getvalue())


def make_favicon():
    """favicon.ico for the site root: the same little lighthouse as the inline SVG icons.

    The pages all carry an SVG icon, but browsers still ask for /favicon.ico when they show a
    plain-text file such as robots.txt, and a 404 there is noise when you serve the site locally."""
    from PIL import Image, ImageDraw

    k = 8  # draw on a 34x34 grid (the SVG's viewBox) at 8x, then scale down for smooth edges
    img = Image.new("RGBA", (34 * k, 34 * k), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pts = lambda *xy: [(x * k, y * k) for x, y in zip(xy[::2], xy[1::2])]
    d.ellipse([1 * k, 1 * k, 33 * k, 33 * k], fill=(19, 38, 64, 255))
    d.polygon(pts(14, 11, 20, 11, 22, 28, 12, 28), fill=(242, 235, 221, 255))
    d.polygon(pts(13.2, 17.5, 20.8, 17.5, 21.35, 22, 12.65, 22), fill=(224, 81, 74, 255))
    d.rounded_rectangle([13.5 * k, 7 * k, 20.5 * k, 11 * k], radius=k, fill=(255, 210, 122, 255))
    d.polygon(pts(12.5, 7, 21.5, 7, 17, 4), fill=(224, 81, 74, 255))
    img = img.resize((256, 256), Image.LANCZOS)
    buf = io.BytesIO()
    img.save(buf, "ICO", sizes=[(16, 16), (32, 32), (48, 48)])
    write_bytes("favicon.ico", buf.getvalue())


# --------------------------------------------------------------------------- the server log

def make_log():
    rng = random.Random(20261114)
    events = []

    def add(t, level, component, text):
        events.append((t, len(events), f"{t:%Y-%m-%d %H:%M:%S} {level:<5} {component:<6} {text}"))

    def payload(obj):
        return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()

    start = datetime(2026, 11, 14, 20, 0, 0)
    end = datetime(2026, 11, 15, 1, 30, 0)

    # A monitoring box checks the portal every 30 seconds: the busiest address, but harmless.
    t = start
    while t < end:
        add(t, "INFO", "health", f"ip=10.0.0.5 action=healthcheck status=ok latency_ms={rng.randint(3, 19)}")
        t += timedelta(seconds=30)

    def session(user, ip, t, actions, fails=0, debug=True):
        for _ in range(fails):
            add(t, "INFO", "portal", f"ip={ip} user={user} action=login result=fail")
            t += timedelta(seconds=rng.randint(6, 25))
        add(t, "INFO", "portal", f"ip={ip} user={user} action=login result=ok")
        for kind, arg in actions:
            t += timedelta(seconds=rng.randint(20, 200))
            if kind == "view":
                add(t, "INFO", "portal", f"ip={ip} user={user} action=view page={arg}")
            elif kind == "download":
                add(t, "INFO", "portal", f"ip={ip} user={user} action=download file={arg}")
            else:
                add(t, "INFO", "portal", f"ip={ip} user={user} action={kind} result=ok")
                if debug:
                    add(t, "DEBUG", "portal", f"ip={ip} user={user} action={kind} payload={payload(arg)}")
        t += timedelta(seconds=rng.randint(30, 240))
        add(t, "INFO", "portal", f"ip={ip} user={user} action=logout")

    T = lambda hh, mm, ss=0: datetime(2026, 11, 14 if hh >= 12 else 15, hh, mm, ss)

    # Ezra turns on debug logging to chase a bug... and forgets to turn it off.
    session("ezra", "198.51.100.140", T(20, 1, 12), [
        ("view", "/portal/admin/settings"),
        ("update_settings", {"log_level": "DEBUG", "reason": "chasing the roster bug, turn off later"}),
    ], fails=2)
    session("hazel", "10.0.4.12", T(20, 14, 3), [
        ("view", "/portal/roster"),
        ("post_notice", {"title": "Storm warning", "body": "All boats stay in the harbor until the wind drops."}),
        ("view", "/portal/tides"),
        ("update_tides", {"station": "north-pier", "high": "04:12", "low": "10:31"}),
    ])
    session("pim", "10.0.4.31", T(20, 41, 40), [
        ("view", "/portal/beacon"),
        ("update_beacon", {"interval_s": 60, "scrambler": "on", "note": "unbreakable, obviously"}),
    ], fails=1)
    session("nell", "198.51.100.23", T(21, 5, 18), [
        ("search", {"q": "crate 1182 manifest"}),
        ("download", "customs-manifest.txt"),
        ("view", "/portal/roster"),
    ])
    session("keeper", "10.0.4.7", T(21, 32, 9), [
        ("view", "/portal/lighthouse"),
        ("update_lamp", {"lamp": "on", "foghorn": "auto", "interval_s": 30}),
    ])
    session("hazel", "10.0.4.12", T(22, 28, 51), [
        ("view", "/portal/roster"),
        ("roster_swap", {"shift": "night", "from": "pim", "to": "nell"}),
        ("search", {"q": "buoy 7 light"}),
    ])
    session("ezra", "198.51.100.140", T(23, 9, 30), [
        ("view", "/portal/admin/settings"),
        ("view", "/portal/roster"),
    ])

    # The intruder: probing, password guessing, then a backdoor account.
    ip = "203.0.113.77"
    t = T(23, 31, 5)
    for path in ("/admin", "/backup.zip", "/.env", "/portal/config.bak", "/old/", "/portal/admin"):
        add(t, "WARN", "web", f"ip={ip} status=404 path={path}")
        t += timedelta(seconds=rng.randint(8, 30))
    t = T(23, 34, 2)
    for user in ("admin", "admin", "admin", "hazel", "hazel", "root"):
        add(t, "INFO", "portal", f"ip={ip} user={user} action=login result=fail")
        t += timedelta(seconds=rng.randint(3, 6))
    t = T(23, 36, 0)
    while t < T(23, 52, 9):
        add(t, "INFO", "portal", f"ip={ip} user=keeper action=login result=fail")
        t += timedelta(seconds=rng.randint(3, 5))
    t = T(23, 52, 13)
    add(t, "INFO", "portal", f"ip={ip} user=keeper action=login result=ok")
    add(T(23, 52, 41), "INFO", "portal", f"ip={ip} user=keeper action=view page=/portal/users")
    add(T(23, 53, 7), "INFO", "portal", f"ip={ip} user=keeper action=create_user result=ok")
    add(T(23, 53, 7), "DEBUG", "portal", f"ip={ip} user=keeper action=create_user payload=" + payload(
        {"username": "seagull", "role": "harbormaster", "password": FLAGS["storm-night"]}))
    add(T(23, 53, 39), "INFO", "portal", f"ip={ip} user=keeper action=download file=keeper-journal.txt")
    add(T(23, 54, 2), "INFO", "portal", f"ip={ip} user=keeper action=logout")
    add(T(23, 57, 30), "INFO", "portal", f"ip={ip} user=seagull action=login result=ok")
    add(T(23, 57, 52), "INFO", "portal", f"ip={ip} user=seagull action=view page=/portal/vault")
    add(T(23, 58, 20), "INFO", "portal", f"ip={ip} user=seagull action=download file=harbor-keys.txt")
    add(T(23, 58, 44), "INFO", "portal", f"ip={ip} user=seagull action=logout")

    session("nell", "198.51.100.23", T(0, 41, 16), [
        ("view", "/portal/roster"),
        ("search", {"q": "who is seagull"}),
    ])

    events.sort()
    return "\n".join(line for _, _, line in events) + "\n"


# --------------------------------------------------------------------------- challenge text

def cipher_block(text):
    return f'<pre class="cipher">{html.escape(text)}</pre>'


def build_challenges(gen):
    harbor = {"href": "harbor/", "label": "Open the Harbor Authority website", "kind": "site"}
    portal = {"href": "harbor/portal/", "label": "Open the staff portal", "kind": "site"}
    devtools = {"href": "toolbox.html#tool=dev", "label": "Pocket DevTools (for phones)", "kind": "tool"}
    workbench = {"href": "toolbox.html#tool=text", "label": "Open the Text workbench", "kind": "tool"}

    return [
        # ------------------------------------------------------------------ web
        dict(
            id="under-the-hull", title="Under the Hull", category="web", difficulty="Easy", points=50,
            start=True, skill="Reading page source",
            summary="The Harbor Authority's brand-new website. Something was left below deck.",
            description="""
<p>Fogwhistle's Harbor Authority just launched its very first website. Ezra, the town's
part-time IT person, built it over a weekend and swears he cleaned everything up before launch.</p>
<p>A web page is more than what you see. Your browser downloads the page's <em>source code</em>
and only shows you part of it.</p>""",
            guide=[
                "Open the Harbor Authority website using the button under <b>Where to look</b>, and have a look around. Nothing odd? Good, that's the point.",
                "Now look underneath. On a computer, press <kbd>Ctrl</kbd>+<kbd>U</kbd> "
                "(<kbd>Cmd</kbd>+<kbd>Option</kbd>+<kbd>U</kbd> on a Mac). On a phone, use <b>View its source</b> instead.",
                "Read it like a detective, or search it (<kbd>Ctrl</kbd>+<kbd>F</kbd>) for the thing every flag starts with.",
                "Copy the whole flag, from <code>FLAG{</code> to <code>}</code>, paste it into the flag box and press Submit.",
            ],
            links=[harbor, {"href": "toolbox.html#tool=dev&src=harbor/index.html", "label": "View its source", "kind": "tool"}],
            hints=[
                (5, 'Developers leave notes for themselves in <em>comments</em>, which look like <code>&lt;!-- this --&gt;</code>. The page never shows them, but the source does.'),
                (10, 'Look through the source near the harbor notices. Ezra signed the comment you want.'),
            ],
            lesson="""
<p><strong>What happened:</strong> a note with a secret was left in an HTML comment. Comments are
invisible on the page, but everything in the HTML, CSS and JavaScript is sent to every visitor.</p>
<p><strong>Defend it:</strong> never put passwords, keys or internal notes in front-end code. Strip
comments in your build step, review exactly what gets deployed, and use secret-scanning tools that
block commits containing passwords or keys.</p>""",
        ),
        dict(
            id="no-robots-allowed", title="No Robots Allowed", category="web", difficulty="Easy", points=75,
            skill="Checking robots.txt",
            summary="The harbor website asks robots to stay out of one place. Humans weren't mentioned.",
            description="""
<p>Search engines send robots (crawlers) to read websites. A website can ask them to skip some of
its pages using a small, public text file that crawlers check before anything else.</p>
<p>The Harbor Authority's website lives in the <code>harbor/</code> folder of this site, so treat
that folder as the website's root.</p>""",
            links=[harbor],
            hints=[
                (4, "Crawlers look for one particular text file at the root of every website, and its name is hiding in this challenge's title."),
                (7, 'The file is <code>robots.txt</code>. Open the harbor website and add <code>robots.txt</code> to the end of its address, right after <code>harbor/</code>.'),
                (12, 'Every path after <code>Disallow:</code> is somewhere the owners would rather nobody looked. Paths start from <code>harbor/</code>, so add one to the end of that address.'),
            ],
            lesson="""
<p><strong>What happened:</strong> <code>robots.txt</code> politely asks well-behaved crawlers not to
index some paths. It is public, it is not a lock, and listing a private page there points
straight at it.</p>
<p><strong>Defend it:</strong> protect private pages with real authentication and permission checks
on the server. Keep sensitive paths out of <code>robots.txt</code> entirely; to keep a public page out
of search results, use a <code>noindex</code> tag or header instead.</p>""",
        ),
        dict(
            id="staff-only", title="Staff Only", category="web", difficulty="Medium", points=100,
            skill="Reading JavaScript in DevTools",
            summary="The staff portal has a login page. The login page has a problem.",
            description="""
<p>The Harbor Authority's staff portal lets the crew check the duty roster. Ezra wrote the login
page too, and he is very proud that the password is <q>not stored in plain text</q>.</p>
<p>You don't have an account. Get in anyway.</p>""",
            links=[portal, workbench, devtools],
            hints=[
                (5, 'Where does the password check happen: on a server, or in your browser?'),
                (10, "View the login page's source and follow its <code>&lt;script src=...&gt;</code> to the file that does the checking. The username is in there too."),
                (15, "Read what <code>decodeSecret</code> does to the stored text: two steps, and the Toolbox's Text workbench has a button for each."),
            ],
            lesson="""
<p><strong>What happened:</strong> the login check ran in JavaScript, in your browser, so anyone can
read it. Encoding the password (reversing it, base64) hides nothing, because encoding has no key.</p>
<p><strong>Defend it:</strong> check passwords on the server, never in the browser. Store only slow,
salted password hashes (bcrypt, scrypt or Argon2), and add rate limiting and multi-factor
authentication.</p>""",
        ),
        dict(
            id="promotion", title="Promotion", category="web", difficulty="Medium", points=125,
            skill="Editing localStorage",
            summary="You're in as a deckhand. The Harbormaster's vault wants a harbormaster.",
            description="""
<p>Inside the staff portal there's a vault on the dashboard that only the Harbormaster may open.
How does the portal remember who you are, and what you're allowed to do?</p>
<p>Get into the portal first (see <b>Staff Only</b>), then give yourself a promotion.</p>""",
            links=[portal, devtools],
            hints=[
                (7, 'You logged in once and the portal still knows you. It must have saved something in your browser.'),
                (12, "Look in the portal's <b>Local storage</b>: DevTools (<kbd>F12</kbd>) &rarr; <b>Application</b> (<b>Storage</b> in Firefox), or Pocket DevTools in the Toolbox."),
                (18, 'The saved note lists your role, and nothing stops you editing it. The locked vault tells you which role it wants. Reload the dashboard afterwards.'),
            ],
            lesson="""
<p><strong>What happened:</strong> the portal stored your role in <code>localStorage</code> and
believed whatever it found there. Your browser belongs to you: localStorage, cookies, hidden form
fields and JavaScript variables can all be edited.</p>
<p><strong>Defend it:</strong> the server decides who someone is and what they may do. Keep sessions
on the server (or use signed tokens the server verifies) and check permissions on the server for
every single request.</p>""",
        ),
        # ------------------------------------------------------------------ crypto
        dict(
            id="message-in-a-bottle", title="Message in a Bottle", category="crypto", difficulty="Easy", points=50,
            skill="Brute-forcing a Caesar cipher",
            summary="A bottle washed up on the beach. The note inside is gibberish... or is it?",
            description=f"""
<p>Nell from customs found this note in a bottle on Fogwhistle beach. The letters are scrambled,
but those curly braces look awfully familiar.</p>
{cipher_block(gen["bottle"])}""",
            links=[workbench],
            hints=[
                (3, 'The word before the curly brace has four letters, and you already know what it should say. How far did each letter move?'),
                (5, "Every letter moved the same number of places along the alphabet, wrapping around from Z to A. That's a <em>Caesar cipher</em>, one of the oldest there is."),
                (7, 'There are only 25 possible shifts, so you can simply try them all. The Text workbench has a button for that.'),
            ],
            lesson="""
<p><strong>What happened:</strong> a Caesar cipher has only 25 possible keys, so trying every one
(a <em>brute-force attack</em>) takes a computer, or a patient human, a few seconds.</p>
<p><strong>Defend it:</strong> never invent your own cipher. Use modern, well-tested encryption such as
AES-GCM from a trusted library, with keys far too large to try one by one.</p>""",
        ),
        dict(
            id="barnacles", title="Barnacles", category="crypto", difficulty="Easy", points=75,
            skill="Spotting and peeling encodings",
            summary="Customs “encrypted” a manifest by wrapping it in layer after layer.",
            description=f"""
<p>The customs office says this line from a cargo manifest is <q>encrypted four times, so it's four
times as safe</q>. Scrape off the barnacles.</p>
{cipher_block(gen["onion"])}""",
            links=[workbench],
            hints=[
                (5, "This isn't a cipher, so there's no key to find. It's <em>encoding</em>: the same text written in a different alphabet, several times over."),
                (8, 'Base64 text often <em>ends</em> with one or two <code>=</code> signs. Where are the <code>=</code> signs here?'),
                (10, 'Turn it around first. After that, look at each result before you choose: only <code>0-9</code> and <code>a-f</code> means hex, a wider mix of letters means base64. <b>Use output as input</b> moves you to the next layer.'),
            ],
            lesson="""
<p><strong>What happened:</strong> encoding (base64, hex, reversing) changes how data looks, not who
can read it. There is no key, so anyone can undo it, and stacking more layers adds no security.</p>
<p><strong>Defend it:</strong> treat base64 as plain text when you review code, configs or logs; it is
everywhere, from email attachments to HTTP login headers. If something must stay secret, encrypt it
with a real key and keep that key secret.</p>""",
        ),
        dict(
            id="keepers-journal", title="The Keeper's Journal", category="crypto", difficulty="Medium", points=150,
            skill="Vigenère and known plaintext",
            summary="The lighthouse keeper writes her journal in code. The key isn't hard to find.",
            description=f"""
<p>Odalys Wick, Fogwhistle's lighthouse keeper, writes her journal with a <em>Vigen&egrave;re
cipher</em>: each letter is shifted by a different amount, following a secret keyword that
repeats. She says the keyword is <q>a name I could never forget</q>.</p>
{cipher_block(gen["journal"])}""",
            links=[harbor, workbench],
            hints=[
                (10, 'People often pick keys and passwords from their own lives. Where could you read about Odalys?'),
                (15, "The Harbor Authority's <b>staff page</b> says who she lives with. Try that name in the Text workbench's Vigen&egrave;re box."),
                (20, 'To check a guess, use the part you already know: the flag starts with <code>FLAG</code>. For each letter, key = cipher &minus; plain (A=0 &hellip; Z=25). The key letters you get should appear in the name, which repeats.'),
            ],
            lesson="""
<p><strong>What happened:</strong> two mistakes. The key came from public information (a pet's name on
a staff page), and attackers research their targets before guessing. And Vigen&egrave;re repeats
its key, which leaks patterns: a few known letters (like <code>FLAG</code>) give away key letters,
and frequency analysis can break it with no guessing at all.</p>
<p><strong>Defend it:</strong> use long, random passwords and keys from a password manager, never
names or birthdays, and use modern encryption instead of historical ciphers.</p>""",
        ),
        dict(
            id="static-on-the-beacon", title="Static on the Beacon", category="crypto", difficulty="Medium",
            points=175, skill="Known-plaintext attack on XOR",
            summary="The radio beacon scrambles every message with XOR. We caught one.",
            description=f"""
<p>Pim Gannet runs Fogwhistle's radio beacon. To keep messages private, the beacon XORs every
message with a secret four-letter word, repeated over and over. Last night it sent this
(bytes written in hexadecimal):</p>
{cipher_block(gen["beacon"])}
<p>Pim says it's unbreakable without the key. But you know one thing for sure: like every flag,
the message starts with <code>FLAG{{</code>.</p>""",
            links=[workbench],
            hints=[
                (10, 'XOR undoes itself. If <code>cipher = plain XOR key</code>, then <code>key = cipher XOR plain</code>.'),
                (15, "You know the first four letters of the message, and the key is four letters long. That's enough."),
                (20, 'In the Text workbench, XOR the message with the key <code>FLAG</code>. The first four characters that come out are the real key. Now XOR the message again with that.'),
            ],
            lesson="""
<p><strong>What happened:</strong> knowing a little of the plaintext revealed the repeating key
immediately. Real messages are full of predictable bytes (file headers, greetings, protocol
fields), so known-plaintext attacks are very practical.</p>
<p><strong>Defend it:</strong> use authenticated encryption such as AES-GCM or ChaCha20-Poly1305 from a
trusted library, never reuse a key stream, and never build your own cipher.</p>""",
        ),
        # ------------------------------------------------------------------ forensics
        dict(
            id="postcard", title="Postcard from Fogwhistle", category="forensics", difficulty="Easy", points=75,
            skill="Looking inside files",
            summary="A cheerful postcard. Some of it doesn't show up on screen.",
            description="""
<p>The Harbor Authority mails this postcard to visitors. Ezra designed it. It looks perfectly
normal, but the file is a little bigger than a picture this size should be.</p>
<figure class="evidence"><img src="files/postcard.png" width="720" height="480" loading="lazy"
alt="A postcard reading Greetings from Fogwhistle: a red and white lighthouse on rocks, sailboats, gulls and a sunny sky."></figure>""",
            links=[
                {"href": "files/postcard.png", "label": "Download postcard.png", "kind": "download"},
                {"href": "toolbox.html#tool=file&src=files/postcard.png", "label": "Open in the File inspector",
                 "kind": "tool"},
            ],
            hints=[
                (5, 'Image viewers only show the pixels. A file is just bytes, and you can look at those directly.'),
                (8, "Open it in the Toolbox's File inspector, which lists the pieces a PNG is made of and any readable text inside."),
                (10, 'Every PNG ends with a piece called <code>IEND</code>, and image viewers stop reading there. What comes after it?'),
            ],
            lesson="""
<p><strong>What happened:</strong> many file formats mark their own end, and programs ignore anything
after it, so a file can quietly carry extra data: hidden notes, or even a whole second file.</p>
<p><strong>Defend it:</strong> check uploaded files for trailing data, and re-encode images on the
server, which throws away anything extra (and the metadata). Strip metadata such as GPS location
from photos before you publish them.</p>""",
        ),
        dict(
            id="lighthouse-at-dusk", title="Lighthouse at Dusk", category="forensics", difficulty="Medium",
            points=150, skill="Least-significant-bit steganography",
            summary="A painting of the lighthouse. One color is hiding something in plain sight.",
            description="""
<p>Odalys painted the lighthouse at dusk (on a computer) and hung it in the Harbor Authority
office. She mentioned that she <q>tucked a note into the blue</q>. The picture looks completely
normal.</p>
<figure class="evidence"><img src="files/lighthouse-at-dusk.png" width="640" height="400" loading="lazy"
alt="A painting of a lighthouse on a cliff at dusk, its beam sweeping across a purple and orange sky over the sea."></figure>""",
            links=[
                {"href": "files/lighthouse-at-dusk.png", "label": "Download lighthouse-at-dusk.png",
                 "kind": "download"},
                {"href": "toolbox.html#tool=image&src=files/lighthouse-at-dusk.png", "label": "Open in the Image lab",
                 "kind": "tool"},
            ],
            hints=[
                (10, 'Each pixel is three numbers from 0 to 255: red, green and blue. Changing the last bit of one of them (say 200 to 201) is far too small for an eye to notice.'),
                (12, "In the Toolbox's Image lab, compare <b>bit 0</b> of the three color channels. One looks like TV static."),
                (18, 'Under <b>Extract hidden bits</b>, tick only the channel with the static, keep bit 0, and extract.'),
            ],
            lesson="""
<p><strong>What happened:</strong> hiding data in the least significant bits of pixels is called
<em>steganography</em>. Each change is invisible, but together they hold a lot: this picture has
room for 32,000 characters. It is used for watermarks, and for sneaking data past filters.</p>
<p><strong>Defend it:</strong> re-encoding, resizing or compressing images destroys LSB payloads, and
security tools use statistics to notice when the lowest bits look too random to be a photo.</p>""",
        ),
        dict(
            id="storm-night", title="Storm Night", category="forensics", difficulty="Medium", points=150,
            skill="Log analysis",
            summary="Someone got into the staff portal during the storm. The logs saw everything.",
            description="""
<p>On the night of the big storm, the staff portal's server kept a log of everything that
happened. The next morning there was an account that nobody remembered creating.</p>
<p>Find the intruder, work out what they did, and recover the flag they left behind.</p>""",
            links=[
                {"href": "files/portal-storm.log", "label": "Download portal-storm.log", "kind": "download"},
                {"href": "toolbox.html#tool=log&src=files/portal-storm.log", "label": "Open in the Log explorer",
                 "kind": "tool"},
            ],
            hints=[
                (15, "The busiest address isn't always the suspicious one. Filter the log for failed logins "
                     "(<code>result=fail</code>), then count them by IP address."),
                (25, "Follow the intruder's IP address after its first successful login. What did it create? "
                     "<code>DEBUG</code> lines record extra detail."),
                (35, "The <code>payload=</code> value is base64-encoded JSON. Decode it in the Text "
                     "workbench."),
            ],
            lesson="""
<p><strong>What happened:</strong> hundreds of failed logins from one address, then a success, is a
classic password-guessing (<em>brute-force</em>) attack. Then the log itself leaked a secret:
debug logging, switched on earlier that evening and never switched off, recorded a password.</p>
<p><strong>Defend it:</strong> rate-limit and lock out repeated failures, use multi-factor
authentication, and alert on unusual login patterns. Never write passwords or tokens to logs,
and turn debug logging off in production.</p>""",
        ),
        # ------------------------------------------------------------------ reversing
        dict(
            id="foghorn-override", title="Foghorn Override", category="reversing", difficulty="Hard", points=200,
            skill="Reverse engineering JavaScript",
            summary="The foghorn has a manual override. The code check runs in your browser.",
            description="""
<p>During storms, the lighthouse foghorn can be sounded by hand from its control panel, if you
know the override code. Ezra <q>protected</q> the code check by scrambling its JavaScript so that
nobody could read it.</p>
<p>The override code is the flag. This is the hardest puzzle in town, and it's much easier on a
computer, where you can run code in the Console.</p>""",
            links=[{"href": "lighthouse/", "label": "Open the foghorn control panel", "kind": "site"}, devtools],
            hints=[
                (20, "Open DevTools (<kbd>F12</kbd>) &rarr; <b>Sources</b> and find <code>foghorn.js</code>. "
                     "The <b>{}</b> button pretty-prints it. Work out what each odd name means, one at a time; "
                     "you can run any piece in the Console to see what it returns."),
                (40, "The check takes each character of your input, XORs it with a repeating key, adds a "
                     "number based on its position, and compares the result with a stored list. Every step "
                     "can be undone: subtraction undoes addition, and XOR undoes itself."),
                (50, "Character <code>i</code> is compared with <code>stored[(i * 7) % length]</code>, so to "
                     "rebuild character <code>i</code>: take that stored number, subtract <code>i * 13</code> "
                     "(wrapping around 256), then XOR with <code>key[i % 5]</code>."),
            ],
            decoys=[(DECOY_FOGHORN,
                     "That's the code from the retired v1 function. Notice that nothing ever calls it: the "
                     "panel uses <code>foghornCheck</code>. Read what the real check does.")],
            lesson="""
<p><strong>What happened:</strong> obfuscation makes code tedious to read, never secret. Code that
runs on someone else's computer can be pretty-printed, paused in a debugger, and run backwards.</p>
<p><strong>Defend it:</strong> keep secrets and important checks on the server, and treat everything
you ship to users (JavaScript, apps, game clients) as public.</p>""",
        ),
    ]


# The story: three chapters, in the order the board recommends. Every log entry has to make sense
# whatever order the player solves things in.
CHAPTERS = [
    ("First Light", "Small leaks around the harbor. A gentle start: no tools to install, nothing to know first.",
     ["under-the-hull", "message-in-a-bottle", "no-robots-allowed", "postcard", "barnacles"]),
    ("Behind the Counter", "The harbor's staff trust their locks, their pictures and their diaries a little too much.",
     ["staff-only", "promotion", "lighthouse-at-dusk", "keepers-journal"]),
    ("The Long Storm", "Radio static, a break-in, and the foghorn itself. The hardest puzzles in town.",
     ["static-on-the-beacon", "storm-night", "foghorn-override"]),
]

STORY = {
    "under-the-hull": "Ezra goes pink, deletes the note, and then quietly checks every other page. Twice. Harbor website: one leak fewer.",
    "message-in-a-bottle": "Nell laughs out loud: customs has been scrambling its notes the very same way for years. The code wheel goes into the town museum.",
    "no-robots-allowed": "The Harbormaster reads your report in silence, then asks for a real lock on that page. The sign saying “please don't look” comes down.",
    "postcard": "Four hundred postcards go back to the printer. The new ones are smaller, and contain only a postcard.",
    "barnacles": "Customs crosses out “encrypted four times” and writes “wrapped four times”. Nell orders some actual encryption.",
    "staff-only": "The password check moves off the login page and onto the server, where visitors can't read it. Ezra also picks a better password.",
    "promotion": "For one afternoon you were Harbormaster. The real one asks for the hat back, and has the server decide who's who from now on.",
    "lighthouse-at-dusk": "Odalys is delighted: in all this time, nobody else had looked closely enough at the painting. It stays on the wall, with a small brass plaque.",
    "keepers-journal": "Odalys changes her keyword to something long and random. The cat it was named after does not seem to mind.",
    "static-on-the-beacon": "Pim stares at the four letters you wrote down, then unplugs the scrambler. The beacon gets proper encryption before nightfall.",
    "storm-night": "You hand the council a timeline: the guessing, the way in, the account left behind. The account is closed, and the portal now locks out anyone who guesses too often.",
    "foghorn-override": "The horn sounds once, long and low, because you told it to. Then Ezra moves the code check somewhere safer, and the whole town hears the difference: silence, exactly when there should be.",
}

FINALE = """
<p>The first real storm of winter comes in just after midnight. The harbor lights stay on. The
beacon talks only to the boats it should. Somebody, somewhere out in the dark, tries the old doors
one after another, and finds every one of them shut.</p>
<p>In the morning there's a parcel on your desk: a brass whistle, a postcard (you check; it's only
a postcard) and a note signed by Ezra, Nell, Pim, Odalys and the Harbormaster.</p>
<blockquote>You found everything we'd missed, and then you showed us how to fix it. That second part
is what makes a keeper. The light is yours.</blockquote>"""


def main():
    print("Building Fogwhistle CTF...")
    for cid, rel in PLAIN_IN_PAGES.items():
        page = (ROOT / rel).read_text(encoding="utf-8")
        assert FLAGS[cid] in page, f"{rel} should contain the flag for {cid}"

    gen = {
        "bottle": caesar(BOTTLE_NOTE, CAESAR_SHIFT),
        "journal": vigenere(JOURNAL, VIGENERE_KEY),
        "onion": onion(FLAGS["barnacles"]),
        "beacon": hex_block(xor_bytes(FLAGS["static-on-the-beacon"].encode(), XOR_KEY)),
    }
    assert vigenere(gen["journal"], VIGENERE_KEY, decrypt=True) == JOURNAL

    make_images()
    make_favicon()
    write_text("files/portal-storm.log", make_log())

    secret = base64.b64encode(PORTAL_PASSWORD.encode()).decode()[::-1]
    write_text("harbor/portal/login.js", fill_template("login.js", {"SECRET": secret}))
    codes = lambda flag: ", ".join(str(ord(c) ^ DASHBOARD_XOR) for c in flag)
    write_text("harbor/portal/dashboard.js", fill_template("dashboard.js", {
        "MOTD": codes(FLAGS["staff-only"]), "VAULT": codes(FLAGS["promotion"])}))
    write_text("lighthouse/foghorn.js", fill_template("foghorn.js", {
        "TARGET": foghorn_target(FLAGS["foghorn-override"]).hex(),
        "KEY": ",".join(f"0x{k:x}" for k in FOGHORN_KEY),
        "MUL": f"0x{FOGHORN_MUL:x}",
        "STEP": f"0x{FOGHORN_STEP:x}",
        "DECOY": js_hex_escape(DECOY_FOGHORN),
    }))

    challenges = build_challenges(gen)
    assert [c["id"] for c in challenges] == list(FLAGS), "every flag needs exactly one challenge"
    order = [cid for _, _, ids in CHAPTERS for cid in ids]
    assert sorted(order) == sorted(FLAGS) == sorted(STORY), "every challenge needs a chapter and a log entry"
    challenges.sort(key=lambda c: order.index(c["id"]))
    data = {"version": 1, "finale": b64(FINALE.strip()),
            "chapters": [{"title": t, "intro": i, "ids": ids} for t, i, ids in CHAPTERS],
            "categories": ["web", "crypto", "forensics", "reversing"], "challenges": []}
    for c in challenges:
        data["challenges"].append({
            "id": c["id"], "title": c["title"], "category": c["category"], "difficulty": c["difficulty"],
            "points": c["points"], "start": c.get("start", False), "skill": c["skill"],
            "summary": c["summary"], "description": c["description"].strip(),
            "guide": c.get("guide", []), "links": c["links"],
            "hash": sha256(FLAGS[c["id"]]),
            "hints": [{"cost": cost, "text": b64(text)} for cost, text in c["hints"]],
            "decoys": [{"hash": sha256(flag), "message": b64(msg)} for flag, msg in c.get("decoys", [])],
            "story": b64(STORY[c["id"]]),
            "lesson": b64(c["lesson"].strip()),
        })
    header = (
        "/*\n"
        " * Fogwhistle CTF: challenge data. GENERATED by dev/build.py; edit that file, not this one.\n"
        " *\n"
        " * Flags are stored only as SHA-256 hashes: your answer is hashed in the browser and the\n"
        " * two hashes are compared. Hints and lessons are base64-encoded so you don't spoil them\n"
        " * by accident while reading the source. Decoding them is allowed, but where's the fun?\n"
        " */\n"
    )
    write_text("js/challenges.js", header + "window.FOGWHISTLE = " + json.dumps(data, indent=1, ensure_ascii=False) + ";\n")
    print(f"Done: {len(challenges)} challenges, {sum(c['points'] for c in challenges)} points in total.")


if __name__ == "__main__":
    main()
