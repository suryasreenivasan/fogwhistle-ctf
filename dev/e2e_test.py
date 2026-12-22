#!/usr/bin/env python3
"""
!!!  SPOILERS  !!!  End-to-end test of Fogwhistle CTF in a real browser (headless Edge or Chrome).

It serves the site on a local port and plays it the way a person would: submits every flag that
dev/solve.py finds through the challenge dialog, checks scoring, hints, wrong answers and the
decoy, logs into the staff portal and edits localStorage, sounds the foghorn, and uses every tool
in the Toolbox. Any JavaScript error on any page fails the test.

Usage:
  python dev/e2e_test.py                  run the test
  python dev/e2e_test.py --screenshots    ...and save the README screenshots to docs/screenshots/
  python dev/e2e_test.py --headed         watch it happen in a visible browser window
"""
import functools
import hashlib
import http.server
import json
import re
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import solve  # noqa: E402
from cdp import Browser  # noqa: E402

ROOT = solve.ROOT
sys.path.insert(0, str(ROOT))
from serve import Handler as SiteHandler  # noqa: E402

SHOTS = ROOT / "docs" / "screenshots"
PORTAL_KEY = "fogwhistle.portal.session"
PROGRESS_KEY = "fogwhistle.ctf.progress.v1"


class QuietHandler(SiteHandler):
    """The same server serve.py runs (HTTP/1.1, fixed content types), minus the request log."""

    def log_message(self, *args):
        pass


def serve():
    handler = functools.partial(QuietHandler, directory=str(ROOT))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


results = {"passed": 0, "failed": 0}


def check(condition, what):
    results["passed" if condition else "failed"] += 1
    print(f"  {'ok  ' if condition else 'FAIL'} {what}")


def js(value):
    return json.dumps(value)


class Site:
    def __init__(self, browser, base):
        self.b = browser
        self.base = base

    def goto(self, path):
        self.b.goto(self.base + path)

    def eval(self, expr):
        return self.b.eval(expr)

    def wait(self, expr, timeout=10.0):
        end = time.time() + timeout
        while True:
            try:
                # Boolean(): a DOM element would come back over the protocol as {} (falsy in Python).
                if self.b.eval(f"Boolean({expr})"):
                    return True
            except RuntimeError:
                pass  # the page is navigating; try again
            if time.time() > end:
                raise TimeoutError(f"timed out waiting for: {expr}")
            time.sleep(0.1)

    def text(self, selector):
        return self.eval(f"(document.querySelector({js(selector)}) || {{}}).textContent || ''")

    def click(self, selector):
        self.eval(f"document.querySelector({js(selector)}).click()")

    def set_value(self, selector, value, event="input"):
        self.eval(
            f"(() => {{ const el = document.querySelector({js(selector)}); el.value = {js(value)}; "
            f"el.dispatchEvent(new Event({js(event)}, {{bubbles: true}})); }})()"
        )

    def open_challenge(self, cid, title):
        self.eval(f"location.hash = '#c={cid}'")
        self.wait(f"document.querySelector('#challenge').open && document.querySelector('#dlg-title').textContent === {js(title)}")

    def submit(self, flag):
        self.eval(
            f"(() => {{ document.querySelector('#flag-input').value = {js(flag)}; "
            f"document.querySelector('#flag-form').requestSubmit(); }})()"
        )
        time.sleep(0.3)
        return self.text("#feedback")


def board_tests(s, flags, data, decoy):
    chs = data["challenges"]
    titles = {c["id"]: c["title"] for c in chs}
    total = sum(c["points"] for c in chs)

    print("\nChallenge board")
    s.goto("index.html")
    s.eval("localStorage.clear()")
    s.goto("index.html")
    check(s.eval("document.querySelectorAll('#grid .card').length") == len(chs), f"board shows {len(chs)} challenge cards")
    check(s.text("#score-top") == "0" and s.text("#rank-top") == "Landlubber", "a new player starts with 0 points as a Landlubber")
    s.click('.chip[data-cat="crypto"]')
    visible = s.eval("[...document.querySelectorAll('#grid .card')].filter(c => !c.classList.contains('hidden')).length")
    check(visible == sum(c["category"] == "crypto" for c in chs), "the Crypto filter shows only crypto challenges")
    s.click('.chip[data-cat="all"]')

    print("\nSHA-256 (WebCrypto and the pure-JavaScript fallback)")
    for sample in ["", "abc", "a" * 55, "a" * 56, "a" * 64, "a" * 119, "Fogwhistle ✓ harbor", flags["foghorn-override"]]:
        got = s.eval(
            f"(async () => [await FogHash.sha256Hex({js(sample)}), "
            f"FogHash.toHex(FogHash.sha256Bytes(new TextEncoder().encode({js(sample)})))])()"
        )
        want = hashlib.sha256(sample.encode()).hexdigest()
        check(got == [want, want], f"hash of a {len(sample)}-character string matches Python's hashlib")

    print("\nAnswers that aren't right")
    s.open_challenge("under-the-hull", titles["under-the-hull"])
    check("Not quite" in s.submit("FLAG{definitely_not_it}"), "a wrong flag is rejected")
    s.submit("FLAG{nope}")
    check("Hint 1" in s.submit("FLAG{nope_again}"), "a third wrong answer points to the next hint")
    check(s.eval("document.querySelectorAll('.guide li').length") == 4, "the first challenge has guided steps")
    check("capital" in s.submit("flag{lowercase}"), "a lowercase flag{ gets a helpful message")
    check("Flags look like" in s.submit("no braces at all"), "text that isn't a flag gets a format reminder")
    check("belongs to" in s.submit(flags["promotion"]), "another challenge's flag is recognised and redirected")
    s.open_challenge("foghorn-override", titles["foghorn-override"])
    check("retired v1" in s.submit(decoy), "the decoy flag from foghorn.js gets its own message")

    print("\nHints")
    s.open_challenge("message-in-a-bottle", titles["message-in-a-bottle"])
    s.click('[data-hint="0"]')
    check("Sure?" in s.text('[data-hint="0"]'), "revealing a hint asks for confirmation first")
    s.click('[data-hint="0"]')
    s.wait("document.querySelector('.hint-text')")
    check("Worth 47 after hints" in s.text("#dlg-meta"), "a 3-point hint lowers the reward from 50 to 47")
    check(s.eval("document.querySelector('[data-hint=\"1\"]') !== null"), "hint 2 becomes available after hint 1")

    print("\nSolving every challenge through the dialog")
    for n, c in enumerate(chs):
        s.open_challenge(c["id"], c["title"])
        # The first one is pasted with stray spaces around it, which should be forgiven.
        s.submit(f"  {flags[c['id']]} \n" if n == 0 else flags[c["id"]])
        solved = s.wait("document.querySelector('#solved-panel') && document.querySelector('.lesson')", timeout=5)
        lesson = s.text(".lesson")
        check(bool(solved) and "What this teaches" in lesson and "Defend it" in lesson,
              f"{c['title']}: flag accepted, lesson shown" + (" (with stray spaces)" if n == 0 else ""))
    expected = total - 3
    s.wait(f"document.querySelector('#score-top').textContent === '{expected}'")
    check(s.text("#score-top") == str(expected), f"final score is {expected} of {total} (one 3-point hint used)")
    check(s.text("#rank-top") == "Keeper of the Light", "rank after solving everything is Keeper of the Light")
    check(s.eval("document.querySelectorAll('#grid .card.solved').length") == len(chs), "every card shows as captured")
    check(s.eval("document.querySelector('#complete-banner').classList.contains('show')"), "the all-flags banner appears")
    check("free" in s.text(".hints"), "hints are free once a challenge is solved")
    s.eval("document.querySelector('#challenge').close()")
    s.goto("index.html")
    check(s.text("#score-top") == str(expected), "progress survives a page reload")
    stored = json.loads(s.eval(f"localStorage.getItem({js(PROGRESS_KEY)})"))
    leaked = [cid for cid in flags if flags[cid] in json.dumps(stored)]
    check(not leaked, "saved progress contains no flags")


def story_tests(s, flags, data):
    print("\nStory, ending and older saves")
    ids = [i for ch in data["chapters"] for i in ch["ids"]]
    s.goto("index.html")
    check("The light stays on" in s.text("#complete-banner") and "brass whistle" in s.text("#complete-banner"),
          "the ending is shown again after a reload")
    # A version 1 save: no "v", both of the two old hints bought on one challenge, one bought on another.
    old = {"solved": {"under-the-hull": {"at": 1760000000000, "award": 45}},
           "hints": {"under-the-hull": [0], "barnacles": [0, 1], "postcard": [0], "storm-night": [0, 1]}}
    s.eval(f"localStorage.setItem({js(PROGRESS_KEY)}, {js(json.dumps(old))})")
    s.goto("index.html")
    check(s.text("#score-top") == "45" and s.text("#rank-top") == "Deckhand", "an old save keeps its score and rank")
    check("Message in a Bottle" in s.text("#cta"), "the main button continues with the next challenge")
    check(s.text('.chapter[data-chapter="0"] .chapter-count') == "1 of 5", "chapter progress is counted")
    for cid, worth, shown in [("barnacles", 52, 3), ("postcard", 70, 1), ("storm-night", 110, 2)]:
        title = next(c["title"] for c in data["challenges"] if c["id"] == cid)
        s.open_challenge(cid, title)
        check(f"Worth {worth} after" in s.text("#dlg-meta") and s.eval("document.querySelectorAll('.hint-text').length") == shown,
              f"{title}: old hints carry over at no extra cost")
    s.open_challenge("barnacles", "Barnacles")
    s.submit(flags["barnacles"])
    s.wait("document.querySelector('#solved-panel')")
    check("Harbor log" in s.text("#solved-panel") and "2 of 5" in s.text("#solved-panel"), "a solve shows a log entry and chapter progress")
    s.eval("localStorage.clear()")


def world_tests(s, flags, decoy):
    user, password, role, _, _ = solve.portal_session_flags()

    print("\nThe harbor website")
    s.goto("harbor/robots.txt")
    check("Disallow" in s.eval("document.body.innerText"), "harbor/robots.txt is served")
    s.goto("harbor/harbormaster-private/")
    check(flags["no-robots-allowed"] in s.eval("document.body.innerText"), "the disallowed page shows its flag")
    s.goto("harbor/")
    check(flags["under-the-hull"] not in s.eval("document.body.innerText"), "the homepage doesn't show the comment flag on screen")

    print("\nStaff portal")
    s.goto("harbor/portal/")
    s.eval(f"localStorage.removeItem({js(PORTAL_KEY)})")
    s.goto("harbor/portal/")
    s.eval(f"document.querySelector('#username').value = {js(user)}; document.querySelector('#password').value = 'wrong';"
           "document.querySelector('#login-form').requestSubmit()")
    check("Wrong" in s.text("#login-error"), "a wrong password is refused")
    s.eval(f"document.querySelector('#password').value = {js(password)}; document.querySelector('#login-form').requestSubmit()")
    s.wait("location.pathname.endsWith('dashboard.html') && document.readyState === 'complete' && "
           "document.querySelector('#motd-flag') && document.querySelector('#motd-flag').textContent.length > 0")
    check(s.text("#motd-flag") == flags["staff-only"], "logging in with the password from login.js shows the Staff Only flag")
    check("Locked" in s.text("#vault-status") and s.text("#vault-flag") == "", "the vault stays locked for a deckhand")
    s.eval(f"localStorage.setItem({js(PORTAL_KEY)}, JSON.stringify({{user: {js(user)}, role: {js(role)}}}))")
    s.goto("harbor/portal/dashboard.html")
    check(s.text("#vault-flag") == flags["promotion"], "editing the role in localStorage opens the vault")
    s.eval(f"localStorage.removeItem({js(PORTAL_KEY)})")
    s.goto("harbor/portal/dashboard.html")
    s.wait("!location.pathname.endsWith('dashboard.html') && document.readyState === 'complete'")
    check(s.eval("location.pathname.endsWith('/portal/')"), "the dashboard sends visitors without a session to the login page")

    print("\nFoghorn control panel")
    s.goto("lighthouse/")
    s.eval("document.querySelector('#sound').checked = false")
    s.set_value("#code", "FLAG{open_sesame}")
    s.eval("document.querySelector('#override').requestSubmit()")
    check("DENIED" in s.text("#screen"), "a wrong override code is denied")
    s.set_value("#code", flags["foghorn-override"])
    s.eval("document.querySelector('#override').requestSubmit()")
    check("ACCEPTED" in s.text("#screen") and not s.eval("document.querySelector('#next').hidden"),
          "the reversed code engages the foghorn")
    check(s.eval(f"foghornCheck({js(decoy)})") is False, "the decoy from the retired function fails the real check")


def toolbox_tests(s, flags):
    print("\nToolbox: Text workbench")
    bottle = solve.challenge_text("message-in-a-bottle")
    s.goto("toolbox.html#tool=text&input=" + __import__("urllib.parse").parse.quote(bottle))
    check(s.eval("document.querySelector('#tw-in').value") == bottle, "a cipher can be sent to the workbench by link")
    s.click('[data-op="rotall"]')
    out = s.eval("document.querySelector('#tw-out').value")
    check(flags["message-in-a-bottle"] in out and "looks like English" in out, "Try all 25 shifts finds and marks the English one")

    s.set_value("#tw-in", solve.challenge_text("barnacles"))
    s.click('[data-op="b64d"]')
    check("padding" in s.text("#tw-note"), "base64 decoding reversed text explains the misplaced = padding")
    steps = ("rev", "b64d", "hexd", "b64d")
    for i, op in enumerate(steps):
        s.click(f'[data-op="{op}"]')
        if i < len(steps) - 1:
            s.click("#tw-swap")
    check(s.eval("document.querySelector('#tw-out').value") == flags["barnacles"], "reverse, base64, hex, base64 peels Barnacles")

    s.set_value("#tw-in", solve.challenge_text("keepers-journal"))
    s.set_value("#tw-vkey", "Barnacle")
    s.click('[data-op="vigd"]')
    check(flags["keepers-journal"] in s.eval("document.querySelector('#tw-out').value"), "Vigenere decrypt with the cat's name works")

    s.set_value("#tw-in", solve.challenge_text("static-on-the-beacon"))
    s.set_value("#tw-xkey", "FLAG")
    s.click('[data-op="xor"]')
    key = s.eval("document.querySelector('#tw-out').value")[:4]
    check(key == "BUOY", "XOR with FLAG reveals the key at the start of the output")
    s.set_value("#tw-xkey", key)
    s.click('[data-op="xor"]')
    check(s.eval("document.querySelector('#tw-out').value") == flags["static-on-the-beacon"], "XOR with the recovered key decrypts the beacon")

    print("\nToolbox: Log explorer")
    s.goto("toolbox.html#tool=log&src=files/portal-storm.log")
    s.wait("document.querySelector('#log-status').textContent.includes('lines loaded')")
    s.set_value("#log-filter", "result=fail")
    time.sleep(0.4)
    s.click("#log-countbtn")
    top = s.eval("(document.querySelector('#log-table tbody tr td button') || {}).textContent")
    check(top == "203.0.113.77", "counting failed logins by IP puts the intruder on top")
    s.click("#log-table tbody tr td button")
    time.sleep(0.2)
    s.set_value("#log-filter", "203.0.113.77 -fail")
    time.sleep(0.4)
    view = s.text("#log-view")
    check("create_user" in view and "payload=" in view and "fail" not in view, "the intruder's non-failed actions show the create_user payload")

    print("\nToolbox: File inspector")
    s.goto("toolbox.html#tool=file&src=files/postcard.png")
    s.wait("document.querySelector('#file-structure').textContent.includes('IEND')")
    check("after the end of the image" in s.text("#file-structure"), "the postcard's data after IEND is flagged")
    check(flags["postcard"] in s.text("#file-strings"), "the readable-text view shows the appended note")
    s.click("#show-after")
    check("FLAG" in s.text("#file-hex"), "the hex view jumps to the bytes after the end marker")

    print("\nToolbox: Pocket DevTools")
    s.goto("toolbox.html#tool=dev&src=harbor/index.html")
    s.wait("document.querySelector('#dev-status').textContent.includes('lines')")
    s.set_value("#dev-find", "FLAG{")
    check(flags["under-the-hull"] in s.text("#dev-source") and "1 match" in s.text("#dev-status"), "a phone can find the first flag in the page source")
    s.goto("toolbox.html#tool=dev&src=harbor/portal/index.html")
    s.wait("document.querySelector('#dev-scripts button')")
    s.click("#dev-scripts button")
    s.wait("document.querySelector('#dev-source').textContent.includes('decodeSecret')")
    check(True, "following the login page's script shows login.js")
    s.set_value("#dev-store", "{broken")
    s.click("#dev-save")
    check("valid JSON" in s.text("#dev-store-note"), "broken storage edits are explained, not saved")
    s.set_value("#dev-store", '{"user":"deckhand","role":"harbormaster"}')
    s.click("#dev-save")
    s.goto("harbor/portal/dashboard.html")
    check(flags["promotion"] in s.text("#vault-flag"), "a role edited there opens the vault")
    s.eval("localStorage.removeItem('fogwhistle.portal.session')")

    print("\nToolbox: Image lab")
    s.goto("toolbox.html#tool=image&src=files/lighthouse-at-dusk.png")
    s.wait("document.querySelector('#img-status').textContent.includes('640')")
    s.click('#img-channel [data-ch="2"]')
    check("Blue, bit 0" in s.text("#img-planecap"), "the bit-plane view switches channels")
    for box in ("#ex-r", "#ex-g"):
        s.eval(f"document.querySelector('{box}').checked = false")
    s.click("#ex-go")
    check(flags["lighthouse-at-dusk"] in s.text("#ex-out"), "extracting the blue channel's lowest bit reveals the note (exact pixel values)")
    s.eval("document.querySelector('#ex-r').checked = true; document.querySelector('#ex-b').checked = false")
    s.click("#ex-go")
    check(flags["lighthouse-at-dusk"] not in s.text("#ex-out") and "noise" in s.text("#ex-note"), "the red channel holds only noise")


def screenshots(s, data):
    print("\nScreenshots")
    SHOTS.mkdir(parents=True, exist_ok=True)
    chs = data["challenges"]
    now = int(time.time() * 1000)
    demo = {
        "solved": {cid: {"at": now - i * 600000, "award": next(c["points"] for c in chs if c["id"] == cid)}
                   for i, cid in enumerate(["under-the-hull", "no-robots-allowed", "message-in-a-bottle", "barnacles", "postcard"])},
        "hints": {"keepers-journal": [0]},
    }
    freeze = "document.getAnimations().forEach(a => { a.currentTime = 0; a.pause(); })"

    s.goto("index.html")
    s.eval(f"localStorage.setItem({js(PROGRESS_KEY)}, {js(json.dumps(demo))})")
    s.goto("index.html")
    time.sleep(0.3)
    s.eval(freeze)
    s.b.screenshot(str(SHOTS / "hero.png"))
    s.eval("window.scrollTo(0, document.querySelector('#progress').offsetTop - 80)")
    time.sleep(0.9)
    s.eval(freeze)
    s.b.screenshot(str(SHOTS / "board.png"))

    s.eval("window.scrollTo(0, 0)")
    s.open_challenge("keepers-journal", "The Keeper's Journal")
    time.sleep(0.4)
    s.b.screenshot(str(SHOTS / "challenge.png"))
    s.open_challenge("message-in-a-bottle", "Message in a Bottle")
    s.eval("document.querySelector('#challenge').scrollTop = document.querySelector('.solved-panel').offsetTop - 110")
    time.sleep(0.4)
    s.b.screenshot(str(SHOTS / "lesson.png"))
    s.eval("document.querySelector('#challenge').close()")

    s.goto("toolbox.html#tool=image&src=files/lighthouse-at-dusk.png")
    s.wait("document.querySelector('#img-status').textContent.includes('640')")
    s.eval("window.scrollTo(0, document.querySelector('.tabs').offsetTop - 80)")
    time.sleep(0.3)
    s.b.screenshot(str(SHOTS / "toolbox.png"))

    s.goto("harbor/")
    s.b.screenshot(str(SHOTS / "harbor.png"))
    s.goto("lighthouse/")
    s.eval("document.querySelector('#sound').checked = false")
    s.set_value("#code", "let-me-in-please")
    s.eval("document.querySelector('#override').requestSubmit()")
    time.sleep(1.0)
    s.b.screenshot(str(SHOTS / "foghorn.png"))
    s.goto("index.html")
    s.eval("localStorage.clear()")
    for name in ("hero", "board", "challenge", "lesson", "toolbox", "harbor", "foghorn"):
        path = SHOTS / f"{name}.png"
        print(f"  saved docs/screenshots/{name}.png ({path.stat().st_size // 1024} KB)")


def main():
    want_shots = "--screenshots" in sys.argv
    solved = solve.solve_all()
    flags = {cid: r[0] for cid, r in solved.items()}
    if not all(flags.values()):
        sys.exit("dev/solve.py couldn't solve everything; fix that first.")
    data = solve.challenge_data()
    foghorn = (ROOT / "lighthouse/foghorn.js").read_text(encoding="utf-8")
    escaped = re.search(r"===\s*'((?:\\x[0-9a-f]{2})+)'", foghorn).group(1)
    decoy = bytes.fromhex(escaped.replace("\\x", "")).decode()

    server, base = serve()
    browser = Browser(headless="--headed" not in sys.argv)
    site = Site(browser, base)
    print(f"Serving {ROOT} at {base}")
    try:
        board_tests(site, flags, data, decoy)
        story_tests(site, flags, data)
        world_tests(site, flags, decoy)
        toolbox_tests(site, flags)
        errors = browser.errors()
        print("\nJavaScript errors")
        check(not errors, "no errors or failed requests on any page" + ("" if not errors else ": " + " | ".join(errors[:5])))
        if want_shots:
            screenshots(site, data)
    finally:
        browser.close()
        server.shutdown()
    print(f"\n{results['passed']} passed, {results['failed']} failed")
    sys.exit(1 if results["failed"] else 0)


if __name__ == "__main__":
    main()
