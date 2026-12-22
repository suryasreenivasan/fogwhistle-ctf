# Fogwhistle CTF

**A beginner capture-the-flag that runs entirely in your browser.**

[![Watch the 23-second trailer: the harbor, the chapter board, a first solve, the Toolbox and the flag count climbing](docs/trailer-preview.webp)](https://suryasreenivasan.github.io/#trailer-fogwhistle-ctf)

**[▶ Watch the trailer with sound](https://suryasreenivasan.github.io/#trailer-fogwhistle-ctf)** (23 seconds)

*Open a challenge, crack a cipher in the Toolbox, submit a flag, learn the defense.*

Fogwhistle is a tiny, foggy harbor town that just put everything online: a website, a staff portal, a radio beacon, even the lighthouse's foghorn. The town council has hired you as its brand-new security apprentice, and before the winter storms arrive you have to find every weakness they left behind.

Each weakness hides a flag that looks like `FLAG{like_this}`. Find it, submit it, and the site explains what went wrong and how real systems defend against the same trick.

![The challenge board: a night-time harbor with a sweeping lighthouse beam, your score and rank, and twelve challenge cards](docs/screenshots/hero.png)

**Play it:** https://suryasreenivasan.github.io/fogwhistle-ctf/

No accounts, no installs, no server. Everything, including checking your answers, happens in your browser.

## The challenges

Twelve original puzzles in four categories, from "five minutes" to "get a cup of tea". They tell one story in three chapters, from a guided first flag to the foghorn itself, but you can start anywhere.

| Challenge | Category | Difficulty | Points | The setup |
|---|---|---|---:|---|
| Under the Hull | Web | Easy | 50 | The Harbor Authority's brand-new website. Something was left below deck. |
| No Robots Allowed | Web | Easy | 75 | The harbor website asks robots to stay out of one place. Humans weren't mentioned. |
| Staff Only | Web | Medium | 100 | The staff portal has a login page. The login page has a problem. |
| Promotion | Web | Medium | 125 | You're in as a deckhand. The Harbormaster's vault wants a harbormaster. |
| Message in a Bottle | Crypto | Easy | 50 | A bottle washed up on the beach. The note inside is gibberish... or is it? |
| Barnacles | Crypto | Easy | 75 | Customs "encrypted" a manifest by wrapping it in layer after layer. |
| The Keeper's Journal | Crypto | Medium | 150 | The lighthouse keeper writes her journal in code. The key isn't hard to find. |
| Static on the Beacon | Crypto | Medium | 175 | The radio beacon scrambles every message with XOR. We caught one. |
| Postcard from Fogwhistle | Forensics | Easy | 75 | A cheerful postcard. Some of it doesn't show up on screen. |
| Lighthouse at Dusk | Forensics | Medium | 150 | A painting of the lighthouse. One color is hiding something in plain sight. |
| Storm Night | Forensics | Medium | 150 | Someone got into the staff portal during the storm. The logs saw everything. |
| Foghorn Override | Reversing | Hard | 200 | The foghorn has a manual override. The code check runs in your browser. |

1375 points in total.

![A challenge open on the board: the description, an encrypted journal, links to where to look, and the flag box](docs/screenshots/challenge.png)

## How it plays

- **Hints cost points.** Hints build up: the first is a nudge, and each later one says a bit more. A hint's cost comes off that challenge's reward, and only when you solve it, so peeking never sends your score below zero. Once you've solved a challenge its hints are free.
- **Every solve teaches something.** A "What this teaches" note explains what went wrong and how real systems defend against it.
- **Every solve moves the story.** A harbor log entry shows what your find changed in town, and there's an ending for capturing all twelve.
- **Your progress stays on your device.** Score, rank and hints are saved in your browser's local storage. There's a reset button if you want to start over.
- **Ranks** go from Landlubber to Keeper of the Light.
- **Helpful mistakes.** Submit a real flag in the wrong place and the board tells you where it belongs; submit a decoy and it tells you why it's a decoy.

![After a solve: the flag-captured panel and the "What this teaches" note](docs/screenshots/lesson.png)

### The Toolbox

You don't need to install anything. The Toolbox has five small tools that run in your browser and show their work one step at a time:

- **Text workbench:** base64, hex, binary, URL encoding, reversing, Caesar (with "try all shifts"), Vigenère and XOR, with "use output as input" for peeling layers.
- **Log explorer:** filter a log by words (or a regex), then count lines by IP address, user, action or minute.
- **File inspector:** file type, PNG chunk list, readable-text runs (like `strings`) and a hex view.
- **Image lab:** view any bit plane of any color channel, and extract hidden bits.
- **Pocket DevTools:** read the source of Fogwhistle's pages and edit the staff portal's saved data, for phones without developer tools.

![The Image lab showing a painting next to one of its bit planes](docs/screenshots/toolbox.png)

The challenges take place in a small in-world website for the harbor and a control panel for the lighthouse:

| The Harbor Authority website | The foghorn control panel |
|---|---|
| ![The fictional harbor website with its postcard](docs/screenshots/harbor.png) | ![The foghorn control panel showing ACCESS DENIED](docs/screenshots/foghorn.png) |

## How answers are checked

The site never stores the flags as plain text. It stores the **SHA-256 hash** of each one, hashes what you type with the browser's built-in WebCrypto, and compares the two. (When WebCrypto isn't available, for example when the site is opened over plain HTTP on a local network, a small pure-JavaScript SHA-256 takes over.) Hints and lessons are base64-encoded so you don't read them by accident while browsing the source: that's a spoiler shield, not security.

The exceptions are the puzzles where finding the flag in a file or page *is* the challenge.

## Safety

Everything in Fogwhistle is fictional and self-contained: the town, its people, its systems and its server log (which only uses IP addresses reserved for documentation and private networks). Nothing on the site sends data anywhere. Each technique comes with the defensive lesson that goes with it.

Only practice these skills on things you own or have permission to test, like CTFs and your own projects.

## Run it locally

```
python serve.py
```

Then open <http://127.0.0.1:8000/>. Any static web server works, but `serve.py` avoids a snag with Python's built-in `python -m http.server` on Windows, where a Toolbox download sometimes stalls on "Loading...". (Opening `index.html` straight from your disk mostly works, but browsers won't let the Toolbox load the challenge files from `file://`.)

## Project layout

| Path | What it is |
|---|---|
| `index.html`, `css/`, `js/app.js` | The challenge board: cards, dialogs, flag checking, hints, score and ranks. |
| `js/challenges.js` | Challenge text, hashes, hints and lessons. Generated by `dev/build.py`. |
| `js/sha256.js` | SHA-256 through WebCrypto, with a pure-JavaScript fallback. |
| `toolbox.html`, `js/toolbox.js` | The Toolbox. |
| `harbor/` | The in-world Harbor Authority website and staff portal. |
| `lighthouse/` | The in-world foghorn control panel. |
| `files/` | Challenge files: the postcard, the painting and the server log. |
| `serve.py` | A tiny local web server for playing offline. |
| `dev/` | **Spoilers.** The generator, the solver and the browser tests (see below). |
| `SPOILERS.md` | **Spoilers.** Full solutions. |

## For developers (spoilers inside!)

The `dev/` folder contains the answers, so don't open it before you've played.

- `dev/build.py` knows every flag and generates the challenge files, the images, the log, the obfuscated scripts and `js/challenges.js` from them. It needs [Pillow](https://pypi.org/project/pillow/) for the images.
- `dev/solve.py` solves all twelve challenges using **only the files the site publishes** (it never reads `build.py`), checks every answer against the site's SHA-256 hashes, and checks that no flag appears in plain text anywhere it shouldn't. Standard library only.
- `dev/e2e_test.py` serves the site, drives a headless Microsoft Edge or Google Chrome through every challenge, the in-world pages and all five Toolbox tools, checks for JavaScript errors, and (with `--screenshots`) takes the screenshots in this README. Standard library only.

```
python dev/solve.py
python dev/e2e_test.py --screenshots
python dev/build.py
```

Tested with Python 3.10.

## Deploy to GitHub Pages

The site is static with no build step. In the repository's **Settings → Pages**, choose **Deploy from a branch**, branch `main`, folder `/ (root)`. The `.nojekyll` file tells Pages to serve the files as they are.

## Solutions

Stuck, or finished and curious? Full write-ups are in [SPOILERS.md](SPOILERS.md). Try the hints first!

## License

[MIT](LICENSE)
