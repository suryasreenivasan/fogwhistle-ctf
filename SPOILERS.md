# Fogwhistle CTF: solutions

> **SPOILER WARNING.** This file contains every flag and a full solution for every challenge.
> If you haven't played yet, close it and [play first](README.md). Each challenge has its own
> hints on the board, which are a gentler nudge than this file.

Each solution is folded away, so you can open just the one you're stuck on.

Every solution here is also checked automatically: `python dev/solve.py` solves all twelve from the published files and verifies each answer against the site's SHA-256 hashes.

---

## Web

<details>
<summary><b>Under the Hull</b> (Web, Easy, 50 points)</summary>

**Solution**

1. Open the Harbor Authority website (`harbor/`).
2. View the page source: right-click and choose *View page source*, or press <kbd>Ctrl</kbd>+<kbd>U</kbd>.
3. Search the source (<kbd>Ctrl</kbd>+<kbd>F</kbd>) for `FLAG` or for `<!--`. Ezra left a note in an HTML comment:

   ```html
   <!-- Ezra: test flag for the council's security check-up, remove before launch!!  FLAG{html_comments_ship_to_everyone} -->
   ```

**Flag:** `FLAG{html_comments_ship_to_everyone}`

**Other ways:** DevTools' *Elements* panel shows comments too, and `curl <site>/harbor/ | grep FLAG` works from a terminal.

**The lesson:** everything in a page's HTML, CSS and JavaScript is sent to every visitor, comments included. Keep secrets and internal notes out of front-end code, strip comments when you build, and use secret scanning.

</details>

<details>
<summary><b>No Robots Allowed</b> (Web, Easy, 75 points)</summary>

**Solution**

1. Add `robots.txt` to the harbor website's address: `harbor/robots.txt`.
2. It lists two paths the owners would rather nobody visited:

   ```
   Disallow: /harbormaster-private/
   Disallow: /portal/
   ```

3. The paths start from the harbor website's root, so open `harbor/harbormaster-private/`. The Harbormaster's private notes show the flag. (The portal is the next two challenges.)

**Flag:** `FLAG{robots_txt_is_a_map_not_a_lock}`

**The lesson:** `robots.txt` is a polite request to search-engine crawlers, not a lock, and it is public. Listing a private page there points straight at it. Protect private pages with real authentication on the server; to keep a public page out of search results, use a `noindex` tag instead.

</details>

<details>
<summary><b>Staff Only</b> (Web, Medium, 100 points)</summary>

**Solution**

1. Open the staff portal (`harbor/portal/`) and view its source. The form is checked by `login.js`.
2. Open `login.js` (follow the `<script src>` link, or DevTools → *Sources*). It contains:

   ```js
   var USERNAME = "deckhand";
   // The password is NOT stored in plain text. Very secure. -- Ezra
   var SECRET = "=IDNtw2bvBXZklGd";

   function decodeSecret(s) {
     return atob(s.split("").reverse().join(""));
   }
   ```

3. Undo it: reverse the text to get `dGlkZXBvb2wtNDI=`, then base64-decode it (in the Text workbench: *Reverse*, then *Base64 decode*). The password is `tidepool-42`.
4. Log in as `deckhand` / `tidepool-42`. The dashboard's message of the day shows the flag.

**Flag:** `FLAG{client_side_checks_are_suggestions}`

**Other ways:** paste `atob("=IDNtw2bvBXZklGd".split("").reverse().join(""))` into the Console. (Calling `decodeSecret` directly won't work: the script wraps everything in a function, so its names aren't reachable from the Console.) You could also skip the password completely by creating the session yourself (see *Promotion*), or decode the flag straight out of `dashboard.js`, where it is stored as character codes XORed with 42.

**The lesson:** a password check in the browser can be read by anyone, and encoding is not encryption. Check passwords on the server, store only slow salted hashes (bcrypt, scrypt, Argon2), and add rate limiting and multi-factor authentication.

</details>

<details>
<summary><b>Promotion</b> (Web, Medium, 125 points)</summary>

**Solution**

1. Log in to the staff portal as in *Staff Only*. The vault on the dashboard says only the role `harbormaster` may open it.
2. Open DevTools (<kbd>F12</kbd>) → *Application* → *Local storage* (in Firefox: *Storage* → *Local storage*). The portal saved your session there:

   ```
   fogwhistle.portal.session = {"user":"deckhand","role":"deckhand"}
   ```

3. Double-click the value and change the role to `harbormaster`, then reload the dashboard. The vault opens and shows the flag.

**Flag:** `FLAG{never_trust_the_client_with_roles}`

**Other ways:** in the Console:

```js
localStorage.setItem("fogwhistle.portal.session", JSON.stringify({ user: "deckhand", role: "harbormaster" }));
location.reload();
```

**The lesson:** everything stored in your browser (local storage, cookies, hidden fields, JavaScript variables) can be edited by you. The server must decide who someone is and what they may do, and check permissions on every request.

</details>

## Crypto

<details>
<summary><b>Message in a Bottle</b> (Crypto, Easy, 50 points)</summary>

**Solution**

1. The note is a **Caesar cipher**: every letter is shifted by the same amount. There are only 25 possible shifts.
2. Open the note in the Text workbench and press **Try all 25 shifts**. The workbench marks the one that reads like English: shifting forward by 19 (the same as back by 7).
3. The note's last lines read: *"Here is your proof that somebody did:"* followed by the flag.

**Flag:** `FLAG{twenty_five_keys_is_not_enough}`

**Other ways:** the flag starts with `FLAG`, which is `MSHN` in the note. M is 7 letters after F, so shift everything back 7.

**The lesson:** a cipher with only 25 keys falls to a brute-force attack in seconds. Never invent your own cipher; use modern, well-tested encryption (like AES-GCM) from a trusted library.

</details>

<details>
<summary><b>Barnacles</b> (Crypto, Easy, 75 points)</summary>

**Solution**

1. The manifest starts with `==`. Base64 padding only ever appears at the **end**, so the text has been **reversed**.
2. In the Text workbench, peel one layer at a time, pressing *Use output as input* between steps:
   1. **Reverse** → a base64 string.
   2. **Base64 decode** → a long string of hex digits (`0-9`, `a-f`).
   3. **Hex decode** → another base64 string.
   4. **Base64 decode** → the flag.

**Flag:** `FLAG{encoding_is_not_encryption}`

**Other ways:** CyberChef's *Magic* operation can find a chain like this automatically, and so can a few lines of Python:

```python
import base64
s = "...paste the manifest here..."
print(base64.b64decode(bytes.fromhex(base64.b64decode(s[::-1]).decode())).decode())
```

**The lesson:** encoding (base64, hex, reversing) has no key, so anyone can undo it, and stacking layers adds no security. If something must stay secret, encrypt it with a real key.

</details>

<details>
<summary><b>The Keeper's Journal</b> (Crypto, Medium, 150 points)</summary>

**Solution**

1. The journal uses a **Vigenère cipher** with a keyword that is *"a name I could never forget"*.
2. The keeper is Odalys Wick. The Harbor Authority's staff page (`harbor/staff.html`) says she lives at the lighthouse with her cat, **Barnacle**.
3. Decrypt in the Text workbench: choose *Vigenère decrypt* with the key `Barnacle`. The journal becomes readable, and the line *"Note to self:"* holds the flag. (Fittingly, the journal ends with Barnacle saying the password is far too easy to guess.)

**Flag:** `FLAG{pets_make_poor_passwords}`

**Checking the key without guessing:** the encrypted flag starts `QPBG{`, and you know it must decrypt to `FLAG{`. For each letter, key = cipher − plain (A=0 … Z=25):

| Cipher | Plain | Key |
|---|---|---|
| Q (16) | F (5) | 11 = L |
| P (15) | L (11) | 4 = E |
| B (1) | A (0) | 1 = B |
| G (6) | G (6) | 0 = A |

`L E B A` is a slice of `B A R N A C L E` repeating (`...C L E | B A R...`), which confirms the key. Only letters use up key letters; spaces, digits and punctuation are skipped.

**The lesson:** the key came from public information (a pet's name on a staff page), and Vigenère's repeating key leaks patterns, so a few known letters reveal it. Use long, random passwords from a password manager, and modern encryption instead of historical ciphers.

</details>

<details>
<summary><b>Static on the Beacon</b> (Crypto, Medium, 175 points)</summary>

**Solution**

1. XOR undoes itself: if `cipher = plain XOR key`, then `key = cipher XOR plain`.
2. Every flag starts with `FLAG` (`46 4c 41 47` in hex), and the message starts `04 19 0e 1e`:

   | Cipher | Plain | Key |
   |---|---|---|
   | `04` | `46` (F) | `42` (B) |
   | `19` | `4c` (L) | `55` (U) |
   | `0e` | `41` (A) | `4f` (O) |
   | `1e` | `47` (G) | `59` (Y) |

   The key is `BUOY`, repeating every 4 bytes.
3. In the Text workbench, choose *XOR*, input as hex, key `BUOY` as text. Out comes the flag.

**Flag:** `FLAG{known_plaintext_breaks_xor}`

**Other ways:** in the workbench, XOR the message with the key `FLAG` first: the first four characters of the output are the key. In Python:

```python
cipher = bytes.fromhex("""...paste the hex here...""")
key = bytes(c ^ p for c, p in zip(cipher, b"FLAG"))
print(bytes(c ^ key[i % len(key)] for i, c in enumerate(cipher)).decode())
```

**The lesson:** a short repeating XOR key falls to a **known-plaintext attack** as soon as you can guess a few bytes, and real messages are full of predictable bytes (file headers, greetings, protocol fields). Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305 from a trusted library.

</details>

## Forensics

<details>
<summary><b>Postcard from Fogwhistle</b> (Forensics, Easy, 75 points)</summary>

**Solution**

1. Open `postcard.png` in the File inspector.
2. The chunk list shows `IHDR`, `IDAT` and `IEND`, the end of the image, and then a row flagged in orange: **162 bytes of data after the end of the image**. Press *Show it*.
3. The extra bytes are a note:

   ```
   -- Fogwhistle Harbor Authority: postcard print file --
   Wish you were here!  P.S. Ezra hid this note after the end of the image.
   FLAG{data_after_the_end_marker}
   ```

**Flag:** `FLAG{data_after_the_end_marker}`

**Other ways:** `strings postcard.png | tail -3`, or any hex editor, or Python:

```python
data = open("postcard.png", "rb").read()
end = data.index(b"IEND") + 8   # skip the chunk's name (4 bytes) and its checksum (4 bytes)
print(data[end:].decode())
```

**The lesson:** file formats mark their own end, and programs ignore anything after it, so files can quietly carry extra data. Re-encode uploaded images on the server, and strip metadata (like GPS location) from photos before publishing them.

</details>

<details>
<summary><b>Lighthouse at Dusk</b> (Forensics, Medium, 150 points)</summary>

**Solution**

1. Open the painting in the Image lab and look at the **bit 0** (lowest bit) plane of each color channel.
2. Red and green show smooth shapes from the drawing, but **blue bit 0 looks like TV static** over the whole picture. That's data.
3. Under *Extract hidden bits*, tick only **B**, keep bit **0**, and press *Extract*. The bits, read left to right and top to bottom, 8 to a byte (first bit = biggest), spell out a note repeated over and over:

   ```
   Keeper's note, tucked into the blue: if you can read this, you found the hidden layer. FLAG{hidden_in_the_lowest_bits} -- O.W.
   ```

**Flag:** `FLAG{hidden_in_the_lowest_bits}`

**Other ways:** stego tools such as `zsteg` find this automatically. In Python with Pillow:

```python
from PIL import Image
img = Image.open("lighthouse-at-dusk.png").convert("RGB")
bits = [v & 1 for v in img.getchannel("B").tobytes()]
data = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))
print(data[:200].decode("ascii", "replace"))
```

**The lesson:** hiding data in the least significant bits of pixels (**steganography**) is invisible to the eye but holds a lot: this picture has room for 32,000 characters. Re-encoding or resizing images destroys it, and the lowest bits of a real picture are rarely this random.

</details>

<details>
<summary><b>Storm Night</b> (Forensics, Medium, 150 points)</summary>

**Solution**

1. Load `portal-storm.log` in the Log explorer. The busiest address, `10.0.0.5`, is just the health checker pinging every 30 seconds: busy isn't the same as suspicious.
2. Filter for `result=fail` and count by IP address. One address stands out with **248 failed logins**: `203.0.113.77`.
3. Filter for `203.0.113.77 -fail` to see everything else it did:

   | Time | What happened |
   |---|---|
   | 23:31 | Probes for `/admin`, `/backup.zip`, `/.env`, `/portal/config.bak` ... (all 404) |
   | 23:34 | Starts guessing passwords: `admin`, `root`, `hazel`, then 242 tries against `keeper` |
   | 23:52:13 | `user=keeper action=login result=ok`: a guess worked |
   | 23:52:41 | Views the user list |
   | 23:53:07 | `action=create_user result=ok`, plus a **DEBUG** line with a `payload=` |
   | 23:53:39 | Downloads `keeper-journal.txt`, then logs out |
   | 23:57:30 | Logs back in as the new user `seagull`, opens the vault, downloads `harbor-keys.txt` |

4. The DEBUG payload is base64. Decode it in the Text workbench:

   ```json
   {"username":"seagull","role":"harbormaster","password":"FLAG{logs_should_never_hold_secrets}"}
   ```

   Why was DEBUG logging on? At 20:04 Ezra switched it on (*"chasing the roster bug, turn off later"*) and never switched it off.

**Flag:** `FLAG{logs_should_never_hold_secrets}`

**Other ways:** with standard command-line tools:

```
grep result=fail portal-storm.log | grep -o 'ip=[0-9.]*' | sort | uniq -c | sort -rn | head -3
grep ip=203.0.113.77 portal-storm.log | grep -v result=fail
echo 'eyJ1c2VybmFtZSI6...' | base64 -d
```

**The lesson:** hundreds of failures from one address and then a success is a classic password-guessing attack: rate-limit, lock out, use multi-factor authentication and alert on it. And never write passwords or tokens to logs; turn debug logging off in production.

</details>

## Reversing

<details>
<summary><b>Foghorn Override</b> (Reversing, Medium, 200 points)</summary>

**Solution**

1. Open the foghorn control panel (`lighthouse/`) and find `foghorn.js` in DevTools → *Sources*. Press `{}` to pretty-print it.
2. Rename things as you understand them:
   - The array of `\x..` strings is just `['length', 'charCodeAt', 'substr', 'push']`, used through a lookup function so the names don't appear in the code.
   - The long hex string is a list of **37 stored numbers**, so the code must be 37 characters long.
   - The five numbers `[0x2f, 0x91, 0x4c, 0xd3, 0x67]` are a repeating **key**.
   - The `'\x66\x6f\x67...'` at the very end is `foghornCheck`: the function is attached to `window` under that name.
3. Written out plainly, the check is:

   ```js
   ((code.charCodeAt(i) ^ key[i % 5]) + i * 13) & 0xff  ===  stored[(i * 7) % 37]
   ```

4. Run it backwards: subtraction undoes addition, and XOR undoes itself. Paste this into the Console on the foghorn page:

   ```js
   const stored = "699ec87f72415dea0069d41685ea27a7ca63810e40bb0208bee0899d505ac00461ce3481df".match(/../g).map(h => parseInt(h, 16));
   const key = [0x2f, 0x91, 0x4c, 0xd3, 0x67];
   let code = "";
   for (let i = 0; i < stored.length; i++) {
     code += String.fromCharCode(((stored[(i * 7) % stored.length] - i * 13) & 0xff) ^ key[i % key.length]);
   }
   code;
   ```

5. Type the result into the override box: **OVERRIDE ACCEPTED · FOGHORN ENGAGED** (with sound, if you tick the box).

**Flag:** `FLAG{obfuscation_only_slows_you_down}`

**The decoy:** the retired function `_0x1e9d` at the bottom compares against a hex-escaped string that decodes to `FLAG{f0ghorn_v1_0verride}`. Nothing ever calls that function, the panel rejects that code, and the board tells you it's the old v1 code if you submit it.

**The lesson:** obfuscation makes code tedious to read, never secret. Anything that runs on someone else's computer can be pretty-printed, paused in a debugger and run backwards. Keep secrets and important checks on the server.

</details>

---

## All flags at a glance

<details>
<summary>Show all twelve flags</summary>

| Challenge | Flag |
|---|---|
| Under the Hull | `FLAG{html_comments_ship_to_everyone}` |
| No Robots Allowed | `FLAG{robots_txt_is_a_map_not_a_lock}` |
| Staff Only | `FLAG{client_side_checks_are_suggestions}` |
| Promotion | `FLAG{never_trust_the_client_with_roles}` |
| Message in a Bottle | `FLAG{twenty_five_keys_is_not_enough}` |
| Barnacles | `FLAG{encoding_is_not_encryption}` |
| The Keeper's Journal | `FLAG{pets_make_poor_passwords}` |
| Static on the Beacon | `FLAG{known_plaintext_breaks_xor}` |
| Postcard from Fogwhistle | `FLAG{data_after_the_end_marker}` |
| Lighthouse at Dusk | `FLAG{hidden_in_the_lowest_bits}` |
| Storm Night | `FLAG{logs_should_never_hold_secrets}` |
| Foghorn Override | `FLAG{obfuscation_only_slows_you_down}` |

</details>
