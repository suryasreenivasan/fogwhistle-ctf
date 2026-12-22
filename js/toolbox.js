/*
 * Fogwhistle CTF: the Toolbox. Five small tools that run entirely in your browser:
 * a text workbench (encodings and classic ciphers), a log explorer, a file inspector
 * and an image bit-plane lab. Nothing is uploaded anywhere.
 */
(function () {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (s) =>
    String(s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);

  // ------------------------------------------------------------------ bytes and text

  const utf8 = (s) => new TextEncoder().encode(s);
  const latin1 = new TextDecoder("latin1");
  const isPrintableByte = (b) => (b >= 32 && b < 127) || b === 9 || b === 10 || b === 13;
  const hasControlChars = (s) => /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f�]/.test(s);

  function decodeUtf8(bytes) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (e) {
      return null;
    }
  }

  function printable(bytes) {
    let out = "";
    for (const b of bytes) out += isPrintableByte(b) ? String.fromCharCode(b) : "·";
    return out;
  }

  const toHex = (bytes, sep = " ") => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(sep);

  function fromHex(text) {
    const clean = text.replace(/0x/gi, "").replace(/[\s:,]/g, "");
    if (!clean) throw new Error("There's nothing to decode.");
    if (/[^0-9a-f]/i.test(clean)) throw new Error("That isn't hex: hex only uses the digits 0-9 and the letters a-f.");
    if (clean.length % 2) throw new Error("Hex needs an even number of digits: two per byte.");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }

  function fromB64(text) {
    let clean = text.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (!clean) throw new Error("There's nothing to decode.");
    if (/[^A-Za-z0-9+/=]/.test(clean)) throw new Error("That isn't base64: it contains characters base64 never uses.");
    if (/=[^=]/.test(clean)) throw new Error("That isn't valid base64: the = padding can only appear at the very end.");
    clean = clean.replace(/=+$/, "");
    if (clean.length % 4 === 1) throw new Error("That isn't valid base64: its length is wrong.");
    clean += "===".slice((clean.length + 3) % 4);
    let bin;
    try {
      bin = atob(clean);
    } catch (e) {
      throw new Error("That isn't valid base64.");
    }
    return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
  }

  function toB64(bytes) {
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }

  function fromBinary(text) {
    const clean = text.replace(/[\s,]/g, "");
    if (!clean) throw new Error("There's nothing to decode.");
    if (/[^01]/.test(clean)) throw new Error("Binary only uses 0 and 1.");
    if (clean.length % 8) throw new Error("Binary needs complete groups of 8 bits (one byte each).");
    const out = new Uint8Array(clean.length / 8);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 8, 8), 2);
    return out;
  }

  function shiftLetters(text, n) {
    const k = ((n % 26) + 26) % 26;
    return text.replace(/[a-z]/gi, (ch) => {
      const base = ch <= "Z" ? 65 : 97;
      return String.fromCharCode(((ch.charCodeAt(0) - base + k) % 26) + base);
    });
  }

  /** Classic Vigenere: only letters use up key letters, and their case is kept. */
  function vigenere(text, key, decrypt) {
    const shifts = Array.from(key.toUpperCase().replace(/[^A-Z]/g, ""), (ch) => ch.charCodeAt(0) - 65);
    if (!shifts.length) throw new Error("Type a keyword first (letters only).");
    let i = 0;
    return text.replace(/[a-z]/gi, (ch) => {
      const base = ch <= "Z" ? 65 : 97;
      const s = shifts[i++ % shifts.length] * (decrypt ? -1 : 1);
      return String.fromCharCode(((ch.charCodeAt(0) - base + s + 26) % 26) + base);
    });
  }

  const COMMON_WORDS = new Set(
    "the and you that this is it of to in for with was are here have every his he she her my not said who from your one same flag".split(" ")
  );
  function englishScore(text) {
    const words = text.toLowerCase().match(/[a-z]+/g) || [];
    return words.reduce((sum, w) => sum + (COMMON_WORDS.has(w) ? 1 : 0), 0) + (/FLAG\{/.test(text) ? 5 : 0);
  }

  // ------------------------------------------------------------------ tabs and the address bar

  const TOOLS = ["text", "log", "file", "image", "dev"];
  const tabs = $$(".tab");

  function selectTab(tool, focus) {
    for (const tab of tabs) {
      const on = tab.dataset.tool === tool;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      $("#" + tab.getAttribute("aria-controls")).hidden = !on;
      if (on && focus) tab.focus();
    }
    history.replaceState(null, "", "#tool=" + tool);
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab.dataset.tool));
    tab.addEventListener("keydown", (event) => {
      const i = tabs.indexOf(tab);
      let j = null;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") j = (i + 1) % tabs.length;
      if (event.key === "ArrowLeft" || event.key === "ArrowUp") j = (i - 1 + tabs.length) % tabs.length;
      if (event.key === "Home") j = 0;
      if (event.key === "End") j = tabs.length - 1;
      if (j !== null) {
        event.preventDefault();
        selectTab(tabs[j].dataset.tool, true);
      }
    });
  }

  async function fetchBytes(url) {
    // Give up after 20 seconds so a stalled download never leaves "Loading..." on screen forever.
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 20000);
    const tooSlow = () => new Error(`Loading ${url} took too long. Reload the page to try again.`);
    try {
      let res;
      try {
        res = await fetch(url, { signal: ctrl.signal });
      } catch (e) {
        if (ctrl.signal.aborted) throw tooSlow();
        throw new Error(
          `Couldn't load ${url}. If you opened this page straight from your disk, start a small web server ` +
            `(see the README) or use “open your own” instead.`
        );
      }
      if (!res.ok) throw new Error(`Couldn't load ${url} (HTTP ${res.status}).`);
      try {
        return new Uint8Array(await res.arrayBuffer());
      } catch (e) {
        throw ctrl.signal.aborted ? tooSlow() : new Error(`Couldn't read ${url}. Reload the page to try again.`);
      }
    } finally {
      clearTimeout(timer);
    }
  }

  const readFile = (file) => file.arrayBuffer().then((buf) => new Uint8Array(buf));

  // ------------------------------------------------------------------ text workbench

  const tw = { in: $("#tw-in"), out: $("#tw-out"), note: $("#tw-note"), detect: $("#tw-detect") };
  let lastBytes = null; // raw bytes behind the output, when they weren't all printable

  function twNote(text, kind) {
    tw.note.textContent = text;
    tw.note.className = "note" + (kind ? " " + kind : "");
  }

  function showBytes(bytes, what, alwaysHex) {
    const text = decodeUtf8(bytes);
    const hexTail = `${toHex(bytes.subarray(0, 48))}${bytes.length > 48 ? " ..." : ""}`;
    if (text !== null && !hasControlChars(text)) {
      lastBytes = null;
      return { out: text, note: `${what}: ${bytes.length} bytes, all readable.` + (alwaysHex ? ` In hex: ${hexTail}` : "") };
    }
    lastBytes = bytes;
    return { out: printable(bytes), note: `${what}: ${bytes.length} bytes. Unreadable ones are shown as ·. In hex: ${hexTail}` };
  }

  const OPS = {
    b64d: (s) => showBytes(fromB64(s), "Base64 decoded"),
    b64e: (s) => ({ out: toB64(utf8(s)), note: "Base64 encoded." }),
    hexd: (s) => showBytes(fromHex(s), "Hex decoded"),
    hexe: (s) => ({ out: toHex(utf8(s)), note: "Hex encoded: two digits per byte." }),
    bind: (s) => showBytes(fromBinary(s), "Binary decoded"),
    urld: (s) => {
      try {
        return { out: decodeURIComponent(s.replace(/\+/g, " ")), note: "URL decoded." };
      } catch (e) {
        throw new Error("That text has a broken %-escape, so it can't be URL decoded.");
      }
    },
    rev: (s) => ({ out: Array.from(s).reverse().join(""), note: "Reversed: the last character is now first." }),
    rot: (s) => {
      const n = parseInt($("#tw-shift").value, 10) || 0;
      return { out: shiftLetters(s, n), note: `Every letter moved ${n} places along the alphabet.` };
    },
    rotall: (s) => {
      let best = 0;
      let bestScore = -1;
      const blocks = [];
      for (let n = 1; n < 26; n++) {
        const t = shiftLetters(s, n);
        const sc = englishScore(t);
        if (sc > bestScore) {
          bestScore = sc;
          best = n;
        }
        blocks.push([n, t]);
      }
      const good = bestScore > 1;
      const out = blocks
        .map(([n, t]) => `===== shift ${n} (same as ${n - 26})${good && n === best ? "   <-- this one looks like English!" : ""}\n${t}`)
        .join("\n\n");
      return {
        out,
        note: good ? `Shift ${best} looks most like English: scroll down to it.` : "None of the 25 shifts looks like English. Maybe it isn't a Caesar cipher?",
      };
    },
    vigd: (s) => ({ out: vigenere(s, $("#tw-vkey").value, true), note: "Vigenère decrypted. Still gibberish? Then the keyword is wrong." }),
    vige: (s) => ({ out: vigenere(s, $("#tw-vkey").value, false), note: "Vigenère encrypted." }),
    xor: (s) => {
      const keyText = $("#tw-xkey").value;
      if (!keyText) throw new Error("Type a key first.");
      const key = $("#tw-xkeyfmt").value === "hex" ? fromHex(keyText) : utf8(keyText);
      const data = $("#tw-xinfmt").value === "hex" ? fromHex(s) : utf8(s);
      const out = data.map((b, i) => b ^ key[i % key.length]);
      return showBytes(out, `XOR with a ${key.length}-byte key`, true);
    },
  };

  for (const btn of $$("[data-op]")) {
    btn.addEventListener("click", () => {
      const input = tw.in.value;
      if (!input) return twNote("Paste something into Input first.", "bad");
      try {
        const result = OPS[btn.dataset.op](input);
        tw.out.value = result.out;
        twNote(result.note, "good");
      } catch (e) {
        twNote(e.message, "bad");
      }
    });
  }

  $("#tw-swap").addEventListener("click", () => {
    if (!tw.out.value) return twNote("There's no output to move yet.", "bad");
    if (lastBytes) {
      tw.in.value = toHex(lastBytes);
      twNote("The output had unreadable bytes, so it moved over as hex. (Pick “input is hex” for XOR.)", "");
    } else {
      tw.in.value = tw.out.value;
      twNote("Output moved to Input. Pick the next step.", "");
    }
    tw.out.value = "";
    lastBytes = null;
    updateDetect();
  });

  $("#tw-clear").addEventListener("click", () => {
    tw.in.value = "";
    tw.out.value = "";
    lastBytes = null;
    twNote("", "");
    updateDetect();
    tw.in.focus();
  });

  function detect(text) {
    const t = text.trim();
    if (!t) return "";
    const compact = t.replace(/\s+/g, "");
    if (/^[01]+$/.test(compact) && compact.length % 8 === 0 && compact.length >= 8) return "Looks like binary: only 0s and 1s, in groups of 8.";
    const hexish = compact.replace(/0x/gi, "");
    if (/^[0-9a-f]+$/i.test(hexish) && hexish.length % 2 === 0 && hexish.length >= 8) return "Looks like hex: only the digits 0-9 and the letters a-f.";
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(compact) && compact.length % 4 === 0 && compact.length >= 8 && /[A-Za-z]/.test(compact))
      return "Looks like base64.";
    if (/[A-Za-z]{4}\{[^}]*\}/.test(t) && !/FLAG\{/.test(t)) return "Four letters, then { ... }: could that be a scrambled FLAG{ ... }?";
    if (/%[0-9a-f]{2}/i.test(t)) return "Has %-escapes: maybe URL encoded.";
    return "";
  }
  function updateDetect() {
    tw.detect.textContent = detect(tw.in.value);
  }
  tw.in.addEventListener("input", updateDetect);

  // ------------------------------------------------------------------ log explorer

  const LOG = { lines: [], name: "" };
  const logView = $("#log-view");

  function setLog(text, name) {
    LOG.lines = text.replace(/\r\n?/g, "\n").split("\n");
    if (LOG.lines.length && LOG.lines[LOG.lines.length - 1] === "") LOG.lines.pop();
    LOG.name = name;
    $("#log-status").textContent = `${name}: ${LOG.lines.length.toLocaleString()} lines loaded.`;
    $("#log-table").innerHTML = "";
    refreshLog();
  }

  async function loadLogUrl(url) {
    $("#log-status").textContent = "Loading...";
    try {
      const bytes = await fetchBytes(url);
      setLog(new TextDecoder().decode(bytes), url.split("/").pop());
    } catch (e) {
      $("#log-status").textContent = e.message;
    }
  }

  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  function matcher() {
    const q = $("#log-filter").value.trim();
    if (!q) return { test: () => true, marks: null };
    if ($("#log-regex").checked) {
      try {
        const re = new RegExp(q, "i");
        return { test: (line) => re.test(line), marks: new RegExp(q, "gi") };
      } catch (e) {
        return { error: `That regex has a mistake: ${e.message}` };
      }
    }
    const terms = q.split(/\s+/);
    const want = terms.filter((t) => !(t.startsWith("-") && t.length > 1)).map((t) => t.toLowerCase());
    const avoid = terms.filter((t) => t.startsWith("-") && t.length > 1).map((t) => t.slice(1).toLowerCase());
    return {
      test: (line) => {
        const low = line.toLowerCase();
        return want.every((t) => low.includes(t)) && !avoid.some((t) => low.includes(t));
      },
      marks: want.length ? new RegExp(want.map(escapeRe).join("|"), "gi") : null,
    };
  }

  function shownLines() {
    const m = matcher();
    if (m.error) return { error: m.error, lines: [] };
    return { lines: LOG.lines.filter(m.test), marks: m.marks };
  }

  function highlight(line, re) {
    if (!re) return esc(line);
    re.lastIndex = 0;
    let out = "";
    let last = 0;
    let m;
    while ((m = re.exec(line))) {
      if (!m[0]) {
        re.lastIndex++;
        continue;
      }
      out += esc(line.slice(last, m.index)) + "<mark>" + esc(m[0]) + "</mark>";
      last = m.index + m[0].length;
    }
    return out + esc(line.slice(last));
  }

  const LOG_LIMIT = 3000;
  function refreshLog() {
    const count = $("#log-count");
    if (!LOG.lines.length) {
      logView.textContent = "Load a log file to start.";
      count.textContent = "";
      return;
    }
    const r = shownLines();
    if (r.error) {
      count.textContent = r.error;
      count.className = "note bad";
      return;
    }
    count.className = "note";
    count.textContent =
      `Showing ${r.lines.length.toLocaleString()} of ${LOG.lines.length.toLocaleString()} lines` +
      (r.lines.length > LOG_LIMIT ? ` (only the first ${LOG_LIMIT.toLocaleString()} are drawn)` : "") +
      ".";
    logView.innerHTML = r.lines.slice(0, LOG_LIMIT).map((line) => highlight(line, r.marks)).join("\n");
    logView.scrollTop = 0;
  }

  function countBy() {
    const table = $("#log-table");
    if (!LOG.lines.length) {
      table.innerHTML = "<tbody><tr><td>Load a log file first.</td></tr></tbody>";
      return;
    }
    const choice = $("#log-countby").value;
    const pattern = choice === "custom" ? $("#log-countre").value : choice;
    let re;
    try {
      re = new RegExp(pattern);
    } catch (e) {
      table.innerHTML = `<tbody><tr><td>That regex has a mistake: ${esc(e.message)}</td></tr></tbody>`;
      return;
    }
    const r = shownLines();
    const counts = new Map();
    for (const line of r.lines) {
      const m = line.match(re);
      if (!m) continue;
      const key = m[1] !== undefined ? m[1] : m[0];
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    const rows = Array.from(counts).sort((a, b) => b[1] - a[1]).slice(0, 30);
    if (!rows.length) {
      table.innerHTML = "<tbody><tr><td>None of the shown lines match that pattern.</td></tr></tbody>";
      return;
    }
    const max = rows[0][1];
    table.innerHTML =
      `<caption class="visually-hidden">Counts by value</caption>` +
      `<thead><tr><th scope="col">Value</th><th scope="col" class="num">Lines</th><th scope="col" class="barcell"><span class="visually-hidden">Bar</span></th></tr></thead><tbody>` +
      rows
        .map(
          ([k, n]) =>
            `<tr><td><button type="button" data-value="${esc(k)}">${esc(k)}</button></td><td class="num">${n}</td>` +
            `<td class="barcell"><i style="width:${((100 * n) / max).toFixed(1)}%"></i></td></tr>`
        )
        .join("") +
      "</tbody>";
  }

  let filterTimer = null;
  $("#log-filter").addEventListener("input", () => {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(refreshLog, 120);
  });
  $("#log-regex").addEventListener("change", refreshLog);
  $("#log-load").addEventListener("click", () => loadLogUrl("files/portal-storm.log"));
  $("#log-file").addEventListener("change", async (event) => {
    const file = event.target.files[0];
    if (file) setLog(new TextDecoder().decode(await readFile(file)), file.name);
  });
  $("#log-countby").addEventListener("change", () => {
    $("#log-countre").hidden = $("#log-countby").value !== "custom";
    if ($("#log-countby").value !== "custom") countBy();
  });
  $("#log-countbtn").addEventListener("click", countBy);
  $("#log-table").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-value]");
    if (!btn) return;
    $("#log-filter").value = btn.dataset.value;
    $("#log-regex").checked = false;
    refreshLog();
    logView.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  // ------------------------------------------------------------------ file inspector

  const FILE = { bytes: null, name: "", end: -1 };
  const CHUNK_INFO = {
    IHDR: "header: size and color type",
    PLTE: "color palette",
    IDAT: "the pixels, compressed",
    IEND: "end of the image",
    tEXt: "text metadata",
    iTXt: "text metadata",
    zTXt: "compressed text metadata",
    gAMA: "brightness (gamma)",
    sRGB: "color space",
    iCCP: "color profile",
    pHYs: "physical pixel size",
    tIME: "last-modified time",
    bKGD: "background color",
    eXIf: "camera (EXIF) metadata",
  };
  const COLOR_TYPES = { 0: "grayscale", 2: "RGB color", 3: "palette color", 4: "grayscale + alpha", 6: "RGB color + alpha" };

  function sniff(bytes) {
    const sig = (arr) => arr.every((b, i) => bytes[i] === b);
    if (sig([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return "PNG image";
    if (sig([0xff, 0xd8, 0xff])) return "JPEG image";
    if (sig([0x47, 0x49, 0x46, 0x38])) return "GIF image";
    if (sig([0x50, 0x4b, 0x03, 0x04])) return "ZIP archive (also .docx, .xlsx, .jar...)";
    if (sig([0x25, 0x50, 0x44, 0x46])) return "PDF document";
    const sample = bytes.subarray(0, 4096);
    let ok = 0;
    for (const b of sample) if (isPrintableByte(b)) ok++;
    if (sample.length && ok / sample.length > 0.95) return "plain text";
    return "unknown binary data";
  }

  function pngChunks(bytes) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const chunks = [];
    let off = 8;
    while (off + 12 <= bytes.length) {
      const len = dv.getUint32(off);
      const type = latin1.decode(bytes.subarray(off + 4, off + 8));
      chunks.push({ type, off, len });
      off += 12 + len;
      if (type === "IEND" || off > bytes.length) break;
    }
    const hasEnd = chunks.length && chunks[chunks.length - 1].type === "IEND";
    return { chunks, end: hasEnd ? off : -1, dv };
  }

  function findStrings(bytes, minLen) {
    const found = [];
    let start = -1;
    for (let i = 0; i <= bytes.length; i++) {
      const b = i < bytes.length ? bytes[i] : 0;
      if ((b >= 32 && b < 127) || b === 9) {
        if (start < 0) start = i;
      } else {
        if (start >= 0 && i - start >= minLen) found.push([start, latin1.decode(bytes.subarray(start, i))]);
        start = -1;
      }
    }
    return found;
  }

  function hexdump(bytes, from, to) {
    const lines = [];
    for (let off = from; off < to; off += 16) {
      const row = bytes.subarray(off, Math.min(off + 16, to));
      const hex = toHex(row).padEnd(47, " ");
      const asc = Array.from(row, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
      lines.push(`<span class="off">${off.toString(16).padStart(8, "0")}</span>  ${hex}  <span class="asc">${esc(asc)}</span>`);
    }
    return lines.join("\n");
  }

  let hexWhere = "start";
  function renderHex() {
    const out = $("#file-hex");
    const b = FILE.bytes;
    if (!b) return void (out.textContent = "");
    for (const btn of $$("#file-where button")) btn.setAttribute("aria-pressed", String(btn.dataset.where === hexWhere));
    if (hexWhere === "start") out.innerHTML = hexdump(b, 0, Math.min(512, b.length));
    else if (hexWhere === "end") out.innerHTML = hexdump(b, Math.max(0, b.length - 512), b.length);
    else if (FILE.end < 0) out.textContent = "This file has no end marker that the inspector knows about (only PNG images do).";
    else if (FILE.end >= b.length) out.textContent = "Nothing: the file ends exactly where the image ends.";
    else out.innerHTML = hexdump(b, FILE.end, Math.min(b.length, FILE.end + 4096));
  }

  function renderStrings() {
    const out = $("#file-strings");
    if (!FILE.bytes) return void (out.textContent = "");
    const min = Math.max(3, Math.min(64, parseInt($("#file-minlen").value, 10) || 8));
    const found = findStrings(FILE.bytes, min);
    const LIMIT = 600;
    out.textContent = found.length
      ? found
          .slice(0, LIMIT)
          .map(([off, s]) => `${off.toString(16).padStart(8, "0")}  ${s}`)
          .join("\n") + (found.length > LIMIT ? `\n... and ${found.length - LIMIT} more` : "")
      : `No runs of ${min} or more readable characters.`;
  }

  function showFile(bytes, name) {
    FILE.bytes = bytes;
    FILE.name = name;
    FILE.end = -1;
    const kind = sniff(bytes);
    let structure = `<p class="note">No structure to show for ${esc(kind)}. Try the readable text and the hex view.</p>`;
    let extra = "";
    if (kind === "PNG image") {
      const { chunks, end, dv } = pngChunks(bytes);
      FILE.end = end;
      const ihdr = chunks.find((c) => c.type === "IHDR");
      if (ihdr) {
        extra =
          `<dt>Picture</dt><dd>${dv.getUint32(ihdr.off + 8)} &times; ${dv.getUint32(ihdr.off + 12)} pixels, ` +
          `${bytes[ihdr.off + 16]} bits per channel, ${COLOR_TYPES[bytes[ihdr.off + 17]] || "unknown color type"}</dd>`;
      }
      const rows = [];
      for (const c of chunks) {
        const prev = rows[rows.length - 1];
        if (prev && prev.type === c.type && c.type === "IDAT") {
          prev.count++;
          prev.len += c.len;
        } else rows.push({ type: c.type, off: c.off, len: c.len, count: 1 });
      }
      const after = end >= 0 ? bytes.length - end : 0;
      structure =
        `<table class="counts"><thead><tr><th scope="col">Chunk</th><th scope="col">Starts at</th><th scope="col" class="num">Bytes</th><th scope="col">What it is</th></tr></thead><tbody>` +
        rows
          .map(
            (r) =>
              `<tr class="chunk-row"><td><code>${esc(r.type)}</code>${r.count > 1 ? ` &times;${r.count}` : ""}</td>` +
              `<td><code>0x${r.off.toString(16)}</code></td><td class="num">${r.len.toLocaleString()}</td>` +
              `<td>${esc(CHUNK_INFO[r.type] || "other data")}</td></tr>`
          )
          .join("") +
        (after > 0
          ? `<tr class="chunk-row after"><td>???</td><td><code>0x${end.toString(16)}</code></td><td class="num">${after.toLocaleString()}</td>` +
            `<td>data <em>after</em> the end of the image! <button type="button" class="btn small" id="show-after">Show it</button></td></tr>`
          : "") +
        `</tbody></table>` +
        (after > 0
          ? `<p class="note good">Image viewers stop reading at <code>IEND</code>, so these ${after} bytes never appear on screen.</p>`
          : `<p class="note">The file ends right after <code>IEND</code>: nothing extra is attached.</p>`);
    }
    $("#file-summary").innerHTML =
      `<dt>File</dt><dd>${esc(name)}</dd><dt>Size</dt><dd>${bytes.length.toLocaleString()} bytes</dd>` +
      `<dt>Type</dt><dd>${esc(kind)} (first bytes: ${toHex(bytes.subarray(0, 8))})</dd>` +
      extra;
    $("#file-structure").innerHTML = structure;
    $("#file-status").textContent = "";
    hexWhere = "start";
    renderStrings();
    renderHex();
  }

  async function loadFileUrl(url) {
    $("#file-status").textContent = "Loading...";
    try {
      showFile(await fetchBytes(url), url.split("/").pop());
    } catch (e) {
      $("#file-status").textContent = e.message;
    }
  }

  $("#file-pick").addEventListener("change", (event) => {
    if (event.target.value) loadFileUrl(event.target.value);
  });
  $("#file-file").addEventListener("change", async (event) => {
    const file = event.target.files[0];
    if (file) showFile(await readFile(file), file.name);
  });
  $("#file-minlen").addEventListener("input", renderStrings);
  $("#file-where").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-where]");
    if (!btn) return;
    hexWhere = btn.dataset.where;
    renderHex();
  });
  $("#file-structure").addEventListener("click", (event) => {
    if (!event.target.closest("#show-after")) return;
    hexWhere = "after";
    renderHex();
    $("#file-hex").scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  // ------------------------------------------------------------------ image lab

  const IMG = { data: null, w: 0, h: 0, name: "", ch: 0, bit: 0 };
  const CHANNEL_NAMES = ["Red", "Green", "Blue"];

  async function showImage(blob, name) {
    let bitmap;
    try {
      // Ask for the exact stored values: no color management, no premultiplied alpha.
      bitmap = await createImageBitmap(blob, { colorSpaceConversion: "none", premultiplyAlpha: "none" });
    } catch (e) {
      try {
        bitmap = await createImageBitmap(blob);
      } catch (err) {
        $("#img-status").textContent = "That file doesn't look like an image this browser can open.";
        return;
      }
    }
    const canvas = $("#img-orig");
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(bitmap, 0, 0);
    IMG.data = ctx.getImageData(0, 0, bitmap.width, bitmap.height).data;
    IMG.w = bitmap.width;
    IMG.h = bitmap.height;
    IMG.name = name;
    if (bitmap.close) bitmap.close();
    $("#img-status").textContent = `${name}: ${IMG.w} × ${IMG.h} pixels.`;
    drawPlane();
  }

  function drawPlane() {
    for (const b of $$("#img-channel button")) b.setAttribute("aria-pressed", String(Number(b.dataset.ch) === IMG.ch));
    for (const b of $$("#img-bit button")) b.setAttribute("aria-pressed", String(Number(b.dataset.bit) === IMG.bit));
    const what = `${CHANNEL_NAMES[IMG.ch]}, bit ${IMG.bit}${IMG.bit === 0 ? " (the lowest)" : IMG.bit === 7 ? " (the highest)" : ""}`;
    $("#img-planecap").textContent = `Bit plane: ${what}`;
    if (!IMG.data) return;
    const canvas = $("#img-plane");
    canvas.width = IMG.w;
    canvas.height = IMG.h;
    const ctx = canvas.getContext("2d");
    const out = ctx.createImageData(IMG.w, IMG.h);
    const src = IMG.data;
    const dst = out.data;
    for (let i = 0; i < src.length; i += 4) {
      const v = ((src[i + IMG.ch] >> IMG.bit) & 1) * 255;
      dst[i] = dst[i + 1] = dst[i + 2] = v;
      dst[i + 3] = 255;
    }
    ctx.putImageData(out, 0, 0);
    canvas.setAttribute("aria-label", `Bit plane of ${IMG.name}: ${what}`);
  }

  function extractBits() {
    const note = $("#ex-note");
    const out = $("#ex-out");
    if (!IMG.data) {
      note.textContent = "Open an image first.";
      note.className = "note bad";
      return;
    }
    const channels = [["#ex-r", 0], ["#ex-g", 1], ["#ex-b", 2]].filter(([id]) => $(id).checked).map(([, ch]) => ch);
    if (!channels.length) {
      note.textContent = "Tick at least one channel.";
      note.className = "note bad";
      return;
    }
    const bit = Math.max(0, Math.min(7, parseInt($("#ex-bit").value, 10) || 0));
    const total = Math.min(65536, Math.floor((IMG.w * IMG.h * channels.length) / 8));
    const bytes = new Uint8Array(total);
    const src = IMG.data;
    let acc = 0;
    let nbits = 0;
    let k = 0;
    outer: for (let i = 0; i < src.length; i += 4) {
      for (const ch of channels) {
        acc = (acc << 1) | ((src[i + ch] >> bit) & 1);
        if (++nbits === 8) {
          bytes[k++] = acc;
          acc = 0;
          nbits = 0;
          if (k >= total) break outer;
        }
      }
    }
    const SHOW = 3000;
    let longest = 0;
    let run = 0;
    for (const b of bytes.subarray(0, SHOW)) {
      run = b >= 32 && b < 127 ? run + 1 : 0;
      longest = Math.max(longest, run);
    }
    out.textContent = printable(bytes.subarray(0, SHOW)) + (k > SHOW ? `\n\n[... ${(k - SHOW).toLocaleString()} more bytes]` : "");
    const from = channels.map((c) => "RGB"[c]).join("+");
    note.className = "note" + (longest >= 16 ? " good" : "");
    note.textContent =
      `Read ${k.toLocaleString()} bytes from bit ${bit} of ${from}. ` +
      (longest >= 16 ? "There's readable text in there!" : "Mostly noise. Try other channels or another bit.");
  }

  async function loadImageUrl(url) {
    $("#img-status").textContent = "Loading...";
    try {
      const bytes = await fetchBytes(url);
      await showImage(new Blob([bytes], { type: "image/png" }), url.split("/").pop());
    } catch (e) {
      $("#img-status").textContent = e.message;
    }
  }

  $("#img-pick").addEventListener("change", (event) => {
    if (event.target.value) loadImageUrl(event.target.value);
  });
  $("#img-file").addEventListener("change", (event) => {
    const file = event.target.files[0];
    if (file) showImage(file, file.name);
  });
  $("#img-channel").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-ch]");
    if (!btn) return;
    IMG.ch = Number(btn.dataset.ch);
    drawPlane();
  });
  $("#img-bit").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-bit]");
    if (!btn) return;
    IMG.bit = Number(btn.dataset.bit);
    drawPlane();
  });
  $("#ex-go").addEventListener("click", extractBits);

  // ------------------------------------------------------------------ start-up: #tool=...&src=...&input=...

  // ------------------------------------------------------------------ pocket devtools
  // Only reads Fogwhistle's own in-world pages, and only edits the pretend portal's session.

  const PORTAL_KEY = "fogwhistle.portal.session";
  const dev = { text: "" };

  function drawSource() {
    const q = $("#dev-find").value.trim().toLowerCase();
    const pre = $("#dev-source");
    pre.textContent = "";
    let hits = 0;
    let at = 0;
    const low = dev.text.toLowerCase();
    for (let i = q ? low.indexOf(q) : -1; i >= 0; i = low.indexOf(q, at)) {
      const mark = document.createElement("mark");
      mark.textContent = dev.text.slice(i, i + q.length);
      pre.append(dev.text.slice(at, i), mark);
      at = i + q.length;
      hits++;
    }
    pre.append(dev.text.slice(at));
    if (q) $("#dev-status").textContent = hits ? `${hits} match${hits === 1 ? "" : "es"}.` : "No matches.";
    const first = pre.querySelector("mark");
    if (first) pre.scrollTop = first.offsetTop - 40;
  }

  async function loadSource(path) {
    const url = new URL(path, location.href);
    const root = new URL("./", location.href);
    const rel = url.href.slice(root.href.length);
    if (!url.href.startsWith(root.href) || !/^(harbor|lighthouse)\/[\w./-]+\.(html|js)$/.test(rel)) return;
    $("#dev-page").value = rel;
    if ($("#dev-page").selectedIndex < 0) $("#dev-page").value = "";
    $("#dev-find").value = "";
    $("#dev-status").textContent = "Loading...";
    $("#dev-scripts").textContent = "";
    try {
      dev.text = new TextDecoder().decode(await fetchBytes(rel));
      drawSource();
      $("#dev-source").scrollTop = 0;
      $("#dev-status").textContent = `${rel}: ${dev.text.split("\n").length} lines.`;
      for (const m of dev.text.matchAll(/<script src="([^"]+)"/g)) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn small";
        b.textContent = `Follow <script src="${m[1]}">`;
        b.addEventListener("click", () => loadSource(new URL(m[1], url).href));
        $("#dev-scripts").append(b);
      }
    } catch (e) {
      $("#dev-status").textContent = e.message;
    }
  }

  function readStore() {
    try {
      $("#dev-store").value = localStorage.getItem(PORTAL_KEY) || "";
    } catch (e) {
      $("#dev-store-note").textContent = "This browser is blocking local storage.";
    }
  }

  $("#dev-page").addEventListener("change", (e) => e.target.value && loadSource(e.target.value));
  $("#dev-find").addEventListener("input", drawSource);
  $("#dev-save").addEventListener("click", () => {
    const value = $("#dev-store").value.trim();
    const note = $("#dev-store-note");
    try {
      if (value) JSON.parse(value);
    } catch (e) {
      note.textContent = "That isn't valid JSON, so the portal couldn't read it. Check the quotes, commas and braces.";
      return;
    }
    try {
      if (value) localStorage.setItem(PORTAL_KEY, value);
      else localStorage.removeItem(PORTAL_KEY);
      note.textContent = "Saved. Open (or reload) the dashboard to see what the portal makes of it.";
    } catch (e) {
      note.textContent = "This browser is blocking local storage.";
    }
  });
  window.addEventListener("storage", (e) => e.key === PORTAL_KEY && readStore());
  window.addEventListener("focus", () => document.activeElement !== $("#dev-store") && readStore());
  readStore();

  function route() {
    const params = new URLSearchParams(location.hash.slice(1));
    const tool = TOOLS.includes(params.get("tool")) ? params.get("tool") : "text";
    const src = params.get("src");
    const input = params.get("input");
    selectTab(tool);
    if (tool === "text" && input) {
      tw.in.value = input;
      tw.out.value = "";
      twNote("", "");
      updateDetect();
    }
    if (tool === "dev" && src) {
      loadSource(src);
      $("#panel-dev").scrollIntoView();
    }
    if (src && /^files\/[\w.-]+$/.test(src)) {
      if (tool === "log") loadLogUrl(src);
      if (tool === "file") {
        $("#file-pick").value = src;
        loadFileUrl(src);
      }
      if (tool === "image") {
        $("#img-pick").value = src;
        loadImageUrl(src);
      }
    }
  }

  refreshLog();
  drawPlane();
  route();
  // selectTab() rewrites the address with history.replaceState, which doesn't fire hashchange,
  // so this only runs when someone follows a #tool=... link while already on this page.
  window.addEventListener("hashchange", route);
})();
