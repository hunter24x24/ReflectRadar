# 📡 ReflectRadar

> **Live reflected & stored XSS radar for Burp Suite** — sweeps in-scope Proxy traffic in real time and lights up reflections by severity color.

<p align="center">
  <img alt="Burp Suite" src="https://img.shields.io/badge/Burp%20Suite-Extension-FF6633?style=for-the-badge&logo=burpsuite&logoColor=white">
  <img alt="Jython" src="https://img.shields.io/badge/Jython-2.7-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/License-MIT-2ea44f?style=for-the-badge">
  <img alt="Made by huzaifa0x0" src="https://img.shields.io/badge/made%20by-huzaifa0x0-8A2BE2?style=for-the-badge">
</p>

---

## 🧭 What is it?

**ReflectRadar** is a Burp Suite Professional extension (written in Jython / Python 2.7) that **passively monitors every in-scope request** flowing through the Proxy and **actively probes parameters and paths** for reflected Cross-Site Scripting — then **passively watches later page loads** for *stored / re-visit* reflections.

It never modifies the original request. Every active test is an independent request sent via `makeHttpRequest()`, and every finding is color-coded by how dangerous the reflected character is.

---

## ✨ Features

- 🟢 **Live traffic monitor** — every in-scope request appears in the table the instant it's seen, not just the vulnerable ones.
- 🎯 **Multi-probe reflection testing** — pick which characters to test:
  - `'` single quote
  - `"` double quote
  - `<>` angle brackets
  - 🧩 a **custom payload** of your own (empty = skipped)
- 🎨 **Severity color coding** — rows and Proxy history items are painted by the most dangerous character that reflected.
- 🕵️ **Stored / re-visit detection** — plants probes, then scans *every* page load for them, catching XSS that only fires when you revisit an edited page (e.g. `value="…"`).
- 🔀 **Method-swap testing** — GET params re-tested as POST and POST params re-tested as GET.
- 🛣️ **Path injection** — probes appended to the URL path to catch reflections on 404s, breadcrumbs, and path-echoing endpoints (deduped per unique path).
- 🧵 **Fast & non-blocking** — up to 5 worker threads behind a queue with rate limiting, so Burp's UI never freezes.
- 🧠 **Low false positives** — random per-session canary + exact, un-encoded, body-only matching. HTML/URL-encoded reflections don't count.
- 📤 **Workflow helpers** — double-click → Repeater (tabs auto-named `XSS-1`, `XSS-2`, …), right-click → Intruder / Copy URL / Copy Request / Export CSV.
- 🔎 **Sortable, filterable table** — numeric-aware sorting + a "Show Reflected Only" view filter, plus a live *Monitored / Reflected* counter.

---

## 🎨 Color legend

| Probe | Reflects → color | Meaning |
|:-----:|:----------------:|:--------|
| `'`   | 🔵 **Blue**   | Single quote survives — breaks out of single-quoted attributes/JS strings |
| `"`   | 🟢 **Green**  | Double quote survives — breaks out of double-quoted attributes |
| `<>`  | 🔴 **Red**    | Angle brackets survive — most likely path to real HTML injection / XSS |
| custom| 🟠 **Orange** | Your custom payload reflected verbatim |

> When several probes reflect on one request, the row takes the **highest-severity** color (`<>` > `"` > `'` > custom) and the *Reflection* column lists every sequence that reflected, e.g. `<> " '`.

---

## ⚙️ Installation

### Requirements

| Requirement | Notes |
|-------------|-------|
| 🧰 Burp Suite | Professional recommended (active testing). |
| ☕ Java | Ships with Burp. |
| 🐍 Jython standalone JAR | **2.7.x** — required to run Python extensions. |

> No `pip` packages needed — only the Burp Extender API + Jython's standard library.

### Steps

1. ⬇️ **Download Jython 2.7 standalone** from <https://www.jython.org/download>.
2. 🔧 **Point Burp at it** → `Extensions` → `Extensions settings` → `Python environment` → select the Jython JAR.
3. ➕ **Load the extension** → `Extensions` → `Installed` → `Add`:
   - *Extension type*: **Python**
   - *Extension file*: `xss_test.py`  *(rename to `reflectradar.py` if you like)*
4. ✅ The Output pane should print:
   ```
   [*] xss_test loaded (created by huzaifa0x0). Monitoring in-scope Proxy traffic.
   ```
5. 🎯 **Set your Target → Scope**. ReflectRadar only ever touches URLs where `isInScope()` is true.
6. 🌐 **Browse the target through Burp** and watch the **XSS Test** tab populate.

---

## 🚀 Usage

Open the **XSS Test** tab:

- ⬆️ **Settings** on top — toggles, custom payload, threads, ignored extensions.
- 📋 **Live results table** in the middle — sortable & filterable.
- 📝 **Log pane** at the bottom (also mirrored to `Extensions → Output`).
- 📊 **Status bar** — live *Monitored / Reflected* count + color legend + author.

### Table actions

| Action | Result |
|--------|--------|
| 🖱️ Double-click a row | Send to **Repeater** (`XSS-1`, `XSS-2`, …) |
| 🖱️ Right-click a row | Send to Intruder · Copy URL · Copy Request · Clear · Export CSV |
| ☑️ Show Reflected Only | Hide rows with no reflection |
| ↕️ Click a column header | Sort (Status & Length sort numerically) |

---

## 🧪 What it tests (placements)

- 🎛️ **Parameter values** — URL query, `x-www-form-urlencoded` body, JSON string leaves, XML leaf text, and multipart text fields — **one parameter at a time**.
- 🔀 **Method-swapped parameters** — GET ⇄ POST (*Method Swap* toggle).
- 🛣️ **URL path** — `/user/login/` → `/user/login/<probe>` (*Path Injection* toggle), reported at most once per unique path.

---

## 🕵️ Stored / re-visit detection

Some XSS doesn't fire immediately:

> You submit `name = "><…` on a **profile edit** form → the response just says *"Profile updated"* → but the **next time you open your profile**, the payload is echoed into `value="…"` and executes.

With **Stored/Re-visit Scan** on (default), ReflectRadar remembers every probe it plants and **scans every normal page load** for it. When a stored probe surfaces:

- 🎨 the page's row is colored by probe severity,
- 🏷️ its *Parameter* cell shows **STORED**,
- 🖍️ the Proxy history item is highlighted + commented,
- 🪵 it's logged once per (probe, path).

👉 **Tip:** after submitting forms, keep browsing and revisit the pages that display your data.

---

## 🎛️ Settings reference

| Control | Effect |
|---------|--------|
| Enable Extension | Master on/off. |
| Enable GET / POST | Test requests of that method. |
| Enable JSON / Multipart / XML | Parse those POST body types. |
| Enable Logging | Toggle log lines. |
| Highlight Findings | Color + comment the Proxy item by severity. |
| Method Swap GET<->POST | Also test each param with the method swapped. |
| Path Injection | Inject probes into the URL path. |
| Stored/Re-visit Scan | Scan every page load for a planted probe. |
| Check `'` / `"` / `<>` | Choose which reflection probes run. |
| Show Reflected Only | View filter. |
| Custom Payload | Extra probe; empty = skipped. |
| Maximum Threads | Worker-pool size *(applied on reload)*. |
| Ignore Extensions | Static extensions to skip. |

> Checkbox changes apply live. Custom Payload / Ignore Extensions apply on **Apply Settings**. Thread count applies on **reload**.

---

## 🧠 How detection works

A probe is reported **only** when its exact `canary + sequence` appears **un-encoded in the response body**:

- ✅ raw `zqx7f3k1<>` in the body → **hit**
- ❌ `zqx7f3k1&lt;&gt;` (HTML-encoded) → no hit
- ❌ `zqx7f3k1%3C%3E` (URL-encoded) → no hit
- ❌ partial / case-changed → no hit

The random per-session **canary prefix** means a quote or bracket already present in the page can never trigger a false positive. 🎯

---

## 📊 Results columns

`Time` · `Method` · `URL` · `Parameter` · `Status` · `Reflection` · `Length`

---

## ⚡ Performance

- 🧵 Up to **5 worker threads** (configurable) behind a `Queue`.
- ⏱️ **100 ms** global gap between outgoing requests.
- 🚫 Each `METHOD | PATH | PARAM | placement | probe` combo is tested **once per session**.
- 🖼️ Static resources (`.css`, `.js`, images, fonts, media, …) are skipped.

---

## ⚠️ Limitations

- 🧩 XML & multipart injection are best-effort string transforms; malformed bodies are skipped gracefully.
- 🔗 Stored detection is **class-level** — it tells you *which character* reflected and *on which page*, but not the exact source parameter (all injections of a probe share one canary value).
- 🧪 It's a **reflection detector**, not a full XSS oracle — confirm exploitability manually.

---

## 🛡️ Legal / Disclaimer

> This tool sends test requests to targets. **Only use it against systems you own or are explicitly authorized to test.** The author assumes no liability for misuse or damage. You are responsible for staying within scope and the law. ⚖️

---

## 🙌 Credits

Created with ❤️ by **huzaifa0x0**.

Found a bug or have an idea? Open an issue or PR — contributions welcome! 🤝

---

## 📝 License

Released under the **MIT License** — see [`LICENSE`](LICENSE).
