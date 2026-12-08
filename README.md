# SafePause - Think Before You Share.
Pause. Check. Protect. A browser-only tool that flags possible private details in text and creates a redacted copy. Built for SafeSpace Hacks.

## Run
Open `index.html` in any modern browser. No install, backend, database, API keys or external libraries.

## Deploy to GitHub Pages
1. Create a GitHub repo and upload everything in this folder (keep `assets/`).
2. Settings > Pages > Source: "Deploy from a branch", branch `main`, folder `/ (root)`.
3. Open the URL GitHub shows after a minute.

## Features (all built for this hackathon)
Scanner, risk report (High / Medium / Review), "Protect My Text" with side-by-side view, copy, safety checklist, demo example, Clear All. Everything runs locally; the code makes no network requests.

## Detection rules
Cards (13-19 digits + Luhn check), emails, URLs, IPv4 (octets <= 255), passwords after "password/pwd/pass is/:/=", OTPs (4-8 digits right after words like code/otp/pin), phones (10-13 digits), address keywords (house, flat, street, block...) containing a number. Overlaps resolve by priority. Risk levels come directly from these rules; there is no score.

## Limitations
Pattern-based: it misses things (names, non-English formats, IPv6, images) and has false positives. A URL is not necessarily malicious; a numeric code is not necessarily an OTP. Always review the protected text. No privacy guarantee.

## Testing results
Automated (Node, detection logic): 14/14 passed - harmless text, demo redaction matches expected output exactly, empty input, valid/invalid card, valid/invalid IP, password, URL, address, +92 phone, repeat scans, 80k-char input.
Not run in a real browser here, so please check manually: mobile layout (CSS breakpoint at 700px), clipboard copy (fallback selects text if blocked), Clear All, checklist.
