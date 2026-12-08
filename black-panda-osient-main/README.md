# Black Panda

OSINT, pentest and Discord terminal suite. 340 tools, two tool sections, one
entry point, standard library first.

```
python main.py
```

## Install

**Windows**

```bat
install.bat
```

**Linux / macOS**

```bash
chmod +x install.sh run.sh
./install.sh
```

Or skip the venv â€” there are only two optional dependencies:

```bash
pip install -r requirements.txt
python main.py
```

Without them everything still runs; DNS, AXFR, DNSSEC, SPF/DMARC, EXIF and
image-hash tools just tell you the dependency is missing.

## Run

```bash
python main.py                 # menu
python main.py --list          # print all 340 tools
python main.py --search dns    # search names, groups, descriptions
python main.py --run "Port Scanner"
python main.py --run 1
python main.py --doctor        # environment + dependency report
python main.py --theme amber   # default | amber | ocean | mono
python main.py --no-color
python main.py --no-log
python main.py --no-intro      # skip the startup animation
python main.py --version

python -m blackpanda           # same as python main.py
blackpanda                     # if you ran install and pip -e .
```

## Menu

The first screen is a short section picker, stacked from top to bottom:

```
  1  OSINT      167 tools   public data, DNS, domains, email, web
  2  Discord     95 tools   tokens, guilds, channels, messages
  3  Credits                 author and links
```

Pick a section and its tools open in the classic **3 x 10 grid** on wide
terminals: thirty tools per page, numbered left to right and top to bottom, so
`1 2 3 4 5 ...` reads straight across and down. Narrower windows fall back to
two columns of fifteen and then one column of thirty instead of truncating
names. `b` goes back a page and `n` goes to the next page; numbering continues
across pages (`31 ... 60` on page two). A number runs that tool, `m` returns to
the menu, `s` opens settings and `q` quits.

The banner is drawn once at launch. After that every screen replaces the last
one: entering a section, paging, opening settings, running a tool and coming
back all wipe the terminal first, so pages never stack up. Paging past the first
or last page prints `first page` / `last page` instead of redrawing the same
grid. The `b back` and `n next` hints only appear once you are inside a paged
section; the main menu keeps its footer to `1-3`, `s` and `q`. Each grid cell
shows the tool number and its full name; the one-line description appears in the
run header and in `--list`. The header carries the tool count, the repository
link (`gradddds/black-panda`) and the page number.

| Screen | Keys |
| --- | --- |
| Sections | `1` - `3` pick, `S` settings, `Q` quit |
| Tools | number runs, `B` back, `N` next, `M` menu, `S` settings, `Q` quit |
| Credits | `M` menu, `S` settings, `Q` quit |

Input inside a section is numeric only: anything that is not a number or one of
the shortcut keys is cleared and answered with `pick a valid option` or
`please enter a valid tool`, so holding Enter no longer stacks empty `>` lines.
Tool prompts work the same way: a bad answer is erased and explained, and one
empty answer cancels the tool with `please enter something` followed by
`cancelled: no input` instead of looping forever. Settings and the last 20 runs
are saved in `~/.blackpanda.json`.

### Input folder

`input/` is the easiest place to keep Discord credentials. Put one token per
line in `input/tokens.txt` (or any other `.txt` file in that folder) and every
token-based tool picks the first one up automatically instead of asking in the
menu. Blank lines and `#` comments are ignored, and `name: token` labels are
allowed. **Token Checker is the first Discord tool** and needs no input: it
loads every token from the pool plus the saved/env token and checks them all.
Three more tools work directly with the pool:

* **Token Pool** shows what loaded, the folder path and lets you switch the
  active account for the rest of the session.
* **Multi Account Overview** calls `/users/@me` for every token and prints one
  table, optionally with each account's guild count.
* **Bot Access Audit** takes a guild id and a bot token and reports the bot's
  identity, membership and permissions. It is read-only.

`input/` is git-ignored because it holds secrets. The folder and its README are
created on first launch.

### Credits

The Credits section is a fixed, read-only page. Its text (author and links) is
baked into `blackpanda/app.py`, and there is no editor, so users cannot change
the credits from inside the app.

### Intro

Launching the menu opens with a cinematic cold open: a starfield wakes up, a
red point ignites behind a cross flare, two eyes open in the dark and blink, a
four-armed glyph vortex winds out of them, a slanted white blade tears the storm
in half, the field implodes and a shockwave bursts to the edges before a cut to
black. Then the boot sequence takes over: digital rain fills a full-width canvas,
the wordmark decodes out of it behind a hot leading edge, four glitch frames
tear it up, a light sweeps across the finished art, and a full-width boot panel
types itself in and reports the Python version, module count, tool count, theme
and repo while a spinner and a gradient progress bar tick through. The whole
cold open and boot sequence now finishes in about a second instead of three and
a half, with a smoother eased progress bar, a cycling spinner and a glowing
bar head. The panel then collapses and the banner pulses once, leaving only the
art for the menu to draw under. Any keypress jumps straight to the settled
banner, so it never blocks you. It is skipped automatically when stdout is not
a terminal, and falls back to a plain banner on terminals without ANSI,
truecolor or enough room. Turn it off with `--no-intro`,
`BLACKPANDA_NO_INTRO=1` or the settings screen.

## What changed in 1.5

- **200 new tools.** 150 OSINT tools (DNS record coverage, domain and ASN
  lookups, email and username intelligence, page and header analysis,
  certificates, archives, blockchain, search links and parsers) and 50 Discord
  inspection tools (guild, channel, message, user, invite and application
  reads). Every name is unique and every tool does a different job.
- **Menu stacked vertically.** OSINT, Discord and Credits are listed top to
  bottom with a one-line description each.
- **Grid restored.** Tools open in the classic 3 x 10 grid on wide terminals,
  thirty per page, numbered left to right and top to bottom. Narrow windows fall
  back to 2 x 15 and then 1 x 30, so names are never truncated. `b` and `n` page
  back and forward through the section and numbering continues across pages.
- **Screen clears on every action.** The banner is drawn once at launch, then
  entering a section, paging, opening settings and running a tool each replace
  the previous screen instead of stacking copies. Paging past the first or last
  page says `first page` / `last page`.
- **Context hints.** `b back` and `n next` only appear inside a paged section;
  the main menu footer is just `1-3`, `s` and `q`.
- **Numbers only, no search.** A number runs a tool and `b` / `n` page. The old
  in-menu filter and the confusing column-major numbering are gone.
- **Credits link fixed.** `puh.gg/swatter` is now the full
  `https://puh.gg/swatter` URL, still baked in and read-only.
- **Slower, richer cold open.** Void, ignite, eyes, vortex, blade, collapse and
  shockwave now finish a little slower before the rain/decrypt/glitch/sweep boot
  sequence on the full-width canvas with a richer panel, and the two eyes now
  really blink. The whole sequence now finishes in about a second.
- **Input folder.** `input/tokens.txt` holds one token per line and every
  token-based Discord tool uses it instead of prompting in the menu. **Token
  Checker** is the first Discord tool and checks every token at once with no
  prompt; `Token Pool`, `Multi Account Overview` and `Bot Access Audit` make the
  pool visible and let you switch accounts. The folder is git-ignored and
  created on launch.
- **Clear feedback.** Empty or unknown menu input is wiped along with the rest
  of the screen and answered with `pick a valid option` / `please enter a valid
  tool` instead of stacking empty `>` prompts. Tool prompts cancel after a
  single empty answer instead of looping forever. Settings also re-ask on
  invalid numbers and themes.

## What changed in 1.4

- **Three sections.** The menu is now Discord, OSINT and Credits instead of a
  flat 137-tool list with thirteen groups.
- **One page for Discord.** The 42-tool Discord catalogue sits on a single page,
  in the order it was specified; every other page is 42 tools too.
- **Fixed credits.** The Credits page is read-only, with no in-app editor.
- **Validated prompts everywhere.** Every tool rejects an empty answer with
  `please enter something` and a malformed one with
  `please enter a valid <thing>` instead of crashing or sending junk.
- **Distinct tools.** Each entry does one job; names that only duplicated
  another tool were removed or given real behaviour.
- **Abuse stays a plan.** Mass DM, DM spam, raids, nukers, spam and token/nitro
  generators validate their input, print the plan, save it as JSON and stop.
  They never send or delete anything.
- **New intro.** Rain, decrypt, glitch, sweep, typed boot panel, progress bar and
  collapse, with a skippable fast path.
- **Repo link in the UI.** `https://github.com/gradddds/black-panda` sits next to
  the tool count in the header.

## What changed in 1.3

- **One tool per job.** Every duplicate was folded into a single multi-mode tool
  instead of shipping two names for the same thing. The list went from 128 names
  to 89 distinct tools before the Discord and Roblox additions.
- **New coverage.** DNSSEC Check, Wake-on-LAN, DNSSEC/DoH propagation, email
  header analysis, zero-width steganography, punycode and CIDR overlap checking.
- **Repo link in the UI** and a tighter splash with no tagline.

## Layout

```
main.py                    launcher
setup.py                   packaging (console script: blackpanda)
README.md  requirements.txt  LICENSE  .gitignore
run.bat  run.sh  install.bat  install.sh
blackpanda/
  __init__.py              version
  __main__.py              python -m blackpanda
  cli.py                   argparse front door
  app.py                   stacked menu, 30-tool grid pages, credits
  intro.py                 cinematic cold open + boot splash
  registry.py              flat numbered tool list + lookup
  banner.py                ASCII art
  colors.py                themes, no-colour stream wrapper
  config.py                ~/.blackpanda.json
  output.py                tee to ./output/<time>-<tool>.txt
  doctor.py                self-test
  httpclient.py            shared HTTP client
  netutil.py               socket helpers
  utils.py                 file and hash helpers
  modules/
    _prompt.py               validated input layer shared by every tool
    discord_kit/  95         Discord REST tools, token helpers, plans
      core.py                REST/token/permission helpers + input/ pool
      kit.py                 42 original tools + help
      extra.py               50 inspection tools + help
    discord_pool.py  3       token pool, multi-account overview, bot audit
    osint.py      17         public data, DNS/WHOIS, certificates, footprinting
    osint_extra.py 150       DNS, domain, IP, email, web, archive and crypto
    web.py        13         cloning, endpoints, fingerprinting, timing
    crypto.py     14         hashing, encoding, passwords, JWT
    pentest.py    11         port scans, sweeps, crawling, HTTP probes
    net.py         7         sockets, validators, subnet math, service checks
    forensics.py   7         file magic, EXIF, archives, strings, mail headers
    recon.py       6         DNS, AXFR, SPF/DMARC, takeover, DNSSEC
    data.py        5         CIDR math, timestamps, regex, diffs
    ctf.py         5         classic encodings and transforms
    cloud.py       4         buckets, Docker/K8s APIs, metadata
    roblox.py      4         Roblox account and asset lookups
    tooling.py     2         local helpers
```

44 files total.

`input/` is created on first launch and is not counted here; it holds the token
pool and is git-ignored.

## Adding a tool

1. Write the function in the right `blackpanda/modules/*.py`, taking one `cfg`
   argument and reading input with `ask(...)` from `modules/_prompt.py`.
2. Add `("Name", func)` to that module's `TOOLS` list.
3. Add a one-liner to that module's `HELP` dict.

The menu picks it up automatically, renumbers everything and shows its full name
in the grid. No other file changes.

## Notes

- Settings: `~/.blackpanda.json` â€” threads, timeout, user agent, output dir,
  theme, colour, logging, recent runs.
- Only optional deps: `dnspython` (DNS records, AXFR, SPF/DMARC) and `pillow`
  (EXIF, metadata stripping, image hashing). Everything else is stdlib.
- Use the tools only on systems you own or have written permission to test.
- MIT licensed.
