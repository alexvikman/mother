<p align="center">
  <img src="Resources/AppIcon.svg" alt="Mother icon" width="128" height="128" />
</p>

<h1 align="center">Mother</h1>

<p align="center">
  Visual network monitor and firewall for <strong>macOS</strong>, built natively with <strong>Swift</strong>, <strong>Metal</strong>, and a sandboxed <strong>Rust</strong> packet engine.
</p>

<p align="center">
  <a href="https://github.com/alexvikman/mother/actions/workflows/ci.yml">
    <img src="https://github.com/alexvikman/mother/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
</p>

> [!NOTE]
> **Status: watches, does not block yet.** Mother shows the real traffic of every app on this Mac without administrator rights. With them, it also shows domain names, DNS, and encryption. Rules and prompts for unknown connections work on simulated traffic so far — launch with `--demo` to try them. History is saved for 30 days, encrypted. Rules are not saved between launches yet.

## Install

Requires **macOS 15** and **Apple silicon**.

1. Download `Mother-<version>.zip` from [GitHub Releases](https://github.com/alexvikman/mother/releases/latest) and open it.
2. Move `Mother.app` to `/Applications` and open it from there.
3. Because Mother is not notarized with a Developer ID, macOS will block the first launch. Open **System Settings → Privacy & Security** and choose **Open Anyway**.

### Updates

Mother checks GitHub for newer versions on launch and once a day. It sends nothing about you or your Mac — not even which version or language you run — though GitHub sees your IP address as with any download. Turn checks off in **Settings**, or switch **Release channel** between **Stable** (reviewed releases) and **Nightly** (rolling builds from `main`, signed with a separate nightly key). **Check for Updates…** in the Mother menu checks immediately.

Nothing is installed until you confirm. Mother downloads the new version, verifies its signature, replaces itself, and relaunches. The helper lets the updated copy in because its fingerprint is signed with the same key (`FINGERPRINT.sig`). Without the helper, macOS asks whether the new version may access the history key in Keychain — choose **Always Allow**.

Only releases signed with Mother's own key are offered. Each release ships checksums in `SHA256SUMS` with an Ed25519 signature in `SHA256SUMS.sig` verified against the public key in `Updates.swift` (whose private half lives in GitHub with manual owner approval). Mother verifies updates automatically; to verify an initial download manually with the public key from `Updates.swift`:

```bash
echo "mother-release ssh-ed25519 AAAA…" > signers
ssh-keygen -Y verify -f signers -I mother-release -n mother-release -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify Mother-*.zip -R alexvikman/mother   # how and from what it was built
```

## Features

- **Native Metal Console & Keyboard-First UI**: Ten focused views (`1`–`0`) rendered with Metal, only redrawn when traffic changes, with live grouping, rich filtering, a menu bar monitor, **Privacy Mode**, and three themes (**Default**, **MU-TH-UR**, and **Matrix**).
- **Zero-Payload Deep Visibility**: Reads kernel socket counters twice a second without administrator rights, and pairs with an optional sandboxed Rust helper (`mother-engine`) for SNI hostnames, DNS lookups, protocol detection, TLS/QUIC ciphers & post-quantum key exchange (`ML-KEM`), JA4 fingerprints, connection direction, and Bonjour devices — never handing packet payloads to the app.
- **Health, Security & Anomaly Detection**: Surfaces unencrypted passwords, weak or failed TLS/SSH, DNS tunneling, encrypted DNS bypass (DoH/DoT), SNI mismatches, port and host scans, raw packet readers, bufferbloat/load culprits, unusual daily volumes, system protection locks (SIP, sealed system volume, extensions, custom roots), and optional tracker/phishing/malware lists.
- **Plain-Word Explanations & Backtested Rules**: Press `e` on any connection, app, port, or health finding for a fully offline explanation, or write custom rules that are immediately tested against your encrypted 30-day history.
- **Encrypted Local History**: Keeps up to 30 days of metadata in AES-GCM encrypted SQLite (`~/Library/Application Support/Mother/history.sqlite`), excluded from Time Machine, with **While You Were Away** summaries and CSV/JSON/Wireshark export.
- **Local MCP Server for AI Assistants**: Connects to Claude, Codex, Antigravity, and other stdio MCP clients with explicit per-session approval, developer-signature verification, read-only inspection tools, and guarded rule proposals.

## Views

| Key | View | Shows |
|---|---|---|
| `1` | **Overview** | Every connection, live, one by one or grouped by app, kind, domain, owner, or country, with system status and events beside it |
| `2` | **Details** | One connection, the program behind it, who signed it and what started it, who opened it, how it is encrypted, its JA4 TLS fingerprint, local proxy links, and other connections from the same app |
| `3` | **Activity** | Traffic per app, down or up, with where it goes and which processes are behind it |
| `4` | **Graphs** | Bytes received and sent, connections opened and closed, latency, and retransmissions over 1m, 10m, 1h, 1d, 7d, or 30d. Down and up have separate scales. Click or drag bars to zoom into a period, and click an app, kind, or site to isolate it |
| `5` | **Health** | Failed handshakes, losses, unencrypted traffic, scanning, DNS bypass, and interface errors. With names on: resets, DNS failures, passwords, old and failed encryption, name mismatches, undelivered traffic, web errors, unanswered VPN handshakes, data in lookups, unusual IP traffic, and address conflicts |
| `6` | **Sockets** | Open ports on this Mac, who can reach them, local programs connected to them, and programs reading raw packets from the network card. Press `enter` or `e` to explain a port |
| `7` | **Interfaces** | Wi-Fi, VPN, and other interfaces: traffic, errors, addresses, speed, monthly network usage, and nearby local devices |
| `8` | **DNS** | Which servers answer, how fast, and what names are looked up (requires names turned on) |
| `9` | **Rules** | Your own rules: what each matches, how often it triggered today, and how it matches saved history |
| `0` | **Privacy** | Which apps send telemetry, analytics, and advertising, to whom, and whether it has grown compared to the previous period |

Closed and blocked connections stay in the table for 12 seconds before moving to History (showing the latest 5,000, including from earlier launches). Unknown connections wait at the top until answered.

Colour is only used where it carries meaning: **green** for download/healthy, **blue** for upload, **amber** for what needs a look, and **red** for blocked.

### Themes

Choose a theme under **Window → Theme**, in **Settings**, or by typing `:theme matrix`. Dialogs use the standard macOS appearance.

- **Default**: Calm, neutral grey.
- **MU-TH-UR**: Phosphor green, capitals, and subtle CRT glass curvature. Copied text keeps its original case.
- **Matrix**: Animated green rain behind the interface (12 fps). Pauses automatically when hidden, in Low Power Mode, or when macOS Reduce Motion is enabled.

## Keys

| Key | Effect |
|---|---|
| `↑` `↓`, `j` `k` | Select |
| `enter`, `esc` | Open, step back |
| `b` | Block the selected connection or app, or edit its rule |
| `a` | Group, or show every connection again (`space` or `←` `→` expands/collapses a group) |
| `A` | Cycle grouping: app, kind, domain, owner, or country |
| `v` | Trace the route to the server |
| `t` | Show or hide history |
| `e` | Explain the selection in plain words (also triggered by clicking a notification or a line in *While You Were Away*) |
| `f` | Quick-create a rule to notify when an app or site is used or exceeds a threshold |
| `c`, `⌘C` | Copy selection (in Details, click any value to copy it) |
| `y` / `Y` | Allow a waiting connection once / always |
| `n` / `N` | Block a waiting connection once / always |
| `/` | Filter, e.g. `process:safari port:443 !country:us` (`tab` accepts top suggestion, `↑` `↓` cycle suggestions) |
| `s` / `r` | Next sort column / reverse sort order |
| `d` | In Activity: switch between download and upload |
| `n` | In Rules and Privacy: create a new rule |
| `enter`, `space`, `d`, `u` | In Rules: edit, toggle on/off, delete, undo |
| `i` | Toggle names vs. raw addresses |
| `w` | In Graphs, Health, and Privacy: change time window |
| `←` `→`, `↑` `↓` | In Graphs: select a time bucket or app |
| `space`, `enter` | In Health: expand a finding, show matching connections, or explain a heading |
| `x` | Clear live statistics (saved history stays intact) |
| `p` | Pause the display |
| `z`, `⇧⌘H` | Toggle [Privacy mode](#privacy-mode) |
| `:` | Command prompt: `block x`, `allow x`, `filter x`, `theme x`, `ask` (simulates an unknown connection) |
| `?` | Help |
| `⌘E` | Export connections to CSV or JSON |
| `⌘R` | Start or stop packet recording for Wireshark |
| `,`, `⌘,` | Settings (`↑` `↓` switch sections) |

When several rules match, the narrowest one wins.

## Filter

Mother suggests fields and observed values as you type; `tab` accepts the first match (so `pro` expands to `process:`). Plain words match across all fields. Side-by-side terms are combined with logical AND:

| Field | Matches |
|---|---|
| `process:` | App name (substring match) |
| `host:` | Domain or IP address (substring match) |
| `port:`, `sport:`, `dport:` | Either port, local port, or remote port |
| `src:` | Local address |
| `proto:`, `state:` | Protocol or connection state, e.g. `quic`, `reset` |
| `country:` | Country code or name, `eu` for the EU, or `unknown` |
| `to:` | `internet` or `local` |
| `encrypted:` | `yes` or `no` (neither matches connections where encryption is unknown) |
| `sent:`, `received:`, `used:` | Data volume, e.g. `>10MB` |
| `lasted:` | Duration, e.g. `>8h` |
| `day:`, `hour:` | When opened, e.g. `sat`, `22-6` |
| `path:`, `pid:` | Executable path or process ID |
| `direction:` | `in` or `out` (for TCP: who initiated the connection) |
| `kind:`, `service:` | Traffic category (`ai`, `telemetry`, …) or service name (`openai`, `datadog`, …) |
| `owner:` | Network/ASN owner (substring match) |
| `list:` | `tracker`, `phishing`, `malware`, or `harmful` (phishing + malware) when lists are enabled |
| `ja4:` | JA4 TLS client fingerprint (substring match) |
| `mismatch:` | `yes` or `no`: whether TLS SNI differs from DNS |
| `doh:` | `yes` or `no`: whether an unexpected app talks to a known encrypted DNS resolver |

Expressions can be combined:

| Expression | Meaning |
|---|---|
| `app:safari or app:chrome` | Either matches (`and` / `or` can also be written `&&` / `\|\|`) |
| `!country:us`, `not country:us` | Excludes matches |
| `kind:ai (app:code or app:cursor)` | Grouping with parentheses (without them, `and` binds tighter than `or`) |
| `country in (cn, ru)`, `country:cn,ru` | Matches any value in the list |
| `country not in (se, no)` | Matches none of the values in the list |
| `port:>1024`, `port:8000-9000` | Greater than, or inclusive range |
| `ip:10.0.0.0/8` | CIDR address range |
| `process:"microsoft teams"` | Quoted values with spaces |
| `host:/^api\./` | Regular expression |

## Ask an AI Assistant (MCP)

Mother includes a local MCP server so Claude, Codex, Antigravity, and other AI assistants can inspect your traffic and answer questions such as *"do you see any sign of a back door?"* or *"what does Dropbox talk to?"*. You configure it yourself — Mother never modifies another program's settings. Ready-to-copy commands with your app path are also available in **Settings**. Start a new session with the assistant afterwards.

### Setup

**Claude Code:**

```bash
claude mcp add --scope user mother -- /Applications/Mother.app/Contents/MacOS/Mother --mcp
```

If `mother` is already configured, run `claude mcp remove --scope user mother` first (the command in Settings handles this automatically). For **Claude Desktop**, add this under `mcpServers`:

```json
"mother": { "command": "/path/to/Mother.app/Contents/MacOS/Mother", "args": ["--mcp"] }
```

**Codex** (CLI, ChatGPT app, and editor extensions):

```bash
codex mcp add mother -- /Applications/Mother.app/Contents/MacOS/Mother --mcp
```

Or add to `~/.codex/config.toml` and restart:

```toml
[mcp_servers.mother]
command = "/path/to/Mother.app/Contents/MacOS/Mother"
args = ["--mcp"]
```

**Antigravity** (App, IDE, and CLI):

```bash
agy mcp add mother -- /Applications/Mother.app/Contents/MacOS/Mother --mcp
```

Or add under `mcpServers` in `~/.gemini/config/mcp_config.json` (accessible via **Plugins → Installed → MCP Servers**):

```json
"mother": { "command": "/path/to/Mother.app/Contents/MacOS/Mother", "args": ["--mcp"] }
```

**Other MCP clients:** Any assistant that launches a local stdio MCP server can connect if it is signed by a known developer and uses the hardened runtime. Clients that run MCP servers inside their own sandbox cannot reach a running Mother instance.

### Tools & Prompts

| Tool | Answers |
|---|---|
| `security_check` | Signs of back doors, malware, and remote access, with evidence, severity, and when a finding is harmless |
| `history` | Up to 30 days back: traffic per day and hour, traffic kinds, destinations, first-seen programs, and busiest apps |
| `network_overview` | Current state: busiest apps, countries, owners, interfaces, health, what is new, nearby devices, and per-network usage |
| `list_connections` | Open and ended connections using the same filter syntax as the app |
| `inspect_program` | One program: signature, parent process, persistence items, destinations, and regularity |
| `list_open_ports` | Listening ports, who can reach them, and programs reading raw packets |
| `dns_lookups` | Observed DNS lookups |
| `list_rules` | Your rules and how often each triggered today |
| `try_rule` | Backtests a rule against saved history |
| `propose_rule` | Suggests a rule for your approval — nothing is added unless you confirm in Mother |

Ready-made prompts (shown as slash commands such as `/mcp__mother__week` in Claude Code):

| Prompt | Purpose |
|---|---|
| `week` | Review the last 7 days: top usage, what is new, and what stands out |
| `suspicious` | Check for signs of compromise or back doors |
| `app` | Summarize everything a named app does on the network |
| `privacy` | List apps sending telemetry, analytics, and advertising, and to whom |
| `rules` | Suggest rules tailored to your Mac after testing them against history |

The MCP server queries the running Mother window (if none is open, it starts watching from the first query without names or saved history, so leave Mother open). After an in-app update, the connection seamlessly moves to the new version and asks once more for approval.

### Assistant Security Boundaries

- **Read-only with guarded suggestions:** Assistants can inspect traffic and propose rules, never edit or delete rules, trace routes, or change settings. Proposed rules prompt inside Mother with backtest counts, one at a time, and stop after three rejections in a session.
- **Explicit per-session approval:** The first query from an assistant displays its name and code signature in Mother; nothing is shared until you allow it, and consent expires when the assistant exits. Active permissions can be revoked anytime in Settings.
- **Caller verification & encrypted IPC:** Only developer-signed binaries with the hardened runtime are allowed (blocking raw Python/Node/shell scripts and code-injected processes). Traffic between Mother's processes is encrypted with Mother's key.
- **Data leaves the Mac:** Mother itself sends nothing out, but query answers go to the assistant and its provider (app names, destinations, open ports, persistence items — never packet contents, and for script interpreters only the script path). If an approval prompt appears when you did not ask about your traffic, decline it.
- **Scope of `security_check`:** Checks unsigned binaries, code-injection flags or weakened entitlements, unusual paths, shells with network activity, steady or jittered beaconing, long-lived connections (12h+), encrypted DNS bypass, TLS fingerprint anomalies and SNI mismatches, port/LAN scanning, DNS/ICMP tunneling, unusual IP protocols, harmful-site hits, inbound internet connections, and persistence items (launch items, cron, shell startup files). It is not an antivirus and cannot see activity while Mother was closed, offline malware, or kernel-level rootkits.

## How It Works

### Where the numbers come from

The kernel keeps counters for every socket: process, addresses, state, bytes, packets, latency, and retransmissions. Mother reads them twice a second through `NetworkStatistics` (as Activity Monitor and `nettop` do). Nothing is paid per packet, and connections too short to observe live are still reported with final counts.

What follows from that:

- Destinations are IP addresses until names are turned on (see below).
- Protocols are guessed from port numbers until names are turned on.
- An unanswered connection is shown as **Timed out** after three seconds and **Not connected** before that, as apps often race several addresses and drop slower ones. Refused and reset connections can only be distinguished with names on.
- macOS only shows Mother your own user's programs; macOS services and root processes require the helper.
- Loopback traffic within the Mac itself is excluded.
- Traffic through a VPN app appears twice: once for the originating app and once for the VPN.
- `NetworkStatistics` is a private Apple framework, which rules out the Mac App Store and may evolve across macOS releases.

### Names, DNS, and encryption

Because the kernel does not know hostnames, Mother reads them from packet headers via an optional privileged helper (`mother-engine`, written in Rust). On first launch, macOS asks for an administrator password to install it; if declined, Mother shows addresses and does not ask again (**Show names…** brings the prompt back). Connections already open before Mother started remain without names.

How `mother-engine` is isolated:

- Lives in `/Library/PrivilegedHelperTools` (root-writable only). `launchd` starts it on demand when Mother connects and stops it when Mother exits.
- Starts as root solely to open `/dev/bpf*`, then permanently drops privileges to `nobody` before reading a single network byte.
- Locks itself into a sandbox before reading packets: no file reads, no sockets, no subprocesses, no services — only reading BPF, querying interfaces, and writing facts to Mother. If sandboxing fails, the helper exits.
- During installation, root copies only file contents (stripping foreign permissions) and verifies the binary matches what Mother requested.
- Authenticates Mother via the kernel's code-signing fingerprint plus a random challenge; accepts only the installing copy and newer releases signed by Mother's release key. Mother receives hostnames and connection metadata, never raw packets.
- A second sandboxed instance connects to system-wide kernel socket statistics as root, then drops privileges and never reads packets, making root and macOS sockets visible.

Use **Remove…** in Settings to uninstall the helper, or remove it manually (along with the saved-history key):

```bash
sudo launchctl bootout system/local.mother.engine
sudo rm /Library/LaunchDaemons/local.mother.engine.plist /Library/PrivilegedHelperTools/local.mother.engine
sudo rm -r "/Library/Application Support/local.mother.engine"
```

A kernel BPF filter forwards only informative packets: initial handshakes, DNS, unencrypted HTTP requests/errors, TCP SYN/RST flags, local ARP/NDP mappings, and a 1-in-64 sample of open-port UDP (bulk transfers are never copied to the helper).

Protocols recognized by payload on any port: **TLS, QUIC, HTTP, SSH, MySQL, PostgreSQL, Redis, MQTT, WireGuard, and OpenVPN** (others are inferred by port). If an unencrypted password is seen, the helper reports that it occurred and how — never the password itself.

- TLS SNI comes from the client's first packet (which malicious software could spoof); otherwise the most recent DNS answer from configured resolvers (or local resolvers) is used.
- ClientHellos split across two packets on common TLS ports (`443`, `853`, `993`, `8443`) are reassembled in any order; splits of three or more fall back to DNS.
- Encrypted Client Hello (ECH) is detected for Cloudflare (`name is hidden` in Details); elsewhere the outer server name is shown.
- Local network devices are named passively from Bonjour announcements (Mother listens and never probes).
- Encrypted DNS lookups do not appear in the DNS view; macOS resolves names centrally so lookups are not tied to individual apps.

### Key exchange, direction, raw readers, and kernel locks

- **How keys are agreed on:** Details displays TLS/QUIC key exchange, highlighting post-quantum **ML-KEM** when present and marking static/non-forward-secret key exchange in amber.
- **Who opened a connection:** Details shows whether this Mac or the remote side initiated a TCP connection, and `←` marks inbound connections in the table (read from initial packets with names on, or inferred from listening ports otherwise). UDP is connectionless and unmarked.
- **Programs that need no connection:** Once a second, Mother lists processes with direct BPF access to the network card (such as Wireshark, `tcpdump`, `nmap`, VPNs, VMs, or potential back doors) under **Sockets**, along with unusual ICMP payloads and raw non-TCP/UDP IP protocols when the helper is active.
- **System protection locks:** Because kernel-level malware could hide from user-space monitors, Health monitors macOS's own locks under **Protection** (and reports them to `security_check`): System Integrity Protection (SIP), sealed system volume, startup security, kernel boot args, third-party kernel/system extensions, custom trusted root certificates, macOS Firewall, and `/etc/hosts` overrides.

### Countries, owners, and traffic kinds

`scripts/update-addresses.sh` downloads two public-domain databases from [ip-location-db](https://github.com/sapics/ip-location-db) (`server-country`, ~7 MB, and `origin-asn`, ~11 MB), verifies their checksums, and bundles them locally — lookups never leave your Mac. Anycast addresses whose latency beats the speed of light for their registered country are flagged with a question mark (e.g. `US?`).

### What traffic is for

The **Kind** column classifies destinations into 24 categories (*telemetry, analytics, advertising, AI, development, communication, social media, music and video, games, file storage, work, sign-in, security, remote access, updates, system services, network services, content delivery, cloud hosting, finance, shopping, news, search, smart home*), with service attribution in Details (e.g. *Datadog, telemetry*). Group by kind or filter with `kind:telemetry` or `service:datadog`.

All lookups happen offline using two bundled files:

- `Resources/services.txt` — hand-curated Mac services (contributions welcome).
- `Resources/kinds.txt` — ~12,000 domains built from [domain-list-community](https://github.com/v2fly/domain-list-community) (MIT) via `scripts/update-kinds.sh`.

Kind classification describes what a service is typically used for, not the contents or safety of a specific connection.

### Trackers and harmful sites

Mother can optionally flag domains against public lists (all off by default; enable in **Settings**, requires names on):

| List | Contents | Source | Refresh |
|---|---|---|---|
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | Trackers and advertising | GitHub (MIT) | Every 3 days |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Credential-harvesting sites | GitHub (MIT) | Every 3 days |
| [URLhaus](https://urlhaus.abuse.ch) | Malware distribution sites | abuse.ch (free Auth-Key) | Every 6 hours |
| [ThreatFox](https://threatfox.abuse.ch) | Malware C2 and distribution | abuse.ch (free Auth-Key) | Every 6 hours |

Lookups run locally and are never sent anywhere; list updates never fetch over a phone hotspot. For URLhaus and ThreatFox, obtain a free non-commercial Auth-Key at [auth.abuse.ch](https://auth.abuse.ch/) (see [terms](https://abuse.ch/terms-of-use/)). The key is stored encrypted with history until you click **Remove Key**. Tracker lists match subdomains; harmful lists match exact hosts and exclude shared hosting platforms such as Google Sites.

### What is new

Mother notifies you (and logs under **What is new** in Health) when:

- **A program uses the network for the first time** (or hasn't within the history window; updated/moved apps from the same signer are not flagged).
- **A program's code signature changes or disappears** (double-checked 30 seconds apart to ignore in-progress updates).
- **A program opens a listening TCP port** reachable on the network.
- **A program opens direct BPF access** to the network card.
- **macOS protection weakens** (e.g., SIP disabled or third-party kernel extension loaded).
- **A new Bonjour device** appears on a local network (requires helper; capped at 5/day on busy networks).
- **DNS servers or proxy settings change** (including turning on a VPN).
- **A harmful site is contacted** (when lists are enabled).
- **Suspicious network or process activity occurs** (port/host scans, unusual ICMP/raw IP, TLS/DNS mismatch, code-injection env vars, or unfamiliar TLS fingerprints).
- **A network nears or reaches its monthly limit**, **an app sends/receives unusually large volumes**, **an app causes bufferbloat/load**, or **one of your own rules matches**.

Mother learns quietly first — one day for apps, ports, TLS fingerprints, packet readers, and new networks; one hour for DNS, proxies, and protection — so initial setup does not flood you with alerts. Every notification type can be toggled individually in Settings.

### In plain words, rules, load, and local network

- **Plain-word explanations (`e`):** Explains the app (including Apple-signed macOS daemons like `rapportd` and `apsd`), remote service, encryption, anomalies, and next steps — 100% deterministic, offline, and without AI.
- **Your own rules (`n` / `f`):** Build alert (or simulated block) rules with the visual editor or [filter](#filter) syntax, immediately backtested against saved history:

  | Example rule | Watches for |
  |---|---|
  | `to:internet country in (cn, ru)` | Traffic to China or Russia |
  | `to:internet country not in (eu, gb, no, us, unknown)` | Traffic outside expected regions |
  | `kind:ai !(app:claude or app:chatgpt)` | Other apps talking to AI services |
  | `app:dropbox hour:0-6 sent:>10MB` | Large overnight Dropbox uploads |
  | `encrypted:no to:internet !port:80` | Unencrypted internet traffic outside plain HTTP |

- **Unusual amounts:** Alerts when an app transfers 10× its normal daily volume, 2× its previous daily maximum, and at least 100 MB sent or 2 GB received (over a 28-day baseline, excluding LAN traffic).
- **When one app slows down the rest:** Detects bufferbloat passively from kernel RTT counters when at least three other destinations slow down by ≥100 ms while one app sends ≥100 KB/s or receives ≥500 KB/s (shown in Health after 10 s, notified after 30 s).
- **Devices nearby & network usage:** **Interfaces** lists passively discovered LAN devices with Bonjour names and [IEEE OUI](https://standards-oui.ieee.org) chip/device makers (`Resources/makers.txt`, updated via `scripts/update-makers.sh`), plus per-network monthly usage tracking with optional 80% / 100% quota alerts.
- **Privacy & While you were away:** **Privacy** tracks telemetry/analytics/ad trends per app. After the screen is locked or off for ≥10 minutes, Mother displays a summary banner of everything that happened while you were away (reopen anytime via **Window → While You Were Away**).
- **Route tracing (`v`):** Sends up to 60 probe packets on demand to show hops, owners, countries, and per-hop latency (never runs automatically, never on LAN addresses, unavailable to AI assistants).

### What Health looks for

- **Passwords** sent in plaintext over HTTP, FTP, mail, Redis, MQTT, or PostgreSQL.
- **Old encryption**: TLS < 1.2, broken ciphers (RC4, 3DES), outdated/Terrapin-vulnerable SSH algorithms, compressed TLS, or protocol downgrades.
- **Failed encryption**: Handshake failures and untrusted certificates.
- **Undelivered traffic**: ICMP unreachable, firewall refusals, and closed ports.
- **Flow quality & Under load**: Stalled/full receivers and apps saturating your link (works without names).
- **Web errors**: Plaintext HTTP error responses.
- **VPN handshakes**: Unanswered WireGuard and OpenVPN handshakes.
- **Unknown names & Data in lookups**: NXDOMAIN bursts (≥20/min) and long high-entropy subdomain bursts (≥40/hr) indicative of DGA or DNS tunneling.
- **Known names, What is new, Protection, & Local network**: Blocklist hits, newly observed items, macOS security lock regressions, and IPv4 ARP address conflicts.

## Privacy mode

Press `z` or choose **Window → Privacy Mode** (`⇧⌘H`) when sharing your screen. Apps, domains, addresses, owners, networks, and devices are replaced with consistent placeholders (`App 3`, `site-7.example`) across the window, menu bar, and notifications until Mother quits. Categories, countries, ports, PIDs, timestamps, and byte counts remain visible; saved history, permitted assistants, and packet recordings continue using real names.

## Export

- **File → Export Connections… (`⌘E`):** Exports the currently visible connection list (respecting active filters and history mode) as **CSV** or **JSON** (using placeholder names when Privacy Mode is on).
- **File → Record Packets for Wireshark… (`⌘R`):** Captures full packets via system `tcpdump` (prompts for an administrator password every time; stops automatically at 10 minutes, 2 GB, or quit, and deletes unsaved captures). Captured files contain full payloads, including plaintext traffic.

## History

Mother retains metadata for **30 days** (or **7 days** in Settings) in `~/Library/Application Support/Mother/history.sqlite` (capped at 1 GB, flushed every 30 s, open sockets checkpointed every 5 min and on quit):

- **Encrypted at rest:** App names, domains, IP addresses, DNS lookups, networks, and devices are encrypted with **AES-GCM**; packet payloads are never stored.
- **Key storage:** With the helper, the key is stored root-only and released exclusively to Mother (tampering with the file is detected). Without the helper, the key is stored in your Keychain (ad-hoc local builds prompt once per build — choose **Always Allow**).
- **Isolation:** Hardened runtime prevents code injection; the database is user-private and excluded from Time Machine. History can be inspected, disabled, or erased together with its key in **Settings**.
- **Menu bar & background watching:** Enable **Open Mother at login** and **Keep watching when the window is closed** in Settings to keep history continuous; the menu bar icon shows live rates, busiest apps, and brings the window back.

## Security

See [`SECURITY.md`](SECURITY.md) for the full threat model, security boundaries, and how to report vulnerabilities.

- **Sandboxed Packet Engine:** `mother-engine` drops root immediately after opening BPF and confines itself in a macOS sandbox with no filesystem, network, or process access.
- **Signed Releases & Supply Chain:** CI enforces `cargo clippy`, `shellcheck`, secret scanning, pinned action SHAs, Ed25519-signed `SHA256SUMS.sig` & `FINGERPRINT.sig`, and GitHub SLSA build provenance attestations.
- **Scope:** Local encryption and sandboxing protect against passive inspection and unprivileged apps, not against malware with root access, kernel compromises, or control of your screen and keyboard.

## Development

### Prerequisites

- **macOS 15** (Apple silicon)
- **Swift 6** Command Line Tools and **Rust** (full Xcode is not required yet, but will be for the network filter)

### Build & Run Locally

```bash
scripts/update-addresses.sh                     # once, to bundle country and ASN databases
scripts/bundle.sh && open build/Mother.app      # build and launch Mother.app
open -n build/Mother.app --args --demo          # launch with simulated traffic
```

### Test & Measure

```bash
scripts/test.sh                                 # core logic and Rust packet engine tests
build/Mother.app/Contents/MacOS/Mother --stats  # log fps, GPU, CPU, and memory every second
.build/release/Mother --snapshot out.png --size 1512x945 --seconds 70 --keys "n /safari enter b"
```

The app icon is drawn by `swift scripts/icon.swift Resources/AppIcon.icns`, with matching vector sources in `Resources/AppIcon.svg` and `Resources/MenuBarIcon.svg`.

`--snapshot` renders headlessly and prints layout/draw timings. Useful flags: `--settings` (render Settings with sample data, navigate with `--keys down`), `--scale 1` (non-Retina), `--live` (real traffic), `--news file` (feed helper lines without installing the helper), `--keys` (space-separated keys or text), and `--no-focus` (float window without stealing focus while measuring).

### Architecture

- `Sources/MotherCore` — Connections, filters, rules, commands, and the traffic simulator. Zero UI or OS dependencies.
- `Sources/MotherCapture` — Kernel statistics reader, packet engine bridge, encrypted history archive, export/recording, program inspector, MCP server, interface/route readers, and list/update fetchers.
- `Engine` — `mother-engine`, the sandboxed Rust packet helper. Bump `VERSION` in `Engine/src/main.rs` and `Helper.swift` whenever an installed helper must be replaced.
- `Sources/Mother` — Native app: `Monitor` (state), `Views*` (tab layouts on `Canvas`), `Renderer` (Metal), `Settings`, `MenuBar`, `Updater`, `ListKeeper`, `Notifier`, and `ConsoleView`.

The window only redraws when state changes (twice a second on live traffic, never while hidden). Simulated and live traffic flow through the same `FlowEvent` pipeline, as the network filter will.

### Release

`VERSION` stores the release version and `docs/releases/vX.Y.Z.md` holds curated release notes. `scripts/release-key.sh` is run once by the owner to generate the Ed25519 key pair (private half in GitHub, public half in `Updates.swift`). For each release:

1. Write `docs/releases/v0.2.0.md`:
   - Start with a one-sentence lead summary (no top-level `#` heading).
   - Group changes under thematic `##` sections (`## New features`, `## Security & supply chain`, `## Performance`, `## Bug fixes`) with `- **Short title.** Concise description.` bullets.
   - Add a `---` divider followed by `## Install` and `## Verify the release` (the in-app updater displays everything above `---`; GitHub Releases displays the full file).
2. Bump `VERSION` and commit it together with `docs/releases/v0.2.0.md`, then tag and push:

```bash
echo 0.2.0 > VERSION && git add VERSION docs/releases/v0.2.0.md && git commit -m "Release 0.2.0" && git push
git tag v0.2.0 && git push origin v0.2.0
```

GitHub tests, audits, and builds Mother, then waits for manual approval before signing and publishing. If `docs/releases/vX.Y.Z.md` is missing, the release workflow falls back to commit messages since the previous tag.

## License

Mother is licensed under the [MIT License](LICENSE).
