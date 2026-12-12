# Mother

A visual network monitor and firewall for macOS.

**Status: it watches, but does not block yet.** Mother shows the real traffic of every app on this Mac, without administrator rights. With them, it also shows domain names, DNS and encryption. Rules and questions about unknown connections only work on simulated traffic so far: start with `--demo` to try them. The history is saved for 30 days, encrypted. Rules are not saved between launches.

## Run

```bash
scripts/update-countries.sh                     # once, to show countries
scripts/bundle.sh && open build/Mother.app
open -n build/Mother.app --args --demo          # simulated traffic
```

Needs macOS 15, the Swift 6 command line tools and Rust. Full Xcode is not needed yet, but will be for the network filter.

## Where the numbers come from

The kernel keeps counters for every socket: process, addresses, state, bytes, packets, latency and what had to be sent again. Mother reads them twice a second through `NetworkStatistics`, as Activity Monitor and `nettop` do. Nothing is paid per packet, and connections too short to be read in between are still reported with their final numbers.

What follows from that:

- Destinations are addresses until names are turned on, see below.
- Protocols are guessed from the port until names are turned on.
- A connection that was never answered is "Timed out" after three seconds and "Not connected" before that, as apps often try several addresses and drop the slower ones. Refused and reset connections can only be told apart with names turned on.
- Traffic within the Mac itself is left out.
- Traffic through a VPN app shows up twice: once for the app that sends it and once for the VPN.
- `NetworkStatistics` is a private framework. It may change with macOS, and rules out the App Store.

### Names, DNS and encryption

The kernel does not know names, so they are read from the packets themselves, which takes administrator rights. The first time Mother starts, macOS asks for an administrator's password to install a helper. From then on names are there from the start. If you say no, Mother shows addresses instead and does not ask again. **Show names…** brings the question back. Connections that were open before Mother started stay without names.

The helper is `mother-engine`, written in Rust:

- It lies in `/Library/PrivilegedHelperTools`, where only an administrator can change it. `launchd` starts it when Mother connects, and it ends when Mother does. Nothing runs in between.
- It starts as root, opens the network for reading (`/dev/bpf*`), and becomes the user `nobody` for good before it reads anything that strangers have sent.
- Only the user who installed it can connect. Mother gets names and facts about connections, never the packets.

**Remove…** in Settings takes it away, which also needs the password. A Mother that needs a newer helper asks for the password when it starts. To remove the helper by hand:

```bash
sudo launchctl bootout system/local.mother.engine
sudo rm /Library/LaunchDaemons/local.mother.engine.plist /Library/PrivilegedHelperTools/local.mother.engine
```

Two things to know. Any program you run can connect to the helper and see which names your apps ask for, as it cannot tell Mother from others without a Developer ID signature. And the helper is copied from `Mother.app` when it is installed, so install it only from a copy you trust.

A filter in the kernel lets through only what can tell something: the first packets of TLS, QUIC and HTTP connections, DNS, resets and a sample of other UDP. The rest, such as a large download, is never copied to Mother.

- The name an app asks for in its first packet is certain. Without one, the latest DNS answer for the address is used, which is a good guess.
- Apps that hide the name (Encrypted Client Hello) show the name of the outer server.
- Some apps, such as a VPN, send from a UDP port that is open to anyone, and the kernel does not know to whom. With names on, about one in 64 of those packets is read to find out.
- Encrypted DNS is not seen in the DNS view. macOS looks up names on behalf of apps, so lookups are not tied to an app.

### Countries

`scripts/update-countries.sh` fetches a database of which country each address is registered in (`server-country` from [ip-location-db](https://github.com/sapics/ip-location-db), public domain, about 7 MB) and checks it against its checksum. `scripts/bundle.sh` puts it in the app. Lookups are made on this Mac and nothing is sent anywhere. Run the script again now and then to update it. Without the file, Mother works but shows no countries.

Large services use addresses registered in one country all over the world. When an answer comes sooner than light could make the trip, the country gets a question mark, such as `US?`. Where you are is taken from the time zone of the Mac. Without a question mark, the country can still be wrong, above all for UDP, which has no latency to go by, and for countries nearby.

## History

Mother saves what it sees for 30 days, or 7 if you choose so in Settings, in `~/Library/Application Support/Mother/history.sqlite`: which app connected where and when, how much was sent, and DNS lookups. Never the contents. An ordinary month takes a few hundred MB, and the oldest is thrown away early if the file grows beyond 1 GB. Saving happens in the background twice a minute. What was open is saved every fifth minute and when Mother quits, so a crash loses a few minutes at most.

A list of where someone has been should not lie around for anyone to read:

- Names of apps, sites, addresses and DNS lookups are encrypted (AES-GCM). A program that reads the file sees times, amounts, ports and process numbers, but not whose they are.
- The key is in your keychain. macOS gives it to Mother, told by its signature, and asks you about every other program.
- Mother is signed with the hardened runtime, so that other programs cannot put their code into it to get at the key.
- The file belongs to your user only, is left out of Time Machine and never leaves the Mac. Without its key it cannot be read by anyone.

**macOS asks about the key once for every new build**, as a build without a Developer ID has a new signature each time. Choose **Always Allow**. With a no, Mother works as usual but saves nothing.

**Settings** shows how much there is and who may read it, and erases all of it together with the key. **Saved…**, next to History, leads there. You can also turn saving off.

Nothing is saved while Mother is not running. Turn on **Open Mother at login** and **Keep watching when the window is closed** to miss as little as possible.

The icon in the menu bar shows how much goes in and out and which apps are busiest, and brings the window back. Turn it off in Settings.

This keeps out programs that go through your files. It does not stop malware that is made to attack Mother itself, has administrator rights, or can control your screen and keyboard.

## Ask Claude about the traffic

Mother has an MCP server, so that Claude and other AI assistants can look at the traffic and answer questions such as "do you see any sign of a back door?" or "what does Dropbox talk to?". You add it yourself if you want it: Mother never changes the settings of Claude or any other program. For Claude Code:

```bash
claude mcp add --scope user mother -- "$PWD/build/Mother.app/Contents/MacOS/Mother" --mcp
```

For Claude Desktop, add this under `mcpServers` in its configuration file, with the full path:

```json
"mother": { "command": "/path/to/Mother.app/Contents/MacOS/Mother", "args": ["--mcp"] }
```

| Tool | Answers |
|---|---|
| `security_check` | Signs of back doors, malware and remote access, with evidence, how serious each is and when it is harmless |
| `history` | A period up to 30 days back: traffic per day, programs seen for the first time, and the busiest |
| `network_overview` | What is going on: busiest apps, countries, interfaces and health |
| `list_connections` | Connections, open and ended, with the same filter as in the app |
| `inspect_program` | One program: signature, what started it, whether it starts by itself, where it connects and how regularly |
| `list_open_ports` | Who can be reached, by whom |
| `dns_lookups` | Names that have been looked up |

The server asks the Mother that is open. If none is open, it watches by itself from the first question. Nothing is saved while Mother is closed, so leave it open. The tools can only read. They cannot block, change or start anything.

**Mother asks before anyone reads what is saved.** The first time a program wants the history, a question with its name and who signed it comes up in Mother's window. Until you allow it, answers only hold what has happened since Mother started. Your answer is remembered, encrypted like the rest, so that no program can say yes to itself. Change it in Settings. Only programs with a developer's signature and the hardened runtime can be let in. Scripts run by Python, Node or a shell never are, as anyone can change them. Questions and answers about what is saved are encrypted with the same key on their way between Mother's own processes, and a program that turns into another after it has asked is refused. Once you have allowed an assistant, whatever can make that assistant ask can also read the answer.

**What you ask about leaves the Mac.** Mother itself sends nothing, but the answers go to the assistant, and so to the company behind it: names of apps, where they connect, open ports and what starts by itself. Contents of traffic are never included, and of command lines only which file a script interpreter runs, as the rest can hold passwords.

The check looks for things that back doors tend to have in common: programs that nobody vouches for, odd folders, shells with connections of their own, calls home at steady intervals, visitors from the internet, and what starts by itself, above all with rights it should not have. It is not an antivirus program. It does not see what happened while Mother was closed, what does not use the network, or malware that controls the kernel. A check without signs does not prove that the Mac is clean.

## Views

| Key | View | Shows |
|---|---|---|
| `1` | Overview | Every connection, live, with system status and events beside it |
| `2` | Details | One connection, and the others from the same app |
| `3` | Activity | Traffic per app, down or up, with where it goes and which processes are behind it |
| `4` | Graphs | Traffic, connections, latency and losses over a minute, ten minutes or an hour |
| `5` | Health | Failed handshakes, losses, unencrypted traffic and interface errors. With names on, also resets, DNS failures and old encryption |
| `6` | Sockets | Ports that programs on this Mac have open, and who can reach them |
| `7` | Interfaces | Wi-Fi, VPN and the rest: traffic, errors, addresses and speed |
| `8` | DNS | Who answers, how fast, and what is asked for. Needs names turned on |
| `9` | Rules | What is blocked and allowed |

Closed and blocked connections stay in the table for 12 seconds. After that they are found under History, which shows the latest 5,000, also from before Mother was started. Unknown connections wait at the top until you answer.

Colour is only used where it means something: green for download, blue for upload, amber for what needs a look, red for blocked.

## Keys

| Key | Effect |
|---|---|
| `↑` `↓`, `j` `k` | Select |
| `enter`, `esc` | Open, step back |
| `b` | Block the selected connection or app, or change its rule |
| `a` | Group by app. `space` or `←` `→` opens and closes an app |
| `t` | Show or hide the history |
| `c`, `⌘C` | Copy what is selected. In Details, click a value to copy it |
| `y` / `Y` | Allow a waiting connection once / always |
| `n` / `N` | Block a waiting connection once / always |
| `/` | Filter, for example `process:safari port:443 !country:us` |
| `s` / `r` | Next sort column / reverse |
| `d` | In Activity: switch between down and up |
| `space`, `d` | In Rules: switch between block and allow, delete |
| `i` | Names or addresses |
| `w` | In Graphs and Health: how far back to look |
| `space`, `enter` | In Health: show all of a finding, show its connections |
| `x` | Clear the statistics. What is saved stays |
| `p` | Pause the display |
| `:` | Command: `block x`, `allow x`, `filter x`, `ask` (simulates an unknown connection) |
| `?` | Help |
| `⌘,` | Settings |

When several rules match, the narrowest one wins.

## Filter

Words are searched for everywhere. These fields narrow it down, and every term has to match:

| Field | Matches |
|---|---|
| `process:` | App name, part of it is enough |
| `host:` | Domain or address, part of it is enough |
| `port:`, `sport:`, `dport:` | Either port, local port, remote port |
| `src:` | Local address |
| `proto:`, `state:` | For example `quic`, `reset` |
| `country:`, `pid:` | Country code, process id |

`!` in front leaves out what matches, quotes hold values with spaces (`process:"microsoft teams"`) and slashes hold a regular expression (`host:/^api\./`).

## Development

```bash
scripts/test.sh                                 # core logic and packet engine
build/Mother.app/Contents/MacOS/Mother --stats  # fps, GPU, CPU and memory every second
.build/release/Mother --snapshot out.png --size 1512x945 --seconds 70 --keys "n /safari enter b"
```

The icon is drawn by `swift scripts/icon.swift Resources/AppIcon.icns`. Add `--settings` to `--snapshot` for a picture of the settings with made-up contents, `--live` for real traffic instead of simulated, and `--news file` with lines as from `mother-engine` to try names without the helper. `--snapshot` renders without a window and prints how long layout and drawing take. `--keys` takes named keys or text to type, separated by spaces. Add `--no-focus` when measuring: the window stays on top, as a covered window draws nothing, but the keyboard is left where it is.

- `Sources/MotherCore`: connections, filters, rules, commands and the traffic simulator. No UI or system dependencies.
- `Sources/MotherCapture`: reads real traffic from the kernel, talks to the packet engine, saves the history, inspects programs and answers MCP questions.
- `Engine`: `mother-engine`, the helper that reads packets. Raise `VERSION` there and in `Helper.swift` when an installed one has to be replaced, also for security fixes.
- `Sources/Mother`: the app. `Monitor` holds all state, `Views` lays out the tabs on a `Canvas`, `Renderer` draws it with Metal, `Settings` is the settings window, `MenuBar` the icon in the menu bar, `ConsoleView` is the window's view.

The window is only redrawn when something changed, twice a second with real traffic, and not at all while it is hidden.

Simulated and real traffic arrive as the same `FlowEvent`s. The network filter will do the same.

## License

[MIT](LICENSE)
