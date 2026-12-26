<img src="Resources/AppIcon.svg" width="88" height="88" alt="Mother">

# Mother

A visual network monitor and firewall for macOS.

**Status: it watches, but does not block yet.** Mother shows the real traffic of every app on this Mac, without administrator rights. With them, it also shows domain names, DNS and encryption. Rules and questions about unknown connections only work on simulated traffic so far: start with `--demo` to try them. The history is saved for 30 days, encrypted. Rules are not saved between launches.

## Install

Needs macOS 15 and Apple silicon.

1. Download `Mother-<version>.zip` from the [latest release](https://github.com/alexvikman/mother/releases/latest) and open it.
2. Move Mother to the Applications folder, and open it there.
3. macOS says that it cannot check Mother, as it is not signed with a Developer ID. Go to System Settings, Privacy & Security, and choose **Open Anyway**.

### Updates

Mother asks GitHub for newer versions when it starts and once a day. It sends nothing about you or the Mac, not even which version or language you have, but GitHub sees your IP address as with any download. Turn it off in Settings, or switch **Release channel** between **Stable** (reviewed releases) and **Nightly** (rolling builds from `main`, signed with a separate nightly key). **Check for Updates…** in the Mother menu asks at once.

Nothing is installed until you say so. Mother then downloads the new version, checks it, takes its place and opens again. The helper lets it in, as its fingerprint is signed with the same key (`FINGERPRINT.sig`). Without the helper, macOS asks if the new version may use the key to the history: choose Always Allow.

Only releases signed with Mother's own key are offered. Each lists the checksums of its files in `SHA256SUMS`, with a signature in `SHA256SUMS.sig` that is checked against the public key in `Updates.swift`. The private key is a secret on GitHub, where each use needs the owner's approval. Mother checks this itself when it updates, but nothing has checked the copy that you download first. To do it by hand, with the public key from `Updates.swift`:

```bash
echo "mother-release ssh-ed25519 AAAA…" > signers
ssh-keygen -Y verify -f signers -I mother-release -n mother-release -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify Mother-*.zip -R alexvikman/mother   # how and from what it was built
```

[SECURITY.md](SECURITY.md) tells what Mother protects against and how to report a problem.

## Build

```bash
scripts/update-addresses.sh                     # once, to show countries and owners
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
- macOS only shows Mother what your own programs do. What macOS itself does, and programs that run with all rights, can only be seen with the helper, see below.
- Traffic within the Mac itself is left out.
- Traffic through a VPN app shows up twice: once for the app that sends it and once for the VPN.
- `NetworkStatistics` is a private framework. It may change with macOS, and rules out the App Store.

### Names, DNS and encryption

The kernel does not know names, so they are read from the packets themselves, which takes administrator rights. The first time Mother starts, macOS asks for an administrator's password to install a helper. From then on names are there from the start. If you say no, Mother shows addresses instead and does not ask again. **Show names…** brings the question back. Connections that were open before Mother started stay without names.

The helper is `mother-engine`, written in Rust:

- It lies in `/Library/PrivilegedHelperTools`, where only an administrator can change it. `launchd` starts it when Mother connects, and it ends when Mother does. Nothing runs in between.
- It starts as root, opens the network for reading (`/dev/bpf*`), and becomes the user `nobody` for good before it reads anything that strangers have sent.
- By then it has also shut itself in a sandbox. Someone who takes it over with a packet can read no files, open no connections, start no programs and reach no services. All that is allowed is to read the network, ask which interfaces there are and write to Mother. If the sandbox does not work, the helper stops.
- When it is installed, root copies only what is in the file, not the rights that someone may have put on it, and checks that it is the one that Mother asked for, in case another program changes it while you type the password.
- It only talks to the Mother that installed it, and to newer releases signed with Mother's key. Mother gets names and facts about connections, never the packets.
- A second process of the same helper tells which sockets there are on the whole Mac, also those of macOS itself, of programs that run as root and of other users. The kernel decides who may know when someone connects to its statistics, so the process starts as root, connects, and then gives up its rights and shuts itself in like the first. It never reads a packet. Without it, a program that runs as root can have a port open that Mother does not show.

**Remove…** in Settings takes it away, which also needs the password. A Mother that needs a newer helper asks for the password when it starts, and so does one that you have built yourself, as the helper does not know it. To remove the helper by hand, and with it the key to the saved history:

```bash
sudo launchctl bootout system/local.mother.engine
sudo rm /Library/LaunchDaemons/local.mother.engine.plist /Library/PrivilegedHelperTools/local.mother.engine
sudo rm -r "/Library/Application Support/local.mother.engine"
```

How it knows Mother: the kernel has a fingerprint of every signed program that runs, and the helper asks it who is at the other end. The fingerprint of the Mother you gave the password in is kept where only root can write. A program could connect and then turn into Mother, so the helper also sends a random number, and the kernel has to say that it was Mother that sent it back.

The helper is copied from `Mother.app` when it is installed, and lets that copy of Mother in. So only give the password to a copy you trust, and be wary if Mother asks for it when you have not installed or updated anything.

A filter in the kernel lets through only what can tell something: the first packets of connections, DNS, web requests and errors sent without encryption, who opened a connection, resets, which device has which address on the local network, and a sample of other UDP. The rest, such as a large download, is never copied to the helper.

Protocols are recognised by what is said, on any port: TLS, QUIC, HTTP, SSH, MySQL, PostgreSQL, Redis, MQTT, WireGuard and OpenVPN. Others are guessed from the port. If a password is sent without encryption, the helper says that it happened and how, never which password.

- The name an app asks for in its first packet is what it says that it wants, which a program that means harm can make up. Without one, the latest DNS answer for the address is used, which is a good guess. Only answers from the servers that the Mac is set to ask count, unless one of them is a program on the Mac itself.
- The first packet can come split in two, in any order. Mother puts it together on the ports where encryption is common, such as 443, 853, 993 and 8443. Split in three or more, the name can be lost, as the filter in the kernel does not let the middle through. Then the DNS answer is used.
- Apps can hide the name with Encrypted Client Hello. Mother can tell when it goes through Cloudflare, and then says in Details that the name is hidden. Elsewhere it shows the name of the outer server, as hiding a name is made to look like not hiding one.
- Some apps, such as a VPN, send from a UDP port that is open to anyone, and the kernel does not know to whom. With names on, about one in 64 of those packets is read to find out.
- Devices on the local network, such as printers, are called what they call themselves over Bonjour. Mother only listens and never asks, so it can take a while before a name is known.
- Who made a device is told by the address of its network card, see below.
- Encrypted DNS is not seen in the DNS view. macOS looks up names on behalf of apps, so lookups are not tied to an app.

### How keys are agreed on

Details also tells how the two ends agreed on the keys, read from the first packets of TLS and QUIC. Newer apps and servers use ML-KEM, which is made to withstand quantum computers. Without it, what someone records today may be possible to read the day there are such computers. That is still the case for a large part of the web, so Health says nothing about it. Amber marks the older way, where the server uses the same key every time and whoever gets it can read all that has been recorded.

### Who opened a connection

Details tells whether this Mac or the other side opened a TCP connection, and `←` in the table marks those that the other side opened. With names on, it is read from the first packets. Otherwise, and for connections that were open before Mother started, it is worked out from which ports are open on this Mac, which is right except for a few programs that use the same port both ways. Once a connection is marked as opened by the other side it stays so, as a false alarm is better than a visitor that slips by. UDP has no beginning, so nothing is said about it.

### Programs that need no connection

A program with administrator rights can read all that passes the network card, and send packets of its own making, without a port or a connection. Wireshark, `tcpdump` and `nmap` do that, as do some VPNs and virtual machines, and a back door can wait for orders like that. macOS keeps a list of those that have the card open, which Mother reads once a second, with or without the helper. Sockets shows who they are, which interfaces they listen to and how many packets they have sent. Mother's own helper is among them.

What cannot be seen is where such packets go and programs that were done in less than a second. Unusual ICMP (ping) payloads and raw IP protocols outside TCP and UDP are reported when the helper is reading packets.

### If the kernel itself has been taken over

Mother gets all it knows from the kernel. Someone who controls that can hide from every program on the Mac, so only something outside it, such as the router, could tell. What Mother can do is to look at the locks: System Integrity Protection, the seal on the system disk, startup security, the settings the kernel was started with, loaded kernel and system extensions from others than Apple, custom trusted root certificates, macOS' firewall and overrides in `/etc/hosts`. Health shows them under **Protection**, and the security check tells assistants.

### Countries and owners

`scripts/update-addresses.sh` fetches two databases from [ip-location-db](https://github.com/sapics/ip-location-db), both in the public domain, and checks them against their checksums, which come from the same project and so reveal damage, not someone who has taken it over: which country each address is registered in (`server-country`, about 7 MB) and who runs its network (`origin-asn`, about 11 MB). `scripts/bundle.sh` puts them in the app. Lookups are made on this Mac and nothing is sent anywhere. Run the script again now and then to update them. Without the files, Mother works but shows no countries or owners.

The owner, such as Cloudflare, Inc., is shown beside addresses that have no name. Anyone can rent a server from the large ones, so it tells where something is, not who is behind it.

Large services use addresses registered in one country all over the world. When an answer comes sooner than light could make the trip, the country gets a question mark, such as `US?`. Where you are is taken from the time zone of the Mac. Without a question mark, the country can still be wrong, above all for UDP, which has no latency to go by, and for countries nearby.

### What traffic is for

The column **Kind** says what a destination is mostly used for: telemetry, analytics, advertising, AI, development, communication, social media, music and video, games, file storage, work, sign-in, security, remote access, updates, system services, network services, content delivery, cloud hosting, finance, shopping, news, search or smart home. Details also says whose service it is, such as *Datadog, telemetry*. Group by it, or filter with `kind:telemetry` or `service:datadog`.

It goes by the name, and all of it is looked up on this Mac in two files that come with the app:

- `Resources/services.txt` is written by hand, and names the services that Mac apps often talk to. Add those you miss, and send them in.
- `Resources/kinds.txt` has around 12,000 domains from [domain-list-community](https://github.com/v2fly/domain-list-community), with the MIT licence. `scripts/update-kinds.sh` makes it anew. Look through what has changed before you commit it.

A name such as `telemetry.example.com` tells what it is for whoever it belongs to. Without a name, the owner of the network can be enough, as for Netflix, but for most addresses at Amazon or Cloudflare it only says where the server is. It is a guess about the service, not about what is in the connection, and says nothing about whether it is safe.

### Trackers and harmful sites

Mother can mark names that are on public lists. Choose which to use in Settings. All are off until you turn them on.

| List | What is on it | From | Fetched |
| --- | --- | --- | --- |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | Trackers and advertising | GitHub, MIT licence | Every third day |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Sites that trick people out of passwords | GitHub, MIT licence | Every third day |
| [URLhaus](https://urlhaus.abuse.ch) | Sites that spread malware | abuse.ch, with your own key | Every sixth hour |
| [ThreatFox](https://threatfox.abuse.ch) | Servers that spread or control malware | abuse.ch, with your own key | Every sixth hour |

What the Mac contacts is looked up in the lists here and never sent to anyone. Those who have the lists see your IP address, and abuse.ch also whose key it is. Nothing is fetched over a phone's hotspot.

For the last two, get a free Auth-Key at [auth.abuse.ch](https://auth.abuse.ch/) and paste it in Settings. It is free for other than commercial use, and companies may have to pay: see [their terms](https://abuse.ch/terms-of-use/). The key is saved encrypted with the history and is only sent to abuse.ch. It stays when you erase the history, until you choose **Remove Key**.

- Only names are on the lists, so this needs names turned on.
- For trackers, everything under a listed name counts. For harmful sites, only the name itself does, and well-known sites where anyone can put a page are left out, such as Google Sites.
- Lists are sometimes wrong. A mark is a reason to look, not a verdict, and a site without a mark can still be harmful.

### What is new

Mother tells you, with a notification and under **What is new** in Health, when:

- **A program uses the network for the first time**, or has not used it for as long as history is kept. An app that has been updated or moved is not new if its maker is the same. Parts of macOS are left out, except shells and the like.
- **A program is signed by someone else than before**, or is no longer signed. An update from the same maker says nothing, and neither does a program that was never signed by a known maker. Mother looks twice, half a minute apart, so that an update under way is not mistaken for this.
- **A program opens a port** for TCP that others on the network can reach.
- **A program goes straight to the network card**, see below. Parts of macOS are left out.
- **macOS is less protected than before**, such as when System Integrity Protection has been turned off, or someone else's extension runs in the kernel.
- **A new device** turns up on a network you use. macOS does not let apps see who is on the network, so Mother only tells about those that say what they are called over Bonjour, as phones, computers, printers and TVs tend to do. It needs the helper. On a network with many new faces, such as a café, Mother stops at five a day.
- **The name servers or the proxy change**, as whoever runs them can see or change what you visit. Turning on a VPN does this too.
- **Something contacts a harmful site**, if the lists are on.
- **Suspicious network or process activity turns up**: port or host scans, unusual ICMP or raw IP protocols, a TLS name that does not match DNS, a running program with code-injection settings, or an unfamiliar TLS fingerprint for an app that already has a usual one.
- **A network is close to its limit**, or has reached it.
- **An app sends or receives far more than usual**, see below.
- **An app slows down everything else**, see below.
- **One of your own rules is met**, see below.

Nothing is new where everything is, so Mother learns in silence first: for a day with programs, ports, TLS fingerprints, readers of packets and each new network, and for an hour with name servers, proxies and protection. With saving turned off it starts over each time. Each kind of notification can be turned off in Settings. macOS asks if Mother may show any the first time there is something to tell.

### In plain words

Press `e` on a connection, an app, an open port or a line or a heading in Health, or click **Explain…** in Details. Mother says what the app is, who is at the other end and what for, whether others can read what is sent, what stands out, and what you can do about it. Parts of macOS, such as `rapportd` and `apsd`, are described too, if Apple has signed them.

The text is put together from what Mother knows, and no AI is involved, so it says the same each time and tells when something is not known. Nothing is sent or looked up on the internet for it. It goes by what has happened since Mother was opened. *Nothing stands out* does not mean that something is safe, only that Mother sees no reason to look closer.

### Your own rules

Under **Rules** you decide what Mother should look for. A rule says which connections it is about, such as those to certain countries, and what happens then: Mother tells you at once, or when there has been more than a certain amount or number of connections in a day or within an hour. **New Rule…**, or `n`, opens a form with some to start from, such as traffic to countries you do not expect, large uploads and traffic without encryption.

Conditions can be put together with *and* and *or*, turned around with *is not*, and given lists with *is in* and *is not in*. What the form cannot show can be written as text, with the same words as in the [filter](#filter). Both suggest apps, sites and countries while you write. These tell you about:

| Rule | |
|---|---|
| `to:internet country in (cn, ru)` | anything that goes to China or Russia |
| `to:internet country not in (eu, gb, no, us, unknown)` | anything that goes elsewhere than you expect |
| `kind:ai !(app:claude or app:chatgpt)` | other apps than those two that use AI services |
| `app:dropbox hour:0-6 sent:>10MB` | Dropbox sending a lot in one connection at night |
| `encrypted:no to:internet !port:80` | what others can read, except old web pages |

**Every rule is tried on what is saved**, while you write it and later under Rules: how many times Mother would have told you, about which apps and where they went. A rule that hits too much or nothing at all shows at once.

A rule can also say *block*. **Mother cannot block real traffic yet**, so until then such a rule only shows what it would have stopped.

`f` on a connection, an app or a site makes a simple rule at once. Open connections to what you have asked about get a star. You are told once a day for each app, or once a day when it is about an amount. Amounts count what is used while Mother is open. Countries come from the address, so they say where the server is thought to be, not who runs it, and large services answer from many countries. They need the list of countries that comes with Mother.

### Unusual amounts

Mother tells you when an app has sent or received far more in a day than it tends to: ten times an ordinary day, twice the most there has been in one, and at least 100 MB sent or 2 GB received. It goes by the last 28 days, and needs five days when the app was used before it says anything. Traffic on the local network is left out, as a backup at home can be of any size. It needs the history, and can be turned off in Settings.

### When one app slows down the rest

What does not fit through a connection waits in line, most often in the router, and everything that is sent after it waits just as long. A large upload can make a call stutter that way, even though the call needs very little. Mother sees it as answers to all other apps taking longer, and tells which app it is, such as *Dropbox sends 4.1 MB/s*, *22 → 340 ms*. It shows under **Under load** in Health after ten seconds, and as a notification after half a minute, at most once a day for each app.

It goes by how long the kernel says that answers take, so nothing is sent to find out. At least three places that other apps talk to have to answer at least 100 ms later than before, and some app has to send 100 KB or receive 500 KB a second. What is slow anyway, as with a weak Wi-Fi, is left out, and so is what another device at home does. With few other connections open there is nothing to go by.

### Devices nearby

**Interfaces** lists the devices that Mother has heard on the local network, with what they say that they are called and who made their network card. An address that tells nothing by itself can then turn out to be the printer. The maker is often the one that made the device, but small things such as lamps tend to show who made the chip, such as Espressif.

It needs the helper, which only listens and never asks, so it can take a while before all are there. Phones and computers often make up an address for each network, and are then shown as *Hidden*. The same goes for many routers. Only IPv4 tells which card has an address. The makers are from [IEEE](https://standards-oui.ieee.org) and come with Mother in `Resources/makers.txt`, which `scripts/update-makers.sh` makes anew.

### Privacy

**Privacy** shows which apps send telemetry, analytics and advertising, to whom, how much, and whether it has become more than in the period before. It goes by the [names](#what-traffic-is-for) of where traffic goes, so it needs names turned on, and shows the least there is: a company can also receive such things at the same address as everything else. **Make a Rule…** starts a rule from it.

### While you were away

When the screen has been locked or off for ten minutes or more, Mother shows what happened meanwhile at the top of its window: how much was received and sent, by which apps, with which sites, and what was new. Nothing is shown if hardly anything happened. **While You Were Away** in the Window menu shows it again until the next time. It can be turned off in Settings.

### Usage for each network

**Interfaces** shows how much has been received and sent through each network this month, and **Settings** lets you name a network and give it a limit. Mother tells you at 80% and when the limit is reached, but does not stop the traffic. A network is told by its router, as the name of a Wi-Fi network needs access to your location. All phones that share their connection count as one. Only what is used while Mother is open counts, so your operator's number is higher.

### The route to a server

**Trace the route…** in Details, or `v`, shows which routers the traffic passes on its way, who runs them, where they are registered and how long it takes to each. Here Mother sends something itself: at most 60 small packets, like those of `ping`, to the server you have chosen. It only happens when you ask for it, and not at all for addresses on the local network. AI assistants cannot do it. Many routers and servers never answer, so gaps are normal.

### What Health looks for

- **Passwords** sent without encryption over HTTP, FTP, mail, Redis, MQTT or PostgreSQL. Change them, as anyone along the way could have read them.
- **Old encryption**: TLS before 1.2, TLS with broken ciphers such as RC4 and 3DES, and SSH with algorithms that are no longer safe or that is open to the Terrapin attack, which lets someone along the way remove messages from the start of a connection. Also TLS that is compressed, or older than what both ends can do. Updating both ends usually helps.
- **Failed encryption**: one side gave up before there was an encrypted connection, and why. Look closer when this Mac does not trust a certificate: it may have expired, but someone along the way may also be showing their own. With TLS 1.3 the app's reason is encrypted, so this does not see everything.
- **Undelivered**: the network answers that something cannot be delivered, because there is no way there, a firewall refuses or nobody listens on the port.
- **Flow quality**: also receivers that are full, so that what is sent has to wait. Works without names.
- **Under load**: apps that send or receive so much that all others have to wait. Works without names.
- **Web servers** that answer with errors. Only those without encryption can be read.
- **VPN** handshakes that get no answer, for WireGuard and OpenVPN. Shown when there have been any.
- **Unknown names**: names that were looked up but do not exist. A few are normal, and macOS asks for some by itself to find printers. Mother warns at 20 different names within a minute. Malware guesses like that, but so can a wrong setting for search domains.
- **Data in lookups**: at least 40 different names under one domain within an hour that are long and look made up. Data can be smuggled past firewalls like that. So do some security products.
- **Known names**: connections to trackers and harmful sites, if the lists are on.
- **What is new**: what Mother has told you about since it started.
- **Protection**: what keeps the kernel from being changed, see below. Works without names.
- **Local network**: two devices that take the same address from each other within a minute. It can be a wrong setting, or someone who pretends to be the router to listen in. Only for IPv4.

## Privacy mode

`z`, or **Privacy Mode** in the Window menu, is for when others can see your screen. Apps, sites, addresses, companies, networks and devices get made-up names, such as App 3 and site-7.example. Each keeps its name until Mother quits, so everything can still be followed, sorted and filtered. The menu bar and notifications do the same. It stays on if Mother is started again.

What is left can still say something: kinds of traffic, countries, ports, process numbers, times and amounts. Rules are not shown, and what needs the real names, such as explanations and the route to a server, waits until it is off.

Only what is shown changes. The history is saved with the real names, and assistants that you have let in still get them, as does a recording of packets.

## Export

**File, Export Connections…** saves what the list shows, with the filter and the history as they are, as CSV or JSON. In privacy mode it saves the made-up names.

**File, Record Packets for Wireshark…** records everything the Mac sends and receives, with the system's own `tcpdump`. The helper never hands out what is in packets, so this takes an administrator's password every time. Recording ends when you stop it, after ten minutes, at 2 GB or when Mother quits, and a recording that has not been saved by then is deleted. The file holds whole packets, also what is sent without encryption, so be careful with whom you share it.

## History

Mother saves what it sees for 30 days, or 7 if you choose so in Settings, in `~/Library/Application Support/Mother/history.sqlite`: which app connected where and when, how much was sent, and DNS lookups. Also how much each app has used with each site hour by hour and how well it went, which networks you use and how much, what you have asked to be told about, and which ports, devices, name servers and proxies have been seen, so that new ones stand out. Never the contents. An ordinary month takes a few hundred MB, and the oldest is thrown away early if the file grows beyond 1 GB. Saving happens in the background twice a minute. What was open is saved every fifth minute and when Mother quits, so a crash loses a few minutes at most.

A list of where someone has been should not lie around for anyone to read:

- Names of apps, sites, addresses, DNS lookups, networks and devices are encrypted (AES-GCM). A program that reads the file sees times, amounts, ports, protocols, how each connection went and who opened it, its version of TLS and cipher, and process numbers. It does not see names, but while a program runs, its number tells which one it is.
- The helper keeps the key where only root can read it, and gives it to nobody but Mother. No other program can replace it, so if someone takes away or replaces the file, Mother tells you and starts over. An older copy of the same file is not noticed.
- Without the helper the key is in your keychain. macOS gives it to Mother, told by its signature, and asks you about every other program. Other programs can still remove or replace it. If the key does not fit what is saved, Mother makes a new one, starts over and tells you. Someone who replaces both the key and the file goes unnoticed, and can read what is saved after that. A key that was in the keychain moves to the helper when there is one.
- Mother is signed with the hardened runtime, so that other programs cannot put their code into it to get at the key.
- The file belongs to your user only, is left out of Time Machine and never leaves the Mac. Without its key it cannot be read by anyone.

**Without the helper, macOS asks about the key once for every new build**, as a build without a Developer ID has a new signature each time. Choose **Always Allow**. With a no, Mother works as usual but saves nothing.

How much each network has been used is kept for 31 days whatever you choose, as a limit is for a whole month. The names and limits that you have given networks, and your own rules, stay until you take them away, also when you erase the rest.

**Settings** shows how much there is, and erases all of it together with the key. **Saved…**, next to History, leads there. You can also turn saving off.

Nothing is saved while Mother is not running. Turn on **Open Mother at login** and **Keep watching when the window is closed** to miss as little as possible.

The icon in the menu bar shows how much goes in and out and which apps are busiest, and brings the window back. Turn it off in Settings.

This keeps out programs that go through your files. It does not stop malware that is made to attack Mother itself, such as by changing `Mother.app` or its settings, has administrator rights, or can control your screen and keyboard.

## Ask an AI assistant about the traffic

Mother has an MCP server, so that Claude, Codex, Antigravity and other AI assistants can look at the traffic and answer questions such as "do you see any sign of a back door?" or "what does Dropbox talk to?". You add it yourself if you want it: Mother never changes the settings of any other program. **Settings** has the commands ready to copy, with the path to your copy of Mother. Start a new session with the assistant afterwards.

### Claude

For Claude Code:

```bash
claude mcp add --scope user mother -- /Applications/Mother.app/Contents/MacOS/Mother --mcp
```

If it says that mother already exists, run `claude mcp remove --scope user mother` first. The command in Settings does that for you.

For Claude Desktop, add this under `mcpServers` in its configuration file, with the full path:

```json
"mother": { "command": "/path/to/Mother.app/Contents/MacOS/Mother", "args": ["--mcp"] }
```

### Codex

```bash
codex mcp add mother -- /Applications/Mother.app/Contents/MacOS/Mother --mcp
```

Codex in the terminal, the ChatGPT app and the extension for editors share the same settings. Without the `codex` command, add this to `~/.codex/config.toml`, with the full path, and restart the app:

```toml
[mcp_servers.mother]
command = "/path/to/Mother.app/Contents/MacOS/Mother"
args = ["--mcp"]
```

### Antigravity

```bash
agy mcp add mother -- /Applications/Mother.app/Contents/MacOS/Mother --mcp
```

The Antigravity app, IDE and CLI share the same settings. Without the `agy` command, add this under `mcpServers` in `~/.gemini/config/mcp_config.json` (or open it from **Plugins → Installed → MCP Servers** in the app), with the full path:

```json
"mother": { "command": "/path/to/Mother.app/Contents/MacOS/Mother", "args": ["--mcp"] }
```

### Others

Any assistant that can start a local MCP server over stdio can use Mother, if it is signed by a known developer and uses the hardened runtime, see below. An assistant that runs its servers inside its own sandbox cannot reach the Mother that is open.

### What it can do

| Tool | Answers |
|---|---|
| `security_check` | Signs of back doors, malware and remote access, with evidence, how serious each is and when it is harmless |
| `history` | A period up to 30 days back: traffic per day and hour, what it was for, where it went, programs seen for the first time, and the busiest |
| `network_overview` | What is going on: busiest apps, countries, owners, interfaces and health, what is new, other devices and how much each network has been used |
| `list_connections` | Connections, open and ended, with the same filter as in the app |
| `inspect_program` | One program: signature, what started it, whether it starts by itself, where it connects and how regularly |
| `list_open_ports` | Who can be reached, by whom, and which programs go straight to the network card |
| `dns_lookups` | Names that have been looked up |
| `list_rules` | Your own rules, and how often they have been met today |
| `try_rule` | What a rule would have done with what is saved |
| `propose_rule` | Suggests a rule, such as telling you when something goes to a certain country. Nothing is added unless you say yes |

The server asks the Mother that is open. If none is open, it watches by itself from the first question, but then without names and without anything that has been saved. So leave Mother open.

When Mother is updated, the connection moves over to the new version by itself with the next question, so there is nothing to reconnect. Mother asks once more whether the assistant may see the traffic.

There are also questions ready to ask, which Claude Code shows as commands such as `/mcp__mother__week`. In an assistant that does not show them, ask in your own words.

| Question | |
|---|---|
| `week` | Go through the last 7 days: what used the most, what is new and what stands out |
| `suspicious` | Is there any sign that this Mac has been hacked? |
| `app` | What does this app do on the network? Takes the name of the app |
| `privacy` | Which apps send telemetry, analytics and advertising, and to whom |
| `rules` | Suggests rules that suit how the Mac is used, after trying them on the history |

**An assistant can look and suggest, but not change anything.** When it suggests a rule, Mother asks you in its window. Mother writes the question from what the rule does, and tells what it would have done so far. Only names of apps and sites come from the assistant, in quotation marks, so that it cannot say one thing and do another. It is asked one at a time, and after three times no Mother takes no more suggestions in that session. Assistants cannot change or take away rules, trace routes or change settings.

**Mother asks before anyone gets to know anything.** The first time that a program asks, a question with its name and who signed it comes up in Mother's window, and nothing is given out until you have allowed it. A yes lasts until the program that asked has ended, such as one session of Claude Code, Codex or Antigravity, and is not saved. The next session has to ask again. Settings shows those that are running, when they last asked, and lets you take a yes back.

Only programs with a developer's signature and the hardened runtime can be let in. Scripts run by Python, Node or a shell are not, as anyone can change them, and neither is a program that was started with one of the known settings that make it run code from elsewhere. Questions and answers are encrypted with Mother's key on their way between its own processes, so that no other program can listen in or answer in Mother's place.

This cannot stop everything. Within a session that you have allowed, whatever can make the assistant ask, or run code in it, such as an extension, can also read the answer. And any program can start an assistant in its own way and hope for a yes. If the question comes when you have not just asked about your traffic, say no.

**What you ask about leaves the Mac.** Mother itself sends nothing about what it sees, but the answers go to the assistant, and so to the company behind it: names of apps, where they connect, open ports and what starts by itself. Contents of traffic are never included, and of command lines only which file a script interpreter runs, as the rest can hold passwords.

The check looks for things that back doors tend to have in common: programs that nobody vouches for, code-injection settings or weakened runtime entitlements, odd folders, shells with connections of their own, calls home at steady or jittered intervals, connections that stay open for half a day or more, encrypted DNS bypass (DoH/DoT), TLS fingerprint anomalies and SNI mismatches, port or local network scanning, data hidden in DNS lookups or ICMP, unusual IP protocols, harmful sites if the lists are on, visitors from the internet, and what starts by itself (launch items, cron jobs and shell startup files), above all with rights it should not have. It is not an antivirus program. It does not see what happened while Mother was closed, what does not use the network, or malware that controls the kernel. A check without signs does not prove that the Mac is clean.

## Views

| Key | View | Shows |
|---|---|---|
| `1` | Overview | Every connection, live, one by one or grouped by app, kind, domain, owner or country, with system status and events beside it |
| `2` | Details | One connection, the program behind it, who signed that and what started it, who opened it, how it is encrypted, its JA4 TLS fingerprint, local proxy links, and the others from the same app |
| `3` | Activity | Traffic per app, down or up, with where it goes and which processes are behind it |
| `4` | Graphs | What was received and sent, connections opened and closed, latency and what was sent again, over a minute, ten minutes, an hour, a day, 7 days or 30 days. Down and up have a scale each, as one is often much larger than the other. Below are the apps, kinds and sites behind it. Click a bar or drag over several to choose a period, and click an app, a kind or a site to see only that. What is longer than an hour comes from the history |
| `5` | Health | Failed handshakes, losses, unencrypted traffic, scanning, DNS bypass and interface errors. With names on, also resets, DNS failures, passwords, old and failed encryption, name mismatches, what could not be delivered, web errors, VPNs without answers, data in lookups, unusual IP traffic and address conflicts |
| `6` | Sockets | Ports that programs on this Mac have open, who can reach them, and which local programs are connected to them. Press `enter` or `e` to explain a port. Those of macOS itself need the helper. Also programs that read all traffic |
| `7` | Interfaces | Wi-Fi, VPN and the rest: traffic, errors, addresses and speed. Also how much each network has been used, and other devices on it |
| `8` | DNS | Who answers, how fast, and what is asked for. Needs names turned on |
| `9` | Rules | Your own rules: what each is about, how often it has been met today and what it would have done so far |
| `0` | Privacy | Which apps send telemetry, analytics and advertising, to whom, and whether it is more than before |

Closed and blocked connections stay in the table for 12 seconds. After that they are found under History, which shows the latest 5,000, also from before Mother was started. Unknown connections wait at the top until you answer.

Colour is only used where it means something: green for download, blue for upload, amber for what needs a look, red for blocked.

### Themes

Choose one under **Theme** in the Window menu or in Settings, or type `:theme matrix`. Dialogs look as usual.

- **Default** is calm and grey.
- **MU-TH-UR** is the terminal of a certain spaceship: phosphor, capitals and the slightly bent glass of an old tube. What you copy is written as usual.
- **Matrix** has green rain behind everything. It is the only theme that moves by itself, 12 times a second, so it uses more power. The rain stands still when the window cannot be seen, in Low Power Mode, and if you have asked macOS to reduce motion.

## Keys

| Key | Effect |
|---|---|
| `↑` `↓`, `j` `k` | Select |
| `enter`, `esc` | Open, step back |
| `b` | Block the selected connection or app, or change its rule |
| `a` | Group, or show every connection again. `space` or `←` `→` opens and closes a group |
| `A` | Group by app, kind, domain, owner or country |
| `v` | Trace the route to the server |
| `t` | Show or hide the history |
| `e` | Explain what is selected in plain words. A click on a notification, or on a line in While you were away, does the same |
| `f` | Tell me when an app or a site is used, or uses a lot |
| `c`, `⌘C` | Copy what is selected. In Details, click a value to copy it |
| `y` / `Y` | Allow a waiting connection once / always |
| `n` / `N` | Block a waiting connection once / always |
| `/` | Filter, for example `process:safari port:443 !country:us`. `tab` takes the first suggestion, `↑` `↓` choose another |
| `s` / `r` | Next sort column / reverse |
| `d` | In Activity: switch between down and up |
| `n` | In Rules and Privacy: make a rule |
| `enter`, `space`, `d`, `u` | In Rules: change, turn on or off, delete, undo that |
| `i` | Names or addresses |
| `w` | In Graphs, Health and Privacy: how far back to look |
| `←` `→`, `↑` `↓` | In Graphs: choose a period, choose an app |
| `space`, `enter` | In Health: show all of a finding, show the connections of a line or explain a heading |
| `x` | Clear the statistics. What is saved stays |
| `p` | Pause the display |
| `z`, `⇧⌘H` | [Privacy mode](#privacy-mode) on or off |
| `:` | Command: `block x`, `allow x`, `filter x`, `theme x`, `ask` (simulates an unknown connection) |
| `?` | Help |
| `⌘E` | Save the list to a file |
| `⌘R` | Record packets for Wireshark, or stop |
| `,`, `⌘,` | Settings, where `↑` `↓` choose a section |

When several rules match, the narrowest one wins.

## Filter

Mother suggests fields, and values from what it has seen, while you write. `tab` takes the first one, so `pro` becomes `process:`.

Words are searched for everywhere. These fields narrow it down, and everything that stands beside each other has to match:

| Field | Matches |
|---|---|
| `process:` | App name, part of it is enough |
| `host:` | Domain or address, part of it is enough |
| `port:`, `sport:`, `dport:` | Either port, local port, remote port |
| `src:` | Local address |
| `proto:`, `state:` | For example `quic`, `reset` |
| `country:` | Country code or name, `eu` for all of the EU, or `unknown` |
| `to:` | `internet` or `local` |
| `encrypted:` | `yes` or `no`. Neither finds those where it is not known |
| `sent:`, `received:`, `used:` | How much, such as `>10MB` |
| `lasted:` | How long, such as `>8h` |
| `day:`, `hour:` | When it was opened, such as `sat` and `22-6` |
| `path:`, `pid:` | Where the program is, process id |
| `direction:` | `in` or `out`, for TCP: who opened the connection |
| `kind:`, `service:` | What the destination is for, such as `ai` or `telemetry`, and who it belongs to, such as `openai` |
| `owner:` | Who runs the network of the address, part of it is enough |
| `list:` | `tracker`, `phishing` or `malware`, or `harmful` for both of the last two, if the lists are on |
| `ja4:` | JA4 TLS client fingerprint, part of it is enough |
| `mismatch:` | `yes` or `no`: whether the TLS server name differs from what DNS looked up |
| `doh:` | `yes` or `no`: whether an unexpected app talks to a known encrypted DNS resolver |

They can be put together:

| | |
|---|---|
| `app:safari or app:chrome` | One of them is enough. `and` and `or` can also be written `&&` and `\|\|` |
| `!country:us`, `not country:us` | Leaves out what matches |
| `kind:ai (app:code or app:cursor)` | Parentheses keep things together. Without them, `and` goes before `or` |
| `country in (cn, ru)`, `country:cn,ru` | Any in the list |
| `country not in (se, no)` | None in the list |
| `port:>1024`, `port:8000-9000` | More than, or from one to another |
| `ip:10.0.0.0/8` | A range of addresses |
| `process:"microsoft teams"` | Quotes hold values with spaces |
| `host:/^api\./` | Slashes hold a regular expression |

## Development

```bash
scripts/test.sh                                 # core logic and packet engine
build/Mother.app/Contents/MacOS/Mother --stats  # fps, GPU, CPU and memory every second
.build/release/Mother --snapshot out.png --size 1512x945 --seconds 70 --keys "n /safari enter b"
```

The icon is drawn by `swift scripts/icon.swift Resources/AppIcon.icns`, with matching vector assets in `Resources/AppIcon.svg` and `Resources/MenuBarIcon.svg`. Add `--settings` to `--snapshot` to see Settings with made-up contents, where `--keys down` goes to the next section, `--scale 1` to draw as on a display that is not Retina, `--live` for real traffic instead of simulated, and `--news file` with lines as from `mother-engine` to try names without the helper. `--snapshot` renders without a window and prints how long layout and drawing take. `--keys` takes named keys or text to type, separated by spaces. Add `--no-focus` when measuring: the window stays on top, as a covered window draws nothing, but the keyboard is left where it is.

- `Sources/MotherCore`: connections, filters, rules, commands and the traffic simulator. No UI or system dependencies.
- `Sources/MotherCapture`: reads real traffic from the kernel, talks to the packet engine, saves the history, exports and records, inspects programs, answers MCP questions, reads which network the Mac is on, traces routes, and fetches lists and updates.
- `Engine`: `mother-engine`, the helper that reads packets. Raise `VERSION` in its `main.rs` and in `Helper.swift` when an installed one has to be replaced, also for security fixes.
- `Sources/Mother`: the app. `Monitor` holds all state, `Views` lays out the tabs on a `Canvas`, `Renderer` draws it with Metal, `Settings` is the form in the Settings tab, `MenuBar` the icon in the menu bar, `Updater` asks about new versions, `ListKeeper` keeps the lists fresh, `Notifier` tells what is new, `ConsoleView` is the window's view.

The window is only redrawn when something changed, twice a second with real traffic, and not at all while it is hidden.

Simulated and real traffic arrive as the same `FlowEvent`s. The network filter will do the same.

### Release

`VERSION` holds the version, and `docs/releases/vX.Y.Z.md` holds the curated release notes for that version. `scripts/release-key.sh` is run once by the owner, before the first release: it makes the key, gives the private half to GitHub and puts the public half in `Updates.swift`. Then, for each release:

1. Write `docs/releases/v0.2.0.md`:
   - Start with a one-sentence lead summary (no top-level `#` heading).
   - Group changes under thematic `##` sections (e.g., `## New features`, `## Security & supply chain`, `## Performance`, `## Bug fixes`), using `- **Short title.** Concise description.` bullets.
   - Add a `---` divider followed by `## Install` and `## Verify the release` — Mother's in-app updater shows everything above `---`, while GitHub Releases shows the full file.
2. Bump `VERSION` and commit it together with `docs/releases/v0.2.0.md` in the release commit, then tag and push:

```bash
echo 0.2.0 > VERSION && git add VERSION docs/releases/v0.2.0.md && git commit -m "Release 0.2.0" && git push
git tag v0.2.0 && git push origin v0.2.0
```

GitHub tests, audits, and builds Mother, and waits for your approval before it signs and publishes. If `docs/releases/vX.Y.Z.md` is missing, the release workflow falls back to the commit messages since the previous tag.

## License

[MIT](LICENSE)
