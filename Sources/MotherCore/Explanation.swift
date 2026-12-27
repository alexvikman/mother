import Foundation

/// Says in plain words what something is and whether it is worth caring about. Every sentence comes from what Mother knows, so it says the same
/// each time, works without the internet and tells when something is not known.
public struct Explanation: Sendable, Equatable {
    public enum Level: Int, Sendable, Comparable {
        case calm, look, serious
        public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
    }
    public struct Part: Sendable, Equatable {
        public let title: String, text: String
        public init(_ title: String, _ text: String) { self.title = title; self.text = text }
    }
    public let title: String, subject: String
    public let level: Level, verdict: String
    public let parts: [Part]

    init(title: String, subject: String, level: Level, verdict: String? = nil, parts: [Part]) {
        // Names are chosen by others.
        self.title = Alert.tidy(title, 80); self.subject = Alert.tidy(subject, 200); self.level = level; self.parts = parts
        self.verdict = verdict ?? (level == .calm ? "Nothing stands out" : level == .look ? "Worth a look" : "Look into this")
    }

    /// For pasting into a message.
    public var text: String { (["\(title) \(subject)", verdict] + parts.map { "\($0.title): \($0.text)" }).joined(separator: "\n") }

    // MARK: - Connections and apps

    /// `signs` are those of the program, and `facts` are missing for traffic that is made up. `hasNames` is whether Mother's helper is running.
    public static func of(_ c: Connection, facts: ProgramFacts?, signs: [Sign], hasNames: Bool, device: Device? = nil) -> Explanation {
        let f = c.flow, signs = worthSaying(signs)
        var level = level(of: signs), advice: [String] = []
        var parts = [Part("The app", describe(f.app, facts)), Part("The other end", otherEnd(f, hasNames, device))]
        if f.listed?.isHarmful == true {
            level = .serious
            advice.append("Close the page or the app. If you typed in a password there, change it. If you downloaded something, delete it without opening it.")
        }
        parts.append(Part("Privacy", privacy(f, hasNames)))
        if f.isCleartext, !f.isNearby {
            level = max(level, .look)
            advice.append("Do not type in passwords or anything private there. Many sites also work with https in front of the address.")
        } else if f.weakness != nil, !f.isNearby {
            level = max(level, .look)
            advice.append("Update the app if you can. If the app is new, it is the server that is old, and only those who run it can mend that.")
        }
        if let refusal = f.refusal, refusal.isDistrust, refusal.opener == .here {
            level = max(level, .look)
            advice.append("If this happens with many sites at once, someone in between may be showing certificates of their own, as some company networks, security products and public Wi-Fi do.")
        }
        if let trouble = trouble(c) { parts.append(Part("How it went", trouble)) }
        if !signs.isEmpty { parts.append(standsOut(signs)) }
        if f.service?.kind.isMeasuring == true || f.listed == .tracker {
            advice.append("The app most likely works without this. Some apps let you turn it off in their own settings, often under Privacy.")
        }
        parts.append(Part("What to do", todo(advice, signs, facts, level)))
        return Explanation(title: f.app, subject: f.endpoint, level: level, parts: parts)
    }

    /// `connections` are those of the app that are known of.
    public static func of(_ app: String, _ connections: [Connection], facts: ProgramFacts?, signs: [Sign]) -> Explanation {
        let signs = worthSaying(signs)
        var parts = [Part("The app", describe(app, facts))], level = level(of: signs), advice: [String] = []
        func most(_ name: (Flow) -> String?) -> [String] {
            var sums: [String: (bytes: Double, count: Int)] = [:]
            for c in connections { if let name = name(c.flow) { sums[name, default: (0, 0)].bytes += c.stats.bytes; sums[name]!.count += 1 } }
            return sums.sorted { ($1.value.bytes, $1.value.count, $0.key) < ($0.value.bytes, $0.value.count, $1.key) }.prefix(3).map { Alert.tidy($0.key, 60) }
        }
        let places = most { $0.isNearby ? "other devices on the local network" : $0.service.flatMap { $0.name.isEmpty ? nil : $0.name } ?? $0.host.map(TargetResolver.baseDomain) }
        let kinds = most { $0.service.map { $0.kind == .ai ? $0.kind.title : $0.kind.title.lowercased() } }
        if connections.isEmpty { parts.append(Part("What it does", "It has no connections right now.")) } else {
            parts.append(Part("What it does", (places.isEmpty ? "It uses the internet, but Mother does not know the names of where it goes." : "Mostly talks to \(list(places)).")
                + (kinds.isEmpty ? "" : " That is for \(list(kinds)), going by the names.")))
        }
        let harmful = connections.filter { $0.flow.listed?.isHarmful == true }
        if let one = harmful.first {
            level = .serious
            parts.append(Part("Known names", "It has contacted \(Alert.tidy(one.flow.destination, 80)), which is on a public list of sites known for \(one.flow.listed!.what). Such lists are sometimes wrong."))
            advice.append("Find out which page or file led there. If you typed in a password, change it.")
        }
        let open = connections.filter { $0.flow.isCleartext && !$0.flow.isNearby }
        if !open.isEmpty {
            level = max(level, .look)
            parts.append(Part("Privacy", "\(open.count == 1 ? "One connection is" : "\(open.count) connections are") not encrypted, such as to \(Alert.tidy(open[0].flow.destination, 80)). Anyone on the way can read that."))
        }
        if !signs.isEmpty { parts.append(standsOut(signs)) }
        parts.append(Part("What to do", todo(advice, signs, facts, level)))
        return Explanation(title: app, subject: "", level: level, parts: parts)
    }

    /// Explains one open listening port, including who can reach it and which local apps talk to it now.
    public static func of(_ listener: Listener, facts: ProgramFacts?, signs: [Sign], localCallers: [LocalLink] = []) -> Explanation {
        let signs = worthSaying(signs)
        var level = level(of: signs), advice: [String] = []
        let reach = switch listener.reach {
        case .everyone: "anyone on the local network (unless a firewall blocks it)"
        case .thisMac: "only programs on this Mac"
        case .address(let ip): "devices that can reach \(ip)"
        }
        let guess = AppProtocol(guessedFrom: listener.port, listener.transport)
        let proto = guess == .unknown ? listener.transport.rawValue : "\(listener.transport.rawValue) · \(guess.rawValue)"
        var portText = "Port \(listener.port) (\(proto)), reachable by \(reach)."
        if let remote = SecurityCheck.remoteAccess[listener.port] { portText += " This is \(remote)." }
        let callers = Set(localCallers.map { "\($0.clientApp) (pid \($0.clientPID))" }).sorted()
        if !callers.isEmpty { portText += " Local programs connected now: \(list(Array(callers.prefix(5))))." }
        var parts = [Part("The app", describe(listener.app, facts)), Part("The port", portText)]
        if listener.reach != .thisMac, facts?.signature != .apple {
            level = max(level, .look)
            advice.append("If this service only needs to be used from this Mac, bind it to 127.0.0.1 in its settings or keep macOS Firewall turned on.")
        }
        if !signs.isEmpty { parts.append(standsOut(signs)) }
        parts.append(Part("What to do", todo(advice, signs, facts, level)))
        return Explanation(title: listener.app, subject: "Port \(listener.port)", level: level, parts: parts)
    }

    /// The worst first. That nobody vouches for a program is said about the app already, so it is only repeated when it weighs something.
    private static func worthSaying(_ signs: [Sign]) -> [Sign] { signs.filter { $0.level > .low || $0.title != SecurityCheck.unvouched }.sorted { $0.level > $1.level } }

    private static func level(of signs: [Sign]) -> Level { signs.contains { $0.level == .high } ? .serious : signs.contains { $0.level == .medium } ? .look : .calm }

    private static func list(_ items: [String]) -> String { items.count < 2 ? items.first ?? "" : items.dropLast().joined(separator: ", ") + " and " + items.last! }

    /// Without the number that Apple has given the maker.
    private static func maker(_ name: String) -> String { Alert.tidy(name.hasSuffix(")") ? name.range(of: " (", options: .backwards).map { String(name[..<$0.lowerBound]) } ?? name : name, 80) }

    /// What the program is and who vouches for it.
    static func describe(_ app: String, _ f: ProgramFacts?) -> String {
        guard let f else { return "This traffic is simulated, so there is no app to look at." }
        let process = f.path.split(separator: "/").last.map(String.init) ?? app
        guard !f.path.isEmpty else { return "It ended before Mother could look it up, as small programs often do." }
        var text: String
        switch f.signature {
        case .apple: text = partsOfMacOS[process].map { "Part of macOS. \($0)" } ?? "Made by Apple. Mother has no description of what it does."
        case .appStore: text = "From the App Store, so Apple has reviewed it and knows who made it."
        case .developer(let name, let isNotarized):
            text = "Made by \(maker(name)), and Apple knows who that is." + (isNotarized ? " Apple has also scanned it for known malware." : "")
        case .other(let name): text = "Signed by \(maker(name)), but not in a way that is meant for giving apps to others. Apple does not vouch for it."
        case .adHoc where f.package != nil, .none where f.package != nil:
            let about = Alert.tidy(f.package?.about ?? "", 120), site = Alert.tidy(f.package?.site ?? "", 60)
            // Anything that runs as the user can put a file there, with any description.
            text = "It lies where Homebrew installs programs" + (about.isEmpty ? "." : ", and is described there as \"\(about)\"\(site.isEmpty ? "" : " from \(site)").") + " Nobody has signed it, so Mother cannot check that. If you did not install it, ask where it came from."
        case .adHoc, .none: text = "Nobody vouches for it. That is normal for what you build yourself or install with Homebrew, but otherwise a reason to ask where it came from."
        case .broken: text = "Its file has been changed after it was signed, so it may not be what its maker sent out."
        case .unknown: text = f.fileExists ? "Mother could not read who made it." : "Its file is gone, so it is not known who made it. That happens when an app is updated while it runs."
        }
        if SecurityCheck.kind(of: f.path) == .interpreter {
            text += " It runs programs that others have written, so what matters is which one" + (f.script.isEmpty ? "." : ": \(Alert.tidy(f.script, 120)).")
        } else if SecurityCheck.kind(of: f.path) == .shell { text += " It does what it is told by whoever started it." }
        if let starter = f.ancestors.first, starter != "launchd", f.signature != .apple || SecurityCheck.kind(of: f.path) != .other { text += " It was started by \(Alert.tidy(starter, 60))." }
        return text
    }

    private static func otherEnd(_ f: Flow, _ hasNames: Bool, _ device: Device?) -> String {
        var text: [String] = []
        if f.ip.isEmpty { text.append("macOS does not say who this is, as the app has a port open that can send to anyone.") }
        else if f.isNearby {
            text.append(device?.isRouter == true ? "The router of your local network." : device != nil ? "Another device on your local network." : "Another device on your local network, or the router.")
            if let maker = device?.maker, !maker.isEmpty { text.append("Its network card is made by \(maker), which is often also who made the device.") }
            else if device?.isHiding == true { text.append("It hides who made it, as phones and computers do for your privacy.") }
            text.append("It does not go out on the internet.")
        }
        else if let service = f.service {
            text.append((service.name.isEmpty ? "" : "\(service.name). ") + service.kind.meaning)
            if f.host == nil { text.append("That goes by the address, as the name is not known.") }
        } else if f.host != nil { text.append("Mother does not know what this site is for.") }
        else {
            text.append(hasNames ? "There is only an address and no name. Some apps connect like that, and names are also missing for what was open before Mother." : "There is only an address, as Mother's helper is not running and cannot read names.")
        }
        if f.isNameHidden { text.append("The app hides which name it asks for, which is good for your privacy, so the name may be a guess.") }
        if f.service == nil, !f.isNearby, !f.owner.isEmpty { text.append("The network belongs to \(Alert.tidy(f.owner, 80)), but anyone can rent a server from the large ones.") }
        if let listed = f.listed {
            text.append(listed.isHarmful ? "It is on a public list of sites known for \(listed.what). Such lists are sometimes wrong." : "It is on a public list of trackers and advertising.")
        }
        if f.opener == .there { text.append(f.isNearby ? "It was the other device that connected to this Mac." : "It was the other side that connected to this Mac, which is only right if you run something that others are meant to reach.") }
        return text.joined(separator: " ")
    }

    private static func privacy(_ f: Flow, _ hasNames: Bool) -> String {
        if f.isCleartext { return f.isNearby ? "Not encrypted. That is common at home, but others on the same network may be able to read it." : "Not encrypted, so anyone on the way can read and change it, such as on a public Wi-Fi." }
        if let weakness = f.weakness { return "Encrypted, but in a way that is no longer safe: \(weakness)." }
        if let refusal = f.refusal { return "No encryption was agreed on, so nothing private was sent. \(refusal.description)." }
        if f.looksEncrypted { return "\(f.encryption == nil ? "Most likely encrypted" : "Encrypted"). Others on the way can see where it goes and how much is sent, but not what it says." }
        return hasNames ? "Mother does not know whether it is encrypted, as it has not seen how it began." : "Mother does not know whether it is encrypted, as its helper is not running."
    }

    private static func trouble(_ c: Connection) -> String? {
        switch c.status {
        case .closed(.refused): "The other side said no. Either nothing answers there, or a firewall turned it away."
        case .closed(.timedOut): "Nobody answered. The server may be down, or something on the way stops it."
        case .closed(.reset): "The other side cut it off in the middle. That happens now and then, and is only a problem if it keeps happening."
        case .blocked: "One of your rules blocks it."
        case .live where c.stats.isLossy: "Much of what is sent gets lost and has to be sent again. A weak Wi-Fi is the most common reason."
        default: nil
        }
    }

    private static func standsOut(_ signs: [Sign]) -> Part {
        Part(signs[0].level == .low ? "Good to know" : "Stands out", signs.prefix(2).map { "\($0.title). \($0.meaning)" }.joined(separator: " ") + (signs.count > 2 ? " There \(signs.count == 3 ? "is one more sign" : "are \(signs.count - 2) more signs") of the same or less weight." : ""))
    }

    private static func todo(_ advice: [String], _ signs: [Sign], _ facts: ProgramFacts?, _ level: Level) -> String {
        var advice = advice
        if signs.contains(where: { $0.level >= .medium }) {
            advice.insert(facts?.signature.isTrusted == true ? "Ask yourself whether you know why the app does this. If not, quit it, and look in its settings or ask its maker."
                : "Ask yourself whether you installed or built this. If you did, it is most likely fine. If not, quit it and do not delete the file yet, so that it can be examined.", at: 0)
        }
        return advice.isEmpty ? level == .calm ? "Nothing, as far as Mother can see. It sees where traffic goes, not what is in it." : "Keep an eye on it." : advice.joined(separator: " ")
    }

    // MARK: - What is new, and Health

    public static func of(_ alert: Alert) -> Explanation {
        let (level, what, todo): (Level, String, String) = switch alert.kind {
        case .app: (.calm, "Mother has not seen this app use the network before.", "Nothing, if you have just installed, updated or opened it. If you do not know it, find out where it came from before you go on using it.")
        case .changed: (.serious, "Apps are signed by their maker. When another one has signed it, it is no longer the same app to macOS.", "If you did not change it yourself, quit it, and download it again from its maker.")
        case .port: (.calm, "An open port lets others connect to the app. Games, file sharing and tools for developers need it.", "Nothing, if you know why. Otherwise look in the settings of the app, and turn on the firewall in System Settings, under Network.")
        case .device: (.calm, "Someone has joined the same network as this Mac.", "Nothing, if you know whose it is, or if it is a network that others use too. Phones change their address now and then, and then look new. At home, change the Wi-Fi password if it stays unknown.")
        case .settings: (.look, "This decides where names are looked up or which way traffic goes. Whoever controls it can see which sites you visit.", "Nothing, if you have changed network, VPN or DNS yourself. Otherwise look under Network in System Settings.")
        case .harmful: (.serious, "The site is on a public list of those known for phishing or malware. Such lists are sometimes wrong.", "Close the page or the app. If you typed in a password there, change it. If you downloaded something, delete it without opening it.")
        case .limit: (.look, "You have set how much this network may be used in a month.", "See in Activity which app uses the most, and wait with large downloads until you are on another network.")
        case .wanted: (.calm, "You asked Mother to tell you about this.", "Nothing, unless it surprises you. You can change what you are told about under Rules.")
        case .unusual: (.look, "The app has used the internet far more today than it has before. That can be a backup, an update or a large file, or someone taking things from this Mac.", "Think of whether you have done something today that explains it. If not, see where it went, and look in the settings of the app.")
        case .crowded: (.look, "It sends or receives so much that everything else has to wait in line, most often in the router or the modem. Video calls and games suffer the most.", "Limit the speed in the settings of the app, or let it work when you do not need the connection. If it happens often, many routers can share more fairly, with a setting called QoS or SQM.")
        case .packets: (.look, "Ordinary apps get help from macOS with their connections. This one has gone straight to the network card, which tools for examining networks, some VPNs and virtual machines do. Someone who listens in does too.", "Nothing, if you have just started such a tool. If you do not know it, quit it and find out where it came from. Passwords sent without encryption can be read by it.")
        case .protection: (.serious, "macOS guards its innermost part, so that not even programs with all rights can change it. Something that kept it safe is no longer there.", "Nothing, if you have changed it yourself or installed an app that asked for it. Otherwise find out who has had the Mac in their hands.")
        case .threat: (.serious, "Mother noticed network or process behaviour that is uncommon for ordinary apps, such as scanning, raw IP traffic, code-injection settings or an unfamiliar TLS fingerprint.", "Check the app and its connections. If you did not start a tool that explains it, quit the app and run a security check.")
        }
        return Explanation(title: alert.title, subject: "", level: level, verdict: level == .calm ? "Most likely nothing to worry about" : nil, parts: [Part("What happened", alert.text), Part("What it means", what), Part("What to do", todo)])
    }

    /// A line in Health. Nil when there is nothing to say about it.
    public static func of(_ finding: Finding, _ item: Finding.Evidence?) -> Explanation? {
        guard var (what, todo) = health[finding.title] else { return nil }
        let level: Level = finding.severity == .good ? .calm : finding.severity == .warning ? .look : .serious
        var seen = "\(finding.summary) (\(finding.window))."
        if let item { seen += " Here: \([item.app, item.subject, item.detail].filter { !$0.isEmpty }.map { Alert.tidy($0, 100) }.joined(separator: ", "))." }
        if finding.title == "Unknown names", let item, ConnectionTracker.isSearch(item.subject) {
            (what, todo) = ("macOS asks now and then whether the network has a list of printers and other shared services. Few networks have one, and then the answer is that there is no such name.", "Nothing. Every Mac does this.")
        }
        // The texts are about when something is wrong, and must not sound as if it were when nothing is.
        return Explanation(title: finding.title, subject: finding.verdict, level: level, parts: [
            Part("What was seen", seen), Part(level == .calm && finding.evidence.isEmpty ? "What to look for" : "What it means", what),
            Part("What to do", level == .calm && !todo.hasPrefix("Nothing") ? "Nothing right now. If it gets worse: \(todo)" : todo)])
    }

    private static let health: [String: (String, String)] = [
        "TCP handshakes": ("This is how connections begin. When it fails, nobody answered or someone said no.", "If it is one server, it is most likely down. If it is many, check the Wi-Fi, the VPN and the firewall."),
        "Resets": ("The other side cut off a connection that was in use. Servers do that when they are restarted or tired of waiting.", "Nothing, unless an app stops working. If it happens to many at once, something on the way may be cutting them off, such as a VPN or a firewall."),
        "Flow quality": ("What gets lost has to be sent again, which makes everything slower.", "Move closer to the router or use a cable, and see if it gets better. If it is only one server, the trouble is there."),
        "Under load": ("One app sends or receives so much that everything else has to wait in line, most often in the router or the modem. Video calls and games suffer the most.", "Limit the speed in the settings of the app, or let it work when you do not need the connection. If it happens often, many routers can share more fairly, with a setting called QoS or SQM."),
        "DNS": ("Names such as apple.com have to be looked up before anything can be fetched. When that fails, nothing seems to work.", "Try another DNS server, under Network in System Settings. If you use a VPN or an ad blocker, try without it."),
        "Unencrypted": ("Anyone on the way can read and change what is sent, such as others on a public Wi-Fi.", "Do not type in passwords there. Use https if the site has it."),
        "Old encryption": ("The encryption has known weaknesses. Breaking it takes effort, but it can be done.", "Update the app. If it is new, the server is old, and only those who run it can mend that."),
        "Failed encryption": ("The two ends could not agree on how to keep it secret, so nothing was sent.", "If this Mac does not trust the certificate, someone in between may be showing their own. Company networks and public Wi-Fi do that. Do not go on to a site that the browser warns about."),
        "Passwords": ("A password was sent in the open, so anyone on the way could have read it.", "Change that password, and use an encrypted way to sign in. If you use it elsewhere too, change it there as well."),
        "Web servers": ("The server answered that something was wrong. It is nearly always on their side.", "Try again later. Errors that start with 4 mean that the page is gone or that you have to sign in."),
        "Undelivered": ("A router or another device said that it could not pass on what was sent.", "Check the VPN and the network settings if something does not work."),
        "VPN": ("The VPN asks its server for a new key, and gets no answer.", "Turn the VPN off and on. If it still does not answer, the network you are on may be blocking it."),
        "Known names": ("The sites are on public lists, which are sometimes wrong.", "If they are known for phishing or malware, close the page or the app, and change passwords you typed in there. Trackers do no harm to the Mac."),
        "Unknown names": ("Names were looked up that do not exist. Browsers try some on purpose, and a mistyped address does the same. Some malware tries made-up names until one answers.", "Nothing, unless there are many that look random and keep coming. Then ask an assistant to look for signs of intrusion, or quit one app at a time to find out which it is."),
        "Local network": ("Two devices say that they have the same address. One may be set up wrong, or may answer for another that sleeps. Someone who wants to listen in does the same.", "Compare with the address of the router, which is printed on it or shown in its settings. On a network that is not yours, use a VPN."),
        "Protection": ("macOS guards its innermost part, the kernel. Mother gets all it knows from there, so someone who has got in could also hide from Mother.", "Choose one of the lines and look it up. The level of protection is set in Startup Security Utility, in recovery."),
        "Interfaces": ("Packets are lost or damaged already between the Mac and the router or the cable.", "Try another cable or port, or move closer to the router."),
        "What is new": ("Mother remembers which programs, ports, devices and settings it has seen, and tells when there is something else.", "Choose one of the lines to see what it means."),
        "Data in lookups": ("Data can be hidden in the names that are looked up, as those are let through nearly everywhere. Some security products do the same for good reasons.", "Find out which app it is by quitting one at a time. If you use a security product or an ad blocker, ask its maker first."),
        "Unusual IP traffic": ("Large ping payloads, raw IP protocols outside TCP and UDP, or unusual link-layer EtherTypes can carry traffic past normal socket monitoring. VPN tunnels, hardware tools and network diagnostics also use them.", "Check which program or VPN is running, and whether any process has direct access to the network card. If you did not start a tunnel, diagnostic or ping test, look closer."),
        "DNS bypass": ("An app sent DNS lookups over its own encrypted channel instead of asking macOS, which hides what names it looks up from Mother and DNS filters.", "Nothing, if it is a privacy tool or VPN you chose. Otherwise inspect the app to see why it hides its lookups."),
        "Name mismatch": ("The name asked for during encryption did not match what DNS returned for that address. Domain fronting and spoofed server names look like this, as can shared CDNs.", "Inspect the connection and the app. If it is not a familiar CDN or proxy, look closer."),
        "Network scanning": ("One program tried many ports or many local addresses within a minute. Compromised tools scan the local network to find open services on nearby devices.", "Nothing, if you ran a network scanner or discovery tool yourself. Otherwise quit the program and check where it came from."),
    ]

    // MARK: - What is known

    /// What the parts of macOS that use the network are for. Only used when Apple has signed them, as anyone can take the name.
    static let partsOfMacOS: [String: String] = [
        "mDNSResponder": "Looks up names of sites for all apps, and finds printers and other devices nearby.",
        "nsurlsessiond": "Fetches and sends things in the background for other apps, so the app that wanted it is not always known.",
        "trustd": "Checks that certificates are still valid, for all apps.",
        "apsd": "Receives notifications for all apps. It always keeps a connection open to Apple.",
        "cloudd": "Keeps what apps save in iCloud the same on all your devices.",
        "bird": "Keeps the files in iCloud Drive the same on all your devices.",
        "fileproviderd": "Fetches files from iCloud Drive and other cloud storage when you open them.",
        "rapportd": "Finds your other Apple devices nearby, for things like Handoff and unlocking with the watch.",
        "sharingd": "Takes care of AirDrop, Handoff and sharing with devices nearby.",
        "identityservicesd": "Signs you in to iMessage and FaceTime, and passes on messages between your devices.",
        "imagent": "Receives messages for Messages.",
        "callservicesd": "Takes care of calls from FaceTime and your iPhone.",
        "avconferenced": "Carries sound and picture in FaceTime.",
        "akd": "Signs you in to your Apple Account.",
        "accountsd": "Keeps track of the accounts you are signed in to.",
        "softwareupdated": "Looks for new versions of macOS and downloads them.",
        "mobileassetd": "Downloads extras for macOS, such as voices, fonts, dictionaries and models.",
        "appstoreagent": "Downloads and updates apps from the App Store.",
        "appstored": "Downloads and updates apps from the App Store.",
        "storeaccountd": "Keeps you signed in to the App Store.",
        "amsaccountsd": "Keeps you signed in to the App Store and Apple's other shops.",
        "amsengagementd": "Fetches offers and messages for the App Store and Apple's services.",
        "promotedcontentd": "Fetches advertising for the App Store and Apple News.",
        "adprivacyd": "Takes care of the settings for Apple's own advertising.",
        "triald": "Fetches settings with which Apple tries out features.",
        "locationd": "Finds out where the Mac is, for the apps you allow.",
        "geod": "Fetches maps and places for all apps.",
        "com.apple.geod": "Fetches maps and places for all apps.",
        "searchpartyd": "Helps to find lost devices, yours and those of others, in the Find My network.",
        "findmydeviced": "Makes it possible to find this Mac with Find My.",
        "findmylocateagent": "Shows where people and devices are in Find My.",
        "syncdefaultsd": "Keeps settings the same on all your devices.",
        "photolibraryd": "Takes care of the library in Photos.",
        "photoanalysisd": "Recognises people and things in Photos, on this Mac.",
        "cloudphotod": "Keeps Photos the same on all your devices.",
        "CalendarAgent": "Keeps Calendar up to date.",
        "calaccessd": "Keeps Calendar up to date.",
        "remindd": "Keeps Reminders up to date.",
        "dataaccessd": "Fetches calendars, contacts and notes from accounts such as Exchange and Google.",
        "contactsd": "Keeps Contacts up to date.",
        "maild": "Fetches mail in the background.",
        "weatherd": "Fetches the weather.",
        "newsd": "Fetches articles for Apple News.",
        "parsecd": "Fetches suggestions from the internet when you search with Spotlight, Siri and Safari.",
        "assistantd": "Takes care of what you ask Siri.",
        "privatecloudcomputed": "Sends what Apple Intelligence cannot do on the Mac to Apple's own servers.",
        "homed": "Controls devices in Home.",
        "ControlCenter": "The menu bar and Control Center. It also receives AirPlay from other devices, and has ports open for that.",
        "AirPlayXPCHelper": "Sends sound and picture to other devices with AirPlay.",
        "timed": "Sets the clock.",
        "netbiosd": "Finds Windows computers and shared folders on the local network.",
        "screensharingd": "Lets others see and control this Mac, if you have turned on Screen Sharing.",
        "ARDAgent": "Lets an administrator control this Mac, if you have turned on Remote Management.",
        "sshd": "Lets others sign in to this Mac from a terminal, if you have turned on Remote Login.",
        "sshd-session": "Someone is signed in to this Mac from a terminal, as Remote Login is turned on.",
        "ssh": "Signs in to other computers from a terminal. Git uses it too.",
        "curl": "Fetches things from the internet for scripts and from the terminal.",
        "configd": "Takes care of the network settings, and asks the router for an address.",
        "networkserviceproxy": "Hides your address from sites, as part of iCloud Private Relay.",
        "neagent": "Runs VPNs and filters that other apps have added.",
        "nesessionmanager": "Runs VPNs and filters that other apps have added.",
        "syspolicyd": "Asks Apple whether a new app is known to be harmful before it is opened.",
        "XProtectUpdateService": "Fetches new descriptions of malware for the protection in macOS.",
        "analyticsd": "Collects reports on how macOS works, which are sent to Apple if you have allowed it.",
        "SubmitDiagInfo": "Sends crash reports to Apple, if you have allowed it.",
        "symptomsd": "Measures how well the network works.",
        "WiFiAgent": "Takes care of the Wi-Fi menu.",
        "com.apple.WebKit.Networking": "Fetches web pages for Safari and for other apps that show pages.",
        "com.apple.Safari.SafeBrowsing.Service": "Fetches lists of harmful sites, so that Safari can warn you.",
        "backupd": "Makes backups with Time Machine.",
        "itunescloudd": "Keeps the library in Music the same on all your devices.",
        "gamed": "Takes care of Game Center.",
        "passd": "Takes care of Wallet and Apple Pay.",
        "replicatord": "Passes on small things such as widgets and notifications between your devices.",
        "remotepairingd": "Connects to iPhones and other devices that you develop apps for.",
        "AssetCache": "Saves updates and iCloud files for other Apple devices on the network, if you have turned on Content Caching.",
        "mediaremoted": "Lets other devices control what is playing.",
    ]
}

extension Kind {
    /// In one sentence, for someone who does not know the word.
    var meaning: String {
        switch self {
        case .telemetry: "It receives reports on how apps run and when they fail, rather than anything you have asked for."
        case .analytics: "It measures how an app or a site is used, for those who made it."
        case .advertising: "It shows advertising, or follows what you do to choose it."
        case .ai: "It runs AI models. What you write to it is sent there."
        case .development: "It is used by those who write software, for code, packages and tests."
        case .communication: "It is for messages, calls or mail."
        case .social: "It is social media. Other sites also fetch buttons and pictures from there, and can be followed that way."
        case .media: "It is for music, video or pictures."
        case .games: "It is for games."
        case .storage: "It stores files, such as backups and shared folders."
        case .work: "It is a tool for work, such as documents, planning or customers."
        case .identity: "It is used for signing in."
        case .security: "It is for security, such as checking certificates or looking for malware."
        case .remote: "It is for controlling computers from far away. Be sure that you know who uses it."
        case .updates: "It is where apps look for new versions."
        case .system: "It is used by macOS itself or by other systems, for things that happen in the background."
        case .network: "It keeps the network going, such as looking up names or setting the clock."
        case .delivery: "It hands out pages, pictures and files for many sites, from a place close to you. Whose they are is not known."
        case .cloud: "It is rented out to anyone, so it does not say who is behind it."
        case .finance: "It is for payments or banking."
        case .shopping: "It is for shopping."
        case .news: "It is for news."
        case .search: "It is for searching the web."
        case .home: "It is for lamps, cameras and other smart devices."
        }
    }
}
