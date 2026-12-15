import AppKit
import MotherCore
import UserNotifications

/// Tells what is new through macOS, also when the window is closed.
@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    /// What the user can turn off. What the user has asked for is always told about.
    enum Topic: String, CaseIterable {
        case apps = "NotifiesApps", devices = "NotifiesDevices", settings = "NotifiesSettings", harmful = "NotifiesHarmful", unusual = "NotifiesUnusual", crowded = "NotifiesCrowded"
        var isOn: Bool {
            get { UserDefaults.standard.object(forKey: rawValue) as? Bool ?? true }
            nonmutating set { UserDefaults.standard.set(newValue, forKey: rawValue) }
        }
        init?(_ kind: Alert.Kind) {
            switch kind {
            case .app, .changed, .port, .packets, .threat: self = .apps
            case .device: self = .devices
            case .settings, .protection: self = .settings
            case .harmful: self = .harmful
            case .unusual: self = .unusual
            case .crowded: self = .crowded
            case .limit, .wanted: return nil
            }
        }
    }

    private let center: UNUserNotificationCenter
    /// Opens Mother and shows what it was about.
    private let open: (Alert?) -> Void
    private var waiting: [Alert] = []
    /// Those that can be clicked, by the name of the notification.
    private var sent: [(id: String, alert: Alert?)] = []
    private(set) var isDenied = false

    /// Only an app in a bundle has a place among the notifications.
    init?(open: @escaping (Alert?) -> Void) {
        guard Bundle.main.bundleIdentifier != nil, Bundle.main.bundleURL.pathExtension == "app" else { return nil }
        center = .current()
        self.open = open
        super.init()
        center.delegate = self
        look()
    }

    /// Whether the user has said no in System Settings.
    func look() {
        Task { [weak self] in
            let status = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
            self?.isDenied = status == .denied
        }
    }

    func tell(_ alerts: [Alert]) {
        let wanted = alerts.filter { Topic($0.kind)?.isOn ?? true }
        guard !wanted.isEmpty else { return }
        waiting += wanted
        guard waiting.count == wanted.count else { return }
        // An installer can start many programs at once.
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(3))
            await self?.send()
        }
    }

    private func send() async {
        let alerts = waiting
        waiting = []
        guard !alerts.isEmpty else { return }
        // The first time, this is when macOS asks the user.
        guard (try? await center.requestAuthorization(options: [.alert])) == true else { isDenied = true; return }
        isDenied = false
        if alerts.count <= 3 { for alert in alerts { await send(alert.title, alert.text, alert) } }
        else { await send("\(alerts.count) things are new", alerts.prefix(4).map(\.title).joined(separator: "\n") + (alerts.count > 4 ? "\n…" : ""), nil) }
    }

    private func send(_ title: String, _ text: String, _ alert: Alert?) async {
        let content = UNMutableNotificationContent(), id = UUID().uuidString
        content.title = title
        content.body = text
        sent = sent.suffix(99) + [(id, alert)]
        try? await center.add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }

    // What is new is also shown in Mother, but not where the eyes are.
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions { [.banner, .list] }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let id = response.notification.request.identifier
        await MainActor.run { open(sent.first { $0.id == id }?.alert) }
    }
}
