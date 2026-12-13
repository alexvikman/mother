import AppKit

/// Tells when nobody is looking at the Mac: the screen is locked or off, or someone else is logged in.
@MainActor
final class Presence {
    private enum Reason { case locked, asleep, otherUser }
    private var reasons: Set<Reason> = []
    private let onChange: (_ isAway: Bool) -> Void

    init(onChange: @escaping (Bool) -> Void) {
        self.onChange = onChange
        func listen(_ center: NotificationCenter, _ name: Notification.Name, _ reason: Reason, _ isAway: Bool) {
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in MainActor.assumeIsolated { self?.set(reason, isAway) } }
        }
        let workspace = NSWorkspace.shared.notificationCenter, others = DistributedNotificationCenter.default()
        listen(others, .init("com.apple.screenIsLocked"), .locked, true)
        listen(others, .init("com.apple.screenIsUnlocked"), .locked, false)
        listen(workspace, NSWorkspace.screensDidSleepNotification, .asleep, true)
        listen(workspace, NSWorkspace.screensDidWakeNotification, .asleep, false)
        listen(workspace, NSWorkspace.sessionDidResignActiveNotification, .otherUser, true)
        listen(workspace, NSWorkspace.sessionDidBecomeActiveNotification, .otherUser, false)
    }

    private func set(_ reason: Reason, _ isTrue: Bool) {
        let before = reasons.isEmpty
        if isTrue { reasons.insert(reason) } else { reasons.remove(reason) }
        if reasons.isEmpty != before { onChange(!reasons.isEmpty) }
    }
}
