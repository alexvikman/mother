import Foundation
import MotherCore

/// The real traffic on this Mac, as events. It can watch but not block.
public struct KernelCapture {
    /// Seconds between readings. Short connections are reported by the kernel anyway, so this only decides how fresh numbers are.
    public static let step = 0.5

    private let statistics: KernelStatistics
    private let engine = PacketEngine()
    private var assembler: FlowAssembler
    private var annotator: Annotator
    /// When the databases of countries and owners were made. Nil when there is none.
    public let countriesFrom: Date?, ownersFrom: Date?
    /// Milliseconds by country, see `Distances`.
    public let leastLatency: [String: Double]
    private var reader = InterfaceReader()

    public init() throws {
        assembler = FlowAssembler(start: KernelStatistics.now)
        let countries = AddressBook.countries, owners = AddressBook.owners
        countriesFrom = countries?.built
        ownersFrom = owners?.built
        leastLatency = countries == nil ? [:] : Distances.leastLatency()
        annotator = Annotator { Place(country: countries?.country(of: $0) ?? "", owner: owners?.owner(of: $0) ?? "") }
        statistics = try KernelStatistics()
    }

    /// `news` is added to what the packet engine says, for trying things out without it.
    public mutating func poll(adding news: [PacketNews] = []) -> [FlowEvent] {
        let sockets = statistics.poll()
        return annotator.take(assembler.take(sockets.readings, removed: sockets.removed), engine.drain() + news, time: KernelStatistics.now)
    }

    public var listeners: [Listener] { Array(assembler.listeners.values) }
    public mutating func readInterfaces() -> [InterfaceReading] { reader.read() }

    public var packets: PacketEngine.State { engine.state }
    public var hasHelper: Bool { engine.isInstalled }
    /// For when Mother starts: asks for the password at once if it is needed and has not been refused.
    public func offerHelper() { engine.offer() }
    /// macOS asks for an administrator's password if the helper has to be installed.
    public func readPackets() { engine.start() }
    public func installHelper() { engine.install() }
    public func removeHelper() { engine.remove() }
}
