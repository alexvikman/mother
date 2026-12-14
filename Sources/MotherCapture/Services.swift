import Foundation
import MotherCore

extension ServiceBook {
    /// What Mother knows about hosts from the start. Nothing is fetched, as the files come with the app.
    public static let standard: ServiceBook = {
        var book = ServiceBook()
        for name in ["services", "kinds"] {
            if let file = resource(name) { book.add(String(decoding: file, as: UTF8.self)) }
        }
        return book
    }()
}

extension Makers {
    public static let standard = Makers(resource("makers") ?? Data())
}

/// Beside the app's other resources, or where it is when Mother has just been built.
private func resource(_ name: String) -> Data? {
    let built = URL(filePath: FileManager.default.currentDirectoryPath).appending(path: "Resources/\(name).txt")
    let places = [Bundle.main.resourceURL?.appending(path: "\(name).txt"), built].compactMap { $0 }
    return places.lazy.compactMap { try? Data(contentsOf: $0, options: .mappedIfSafe) }.first
}
