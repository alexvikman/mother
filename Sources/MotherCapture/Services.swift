import Foundation
import MotherCore

extension ServiceBook {
    /// What Mother knows about hosts from the start. Nothing is fetched, as the files come with the app.
    public static let standard: ServiceBook = {
        var book = ServiceBook()
        for name in ["services", "kinds"] {
            let built = URL(filePath: FileManager.default.currentDirectoryPath).appending(path: "Resources/\(name).txt")
            let places = [Bundle.main.resourceURL?.appending(path: "\(name).txt"), built].compactMap { $0 }
            if let text = places.lazy.compactMap({ try? String(contentsOf: $0, encoding: .utf8) }).first { book.add(text) }
        }
        return book
    }()
}
