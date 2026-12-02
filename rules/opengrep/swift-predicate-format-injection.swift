// Annotated test file for swift-predicate-format-injection. Deliberately vulnerable: do not run.
import CoreData
import Foundation

final class NoteStore {
    func search(_ text: String) -> NSFetchRequest<NSManagedObject> {
        let request = NSFetchRequest<NSManagedObject>(entityName: "Note")
        // ruleid: swift-predicate-format-injection
        request.predicate = NSPredicate(format: "title CONTAINS[cd] '\(text)'")
        return request
    }

    func byOwner(_ owner: String) -> NSPredicate {
        // ruleid: swift-predicate-format-injection
        return NSPredicate(format: "owner == '" + owner + "' AND deleted == NO")
    }

    func byField(_ field: String, value: String) -> NSPredicate {
        let format = "\(field) == %@"
        // A format held in a variable is not followed.
        // todoruleid: swift-predicate-format-injection
        return NSPredicate(format: format, value)
    }

    func inline(_ field: String, value: String) -> NSPredicate {
        // ruleid: swift-predicate-format-injection
        return NSPredicate(format: "\(field) == %@", value)
    }

    func safe(_ text: String) -> NSPredicate {
        // ok: swift-predicate-format-injection
        return NSPredicate(format: "title CONTAINS[cd] %@", text)
    }

    func safeKey(_ key: String, _ value: String) -> NSPredicate {
        // ok: swift-predicate-format-injection
        return NSPredicate(format: "%K == %@", key, value)
    }

    func keyPath(_ value: String) -> NSPredicate {
        // ok: swift-predicate-format-injection
        return NSPredicate(format: "\(#keyPath(Note.title)) == %@", value)
    }

    func constant() -> NSPredicate {
        // ok: swift-predicate-format-injection
        return NSPredicate(format: "deleted == NO AND archived == NO")
    }

    func escapedQuote(_ value: String) -> NSPredicate {
        // ok: swift-predicate-format-injection
        return NSPredicate(format: "title == \"draft\" AND owner == %@", value)
    }
}
