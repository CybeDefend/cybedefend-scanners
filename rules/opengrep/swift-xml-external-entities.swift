// Annotated test file for swift-xml-external-entities. Deliberately vulnerable: do not run.
import Foundation

final class FeedLoader: NSObject, XMLParserDelegate {
    func parse(_ data: Data) -> Bool {
        let parser = XMLParser(data: data)
        parser.delegate = self
        // ruleid: swift-xml-external-entities
        parser.shouldResolveExternalEntities = true
        return parser.parse()
    }

    func parseURL(_ url: URL) -> Bool {
        guard let parser = XMLParser(contentsOf: url) else { return false }
        // ok: swift-xml-external-entities
        parser.shouldResolveExternalEntities = false
        // ok: swift-xml-external-entities
        parser.shouldProcessNamespaces = true
        return parser.parse()
    }

    func defaults(_ data: Data) -> Bool {
        // ok: swift-xml-external-entities
        let parser = XMLParser(data: data)
        return parser.parse()
    }

    func fromSelf(_ data: Data) -> Bool {
        let p = XMLParser(data: data)
        // ruleid: swift-xml-external-entities
        p.shouldResolveExternalEntities = true
        // ok: swift-xml-external-entities
        let enabled = p.shouldResolveExternalEntities == true
        return enabled && p.parse()
    }

    func optional(_ url: URL) -> Bool {
        let parser = XMLParser(contentsOf: url)
        // ruleid: swift-xml-external-entities
        parser?.shouldResolveExternalEntities = true
        return parser?.parse() ?? false
    }

    func member(_ data: Data) {
        self.xmlParser = XMLParser(data: data)
        // ruleid: swift-xml-external-entities
        self.xmlParser.shouldResolveExternalEntities = true
        // ok: swift-xml-external-entities
        self.xmlParser.shouldReportNamespacePrefixes = true
    }

    func comment() {
        // Never set shouldResolveExternalEntities = true on untrusted input.
        // ok: swift-xml-external-entities
        let note = "shouldResolveExternalEntities = true"
        print(note)
    }

    var xmlParser: XMLParser!
}


// --- adversarial cases ---
func parseFeed(_ data: Data, delegate: XMLParserDelegate) {
    let parser = XMLParser(data: data)
    // ok: swift-xml-external-entities
    parser.shouldResolveExternalEntities = false
    // ok: swift-xml-external-entities
    parser.shouldProcessNamespaces = true
    parser.delegate = delegate
    parser.parse()
}

func parseTrustedFeed(_ data: Data) {
    let parser = XMLParser(data: data)
    // ruleid: swift-xml-external-entities
    parser.shouldResolveExternalEntities = true
    parser.parse()
}
