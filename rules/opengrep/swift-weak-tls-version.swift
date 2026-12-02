// Annotated test file for swift-weak-tls-version. Deliberately vulnerable: do not run.
import Foundation
import Network
import NIOSSL

func legacySession() -> URLSession {
    let config = URLSessionConfiguration.default
    // ruleid: swift-weak-tls-version
    config.tlsMinimumSupportedProtocolVersion = .TLSv10
    return URLSession(configuration: config)
}

func legacyNetwork() -> NWParameters {
    let tls = NWProtocolTLS.Options()
    // ruleid: swift-weak-tls-version
    sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv11)
    return NWParameters(tls: tls)
}

func legacyNIO() -> TLSConfiguration {
    var config = TLSConfiguration.makeClientConfiguration()
    // ruleid: swift-weak-tls-version
    config.minimumTLSVersion = .tlsv1
    return config
}

func modern() -> URLSession {
    let config = URLSessionConfiguration.default
    // ok: swift-weak-tls-version
    config.tlsMinimumSupportedProtocolVersion = .TLSv12
    var nio = TLSConfiguration.makeClientConfiguration()
    // ok: swift-weak-tls-version
    nio.minimumTLSVersion = .tlsv13
    return URLSession(configuration: config)
}
