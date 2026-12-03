// Annotated test file for swift-tls-verification-disabled. Deliberately vulnerable: do not run.
import Foundation
import Alamofire
import NIOSSL
import AsyncHTTPClient

final class TrustAll: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        // ruleid: swift-tls-verification-disabled
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}

final class TrustAllHost: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        if challenge.protectionSpace.host == "staging.example.com" {
            // A host check does not validate the certificate.
            // ruleid: swift-tls-verification-disabled
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        // ok: swift-tls-verification-disabled
        completionHandler(.performDefaultHandling, nil)
    }
}

final class AsyncTrustAll: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        // ruleid: swift-tls-verification-disabled
        return (.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}

final class Evaluated: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        if SecTrustEvaluateWithError(trust, nil) {
            // ok: swift-tls-verification-disabled
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

final class Pinned: NSObject, URLSessionDelegate {
    let pins: Set<Data> = []

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust, SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard matchesPin(trust) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        // ok: swift-tls-verification-disabled
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func matchesPin(_ trust: SecTrust) -> Bool { true }
}

func clients() throws {
    var tls = TLSConfiguration.makeClientConfiguration()
    // ruleid: swift-tls-verification-disabled
    tls.certificateVerification = .none
    // ok: swift-tls-verification-disabled
    tls.certificateVerification = .fullVerification
    // ruleid: swift-tls-verification-disabled
    let lax = TLSConfiguration.makeClientConfiguration(certificateVerification: .none)
    _ = lax
    let manager = ServerTrustManager(evaluators: [
        // ruleid: swift-tls-verification-disabled
        "dev.example.com": DisabledTrustEvaluator(),
        // ok: swift-tls-verification-disabled
        "api.example.com": PinnedCertificatesTrustEvaluator(),
    ])
    _ = manager
}

func basicAuth(challenge: URLAuthenticationChallenge, completionHandler: (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    // ok: swift-tls-verification-disabled
    completionHandler(.useCredential, URLCredential(user: "u", password: "p", persistence: .forSession))
}


// --- adversarial cases ---
final class PinnedDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust else {
            // ok: swift-tls-verification-disabled
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        // ok: swift-tls-verification-disabled
        completionHandler(.performDefaultHandling, nil)
        _ = trust
    }
}

final class AcceptAnythingDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let trust = challenge.protectionSpace.serverTrust {
            // ruleid: swift-tls-verification-disabled
            completionHandler(.useCredential, URLCredential(trust: trust))
        }
    }
}

func legacyPolicy(manager: AFHTTPSessionManager) {
    // ruleid: swift-tls-verification-disabled
    manager.securityPolicy.allowInvalidCertificates = true
    // ruleid: swift-tls-verification-disabled
    manager.securityPolicy.validatesDomainName = false
    // ok: swift-tls-verification-disabled
    manager.securityPolicy.allowInvalidCertificates = false
    // ok: swift-tls-verification-disabled
    manager.securityPolicy.validatesDomainName = true
}
