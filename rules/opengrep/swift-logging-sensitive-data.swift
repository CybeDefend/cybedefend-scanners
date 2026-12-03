// Annotated test file for swift-logging-sensitive-data. Deliberately vulnerable: do not run.
import Foundation
import os

struct Credentials {
    var username: String
    var password: String
}

final class LoginService {
    let logger = Logger(subsystem: "com.example", category: "auth")

    func login(creds: Credentials, token: String, accessToken: String) {
        // ruleid: swift-logging-sensitive-data
        print("login \(creds.username) with \(creds.password)")
        // ruleid: swift-logging-sensitive-data
        print(token)
        // ruleid: swift-logging-sensitive-data
        NSLog("refresh with %@", accessToken)
        // ruleid: swift-logging-sensitive-data
        os_log("token: %{public}@", log: .default, type: .info, token)
        // ruleid: swift-logging-sensitive-data
        logger.info("got token \(accessToken, privacy: .public)")
        // ruleid: swift-logging-sensitive-data
        debugPrint("bearer \(self.currentAccessToken)")

        // ok: swift-logging-sensitive-data
        print("login \(creds.username)")
        // ok: swift-logging-sensitive-data
        print("token length \(token.count)")
        // ok: swift-logging-sensitive-data
        print("has token: \(token.isEmpty == false)")
        // os_log redacts %@ by default.
        // ok: swift-logging-sensitive-data
        os_log("token: %@", log: .default, type: .info, token)
        // Logger interpolations are private by default.
        // ok: swift-logging-sensitive-data
        logger.info("got token \(accessToken)")
        // ok: swift-logging-sensitive-data
        logger.info("got token \(accessToken, privacy: .private)")
        // ok: swift-logging-sensitive-data
        print("password reset requested")
        // ok: swift-logging-sensitive-data
        logger.error("Invalid password for \(creds.username, privacy: .public)")
    }

    var currentAccessToken: String { "" }
    var nextPageToken: String { "" }

    func paging() {
        // ok: swift-logging-sensitive-data
        print("next page \(nextPageToken)")
    }
}


// --- the log text itself labels the value ---
func logCardForm(numberField: UITextField, codeField: UITextField, vendorKey: String, total: Int) {
    // ruleid: swift-logging-sensitive-data
    NSLog("pinNo: %@", codeField.text ?? "")
    // ruleid: swift-logging-sensitive-data
    NSLog("card number: %@", numberField.text ?? "")
    // ruleid: swift-logging-sensitive-data
    print("encryption key is \(vendorKey)")
    // ok: swift-logging-sensitive-data
    print("spinner: \(total)")
    // ok: swift-logging-sensitive-data
    NSLog("shipping: %@", numberField.text ?? "")
    // ok: swift-logging-sensitive-data
    print("password field is empty")
    // ok: swift-logging-sensitive-data
    print("token refresh scheduled in \(total) s")
}
