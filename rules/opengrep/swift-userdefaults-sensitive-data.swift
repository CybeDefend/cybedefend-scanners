// Annotated test file for swift-userdefaults-sensitive-data. Deliberately vulnerable: do not run.
import Foundation
import SwiftUI

final class Session {
    let defaults = UserDefaults.standard

    func store(accessToken: String, password: String, response: LoginResponse) {
        // ruleid: swift-userdefaults-sensitive-data
        UserDefaults.standard.set(accessToken, forKey: "accessToken")
        // ruleid: swift-userdefaults-sensitive-data
        defaults.set(password, forKey: "user_password")
        // ruleid: swift-userdefaults-sensitive-data
        UserDefaults(suiteName: "group.example")!.set(response.refreshToken, forKey: "refresh")
        // ruleid: swift-userdefaults-sensitive-data
        defaults.setValue(response.value, forKey: "api_key")
    }

    func preferences(username: String) {
        // ok: swift-userdefaults-sensitive-data
        UserDefaults.standard.set(username, forKey: "lastUsername")
        // ok: swift-userdefaults-sensitive-data
        UserDefaults.standard.set(true, forKey: "hasSeenPasswordPrompt")
        // ok: swift-userdefaults-sensitive-data
        defaults.set(Date(), forKey: "tokenExpirationDate")
        // ok: swift-userdefaults-sensitive-data
        defaults.set(3, forKey: "passwordAttempts")
        // ok: swift-userdefaults-sensitive-data
        defaults.set(nil, forKey: "authToken")
        // ok: swift-userdefaults-sensitive-data
        defaults.set(true, forKey: "isPasscodeEnabled")
    }

    func keychain(token: String) {
        // ok: swift-userdefaults-sensitive-data
        KeychainStore.shared.set(token, forKey: "authToken")
    }
}

struct SettingsView: View {
    // ruleid: swift-userdefaults-sensitive-data
    @AppStorage("apiKey") var apiKey: String = ""
    // ok: swift-userdefaults-sensitive-data
    @AppStorage("showTokenHints") var showHints: Bool = true

    var body: some View { Text("") }
}


// --- PIN keys ---
func storePin(code: String, pinned: [String]) {
    // ruleid: swift-userdefaults-sensitive-data
    UserDefaults.standard.set(code, forKey: "PIN")
    // ruleid: swift-userdefaults-sensitive-data
    UserDefaults.standard.set(code, forKey: "user_pin")
    // ok: swift-userdefaults-sensitive-data
    UserDefaults.standard.set(pinned, forKey: "pinnedChats")
    // ok: swift-userdefaults-sensitive-data
    UserDefaults.standard.set(code, forKey: "spinnerStyle")
    // ok: swift-userdefaults-sensitive-data
    UserDefaults.standard.set(true, forKey: "PIN")
}
