// Annotated test file for kotlin-android-log-sensitive-data. Deliberately vulnerable: do not run.
package com.example.auth

import android.util.Log
import timber.log.Timber

class LoginManager {
    private var accessToken: String? = null

    fun login(user: String, password: String, session: Session) {
        // ruleid: kotlin-android-log-sensitive-data
        Log.d(TAG, "login $user / $password")
        // ruleid: kotlin-android-log-sensitive-data
        Log.i(TAG, "token=" + session.accessToken)
        // ruleid: kotlin-android-log-sensitive-data
        Timber.d("Got token %s", accessToken)
    }

    fun safe(user: String, password: String, session: Session) {
        // ok: kotlin-android-log-sensitive-data
        Log.d(TAG, "login $user")
        // ok: kotlin-android-log-sensitive-data
        Log.d(TAG, "password length: ${password.length}")
        // ok: kotlin-android-log-sensitive-data
        Log.d(TAG, "has token: ${session.accessToken != null}")
        // ok: kotlin-android-log-sensitive-data
        Log.e(TAG, "invalid password for $user")
        if (BuildConfig.DEBUG) {
            // ok: kotlin-android-log-sensitive-data
            Log.d(TAG, "debug token $accessToken")
        }
    }

    companion object { const val TAG = "Login" }
}
