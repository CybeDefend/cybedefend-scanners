// Annotated test file for java-android-log-sensitive-data. Deliberately vulnerable: do not run.
package com.example.auth;

import android.util.Log;
import timber.log.Timber;

public class LoginManager {
    private static final String TAG = "Login";
    private String accessToken;

    void login(String user, String password, Session session) {
        // ruleid: java-android-log-sensitive-data
        Log.d(TAG, "login " + user + " / " + password);
        // ruleid: java-android-log-sensitive-data
        Log.i(TAG, "token=" + session.getAccessToken());
        // ruleid: java-android-log-sensitive-data
        Log.v(TAG, String.format("refresh %s", session.refreshToken));
        // ruleid: java-android-log-sensitive-data
        Timber.d("Got token %s", accessToken);
        // ruleid: java-android-log-sensitive-data
        android.util.Log.w(TAG, apiKey());
    }

    void safe(String user, String password, Session session) {
        // ok: java-android-log-sensitive-data
        Log.d(TAG, "login " + user);
        // ok: java-android-log-sensitive-data
        Log.d(TAG, "password length ok: " + (password.length() >= 12));
        // ok: java-android-log-sensitive-data
        Log.d(TAG, "has token: " + (session.getAccessToken() != null));
        // ok: java-android-log-sensitive-data
        Log.e(TAG, "invalid password for user " + user);
        // ok: java-android-log-sensitive-data
        Log.d(TAG, "token missing", new IllegalStateException());
        if (BuildConfig.DEBUG) {
            // ok: java-android-log-sensitive-data
            Log.d(TAG, "debug token " + accessToken);
        }
    }

    String apiKey() { return "k"; }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_android_log_sensitive_data {

    void log(String password) {
        // ruleid: java-android-log-sensitive-data
        android.util.Log.d("Auth", "password=" + password);
        // ok: java-android-log-sensitive-data
        android.util.Log.d("Auth", "login ok");
    }
}
