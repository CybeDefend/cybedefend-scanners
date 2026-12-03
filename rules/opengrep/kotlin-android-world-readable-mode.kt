// Annotated test file for kotlin-android-world-readable-mode. Deliberately vulnerable: do not run.
package com.example.storage

import android.content.Context

class Storage(private val ctx: Context) {
    fun save() {
        // ruleid: kotlin-android-world-readable-mode
        val out = ctx.openFileOutput("cache.json", Context.MODE_WORLD_READABLE)
        // ruleid: kotlin-android-world-readable-mode
        val prefs = ctx.getSharedPreferences("prefs", Context.MODE_WORLD_WRITEABLE)
        // ok: kotlin-android-world-readable-mode
        val safe = ctx.getSharedPreferences("prefs", Context.MODE_PRIVATE)
    }
}

class Storage2(private val ctx: Context) : Activity() {
    fun more() {
        // ruleid: kotlin-android-world-readable-mode
        val own = getSharedPreferences("own", MODE_WORLD_READABLE)
        // ok: kotlin-android-world-readable-mode
        val app = openFileOutput("log.txt", MODE_APPEND)
        // ok: kotlin-android-world-readable-mode
        val db = ctx.openOrCreateDatabase("x.db", Context.MODE_PRIVATE, null)
        // ok: kotlin-android-world-readable-mode
        val note = "MODE_WORLD_READABLE is deprecated"
    }
}

// --- Adversarial cases ---
class Round5Storage(private val context: Context) {
    fun privatePrefs() =
        // ok: kotlin-android-world-readable-mode
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    fun privateFile() =
        // ok: kotlin-android-world-readable-mode
        context.openFileOutput("cache.bin", MODE_PRIVATE)

    fun worldWritableFile() =
        // ruleid: kotlin-android-world-readable-mode
        context.openFileOutput("shared.bin", Context.MODE_WORLD_WRITEABLE)
}
