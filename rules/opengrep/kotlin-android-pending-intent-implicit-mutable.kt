// Annotated test file for kotlin-android-pending-intent-implicit-mutable. Deliberately vulnerable: do not run.
package com.example.android

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent

class Notifications(private val ctx: Context) {
    companion object {
        const val ACTION_OPEN = "com.example.OPEN"
    }

    fun implicitNoFlags(): PendingIntent {
        val intent = Intent(ACTION_OPEN)
        // ruleid: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, 0)
    }

    fun implicitUpdate(): PendingIntent {
        val intent = Intent("com.example.SYNC")
        intent.putExtra("id", 1)
        // ruleid: kotlin-android-pending-intent-implicit-mutable
        val pi = PendingIntent.getBroadcast(ctx, 1, intent, PendingIntent.FLAG_UPDATE_CURRENT)
        return pi
    }

    // ruleid: kotlin-android-pending-intent-implicit-mutable
    fun implicitMutable(): PendingIntent = PendingIntent.getService(ctx, 2, Intent(ACTION_OPEN), PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    fun applied(): PendingIntent {
        val intent = Intent(ACTION_OPEN).apply {
            putExtra("id", 7)
        }
        // ruleid: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 3, intent, PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun inlineApplied(): PendingIntent =
        // ruleid: kotlin-android-pending-intent-implicit-mutable
        PendingIntent.getBroadcast(ctx, 4, Intent(ACTION_OPEN).apply { putExtra("id", 8) }, PendingIntent.FLAG_MUTABLE)

    // --- negatives ---

    fun immutable(): PendingIntent {
        val intent = Intent(ACTION_OPEN)
        // ok: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun explicitClass(): PendingIntent {
        val intent = Intent(ctx, MainActivity::class.java)
        // ok: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun explicitPackage(): PendingIntent {
        val intent = Intent(ACTION_OPEN)
        intent.setPackage(ctx.packageName)
        // ok: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getBroadcast(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun explicitPackageProperty(): PendingIntent {
        val intent = Intent(ACTION_OPEN)
        intent.`package` = ctx.packageName
        // ok: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getBroadcast(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun appliedComponent(): PendingIntent {
        val intent = Intent(ACTION_OPEN).apply {
            component = ComponentName(ctx, Receiver::class.java)
        }
        // ok: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getBroadcast(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)
    }

    fun appliedPackage(): PendingIntent =
        // ok: kotlin-android-pending-intent-implicit-mutable
        PendingIntent.getBroadcast(ctx, 0, Intent(ACTION_OPEN).apply { setPackage(ctx.packageName) }, PendingIntent.FLAG_UPDATE_CURRENT)

    fun computedFlags(flags: Int): PendingIntent {
        val intent = Intent(ACTION_OPEN)
        // ok: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, flags)
    }

    fun copiedIntent(source: Intent): PendingIntent {
        val intent = Intent(source)
        // ok: kotlin-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
