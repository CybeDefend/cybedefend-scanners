// Annotated test file for java-android-pending-intent-implicit-mutable. Deliberately vulnerable: do not run.
package com.example.notify;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

public class Notifier {
    static final String ACTION_OPEN = "com.example.OPEN";

    PendingIntent implicitNoFlags(Context ctx) {
        Intent intent = new Intent(ACTION_OPEN);
        // ruleid: java-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, 0);
    }

    PendingIntent implicitUpdate(Context ctx) {
        Intent intent = new Intent("com.example.SYNC");
        intent.putExtra("id", 1);
        // ruleid: java-android-pending-intent-implicit-mutable
        PendingIntent pi = PendingIntent.getBroadcast(ctx, 1, intent, PendingIntent.FLAG_UPDATE_CURRENT);
        return pi;
    }

    PendingIntent implicitMutable(Context ctx) {
        // ruleid: java-android-pending-intent-implicit-mutable
        return PendingIntent.getService(ctx, 2, new Intent(ACTION_OPEN), PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    PendingIntent immutable(Context ctx) {
        Intent intent = new Intent(ACTION_OPEN);
        // ok: java-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    PendingIntent explicitClass(Context ctx) {
        Intent intent = new Intent(ctx, MainActivity.class);
        // ok: java-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, 0);
    }

    PendingIntent explicitPackage(Context ctx) {
        Intent intent = new Intent(ACTION_OPEN);
        intent.setPackage(ctx.getPackageName());
        // ok: java-android-pending-intent-implicit-mutable
        return PendingIntent.getBroadcast(ctx, 0, intent, 0);
    }

    PendingIntent computedFlags(Context ctx, int flags) {
        Intent intent = new Intent(ACTION_OPEN);
        // ok: java-android-pending-intent-implicit-mutable
        return PendingIntent.getActivity(ctx, 0, intent, flags);
    }
}
