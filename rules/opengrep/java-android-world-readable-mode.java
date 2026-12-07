// Annotated test file for java-android-world-readable-mode. Deliberately vulnerable: do not run.
package com.example.storage;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import java.io.FileOutputStream;

public class Storage extends Activity {
    void save(Context ctx) throws Exception {
        // ruleid: java-android-world-readable-mode
        FileOutputStream out = ctx.openFileOutput("cache.json", Context.MODE_WORLD_READABLE);
        // ruleid: java-android-world-readable-mode
        SharedPreferences prefs = ctx.getSharedPreferences("prefs", Context.MODE_WORLD_WRITEABLE);
        // ruleid: java-android-world-readable-mode
        SharedPreferences own = getSharedPreferences("own", MODE_WORLD_READABLE);
        // ok: java-android-world-readable-mode
        SharedPreferences safe = ctx.getSharedPreferences("prefs", Context.MODE_PRIVATE);
        // ok: java-android-world-readable-mode
        FileOutputStream app = openFileOutput("log.txt", MODE_APPEND);
    }
}

class Storage2 {
    void more(Context ctx) {
        // ruleid: java-android-world-readable-mode
        ctx.getDir("plugins", Context.MODE_WORLD_WRITEABLE);
        // ok: java-android-world-readable-mode
        ctx.openOrCreateDatabase("x.db", Context.MODE_PRIVATE, null);
        // ok: java-android-world-readable-mode
        String note = "MODE_WORLD_READABLE is deprecated";
    }
}
