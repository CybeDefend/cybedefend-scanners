// Annotated test file for java-android-sqlite-injection. Deliberately vulnerable: do not run.
package com.example.notes;

import android.app.Activity;
import android.content.ContentProvider;
import android.content.ContentResolver;
import android.content.ContentUris;
import android.content.ContentValues;
import android.content.Intent;
import android.database.Cursor;
import android.database.DatabaseUtils;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteQueryBuilder;
import android.database.sqlite.SQLiteStatement;
import android.net.Uri;
import android.os.Bundle;
import android.text.TextUtils;
import android.widget.EditText;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public class NoteSearchActivity extends Activity {
    static final String TABLE = "notes";
    static final Set<String> ALLOWED_ORDERS = new HashSet<>(Arrays.asList("title", "created"));
    static final Map<String, String> SORT_COLUMNS = new HashMap<>();

    private SQLiteDatabase db;
    private EditText searchField;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String owner = getIntent().getStringExtra("owner");
        // ruleid: java-android-sqlite-injection
        Cursor c = db.rawQuery("SELECT * FROM notes WHERE owner = '" + owner + "'", null);
        c.close();
    }

    void deepLink() {
        Uri data = getIntent().getData();
        String tag = data.getQueryParameter("tag");
        String sql = "DELETE FROM notes WHERE tag = '" + tag + "'";
        // ruleid: java-android-sqlite-injection
        db.execSQL(sql);
    }

    void typed() {
        // ruleid: java-android-sqlite-injection
        Cursor c = db.rawQuery("SELECT title FROM notes WHERE title LIKE '%" + searchField.getText().toString() + "%'", null);
        c.close();
    }

    void selectionFromExtra(Intent incoming) {
        String folder = incoming.getStringExtra("folder");
        // ruleid: java-android-sqlite-injection
        db.query(TABLE, new String[] { "title" }, "folder = '" + folder + "'", null, null, null, null).close();
    }

    void orderFromExtra() {
        String order = getIntent().getStringExtra("order");
        // ruleid: java-android-sqlite-injection
        db.query(TABLE, null, "archived = 0", null, null, null, order).close();
    }

    void deleteFromExtra() {
        String title = getIntent().getStringExtra("title");
        // ruleid: java-android-sqlite-injection
        db.delete(TABLE, "title = '" + title + "'", null);
    }

    void compiled() {
        String name = getIntent().getExtras().getString("name");
        // ruleid: java-android-sqlite-injection
        SQLiteStatement st = db.compileStatement("UPDATE notes SET seen = 1 WHERE name = '" + name + "'");
        st.execute();
    }

    void formatted() {
        String name = getIntent().getStringExtra("name");
        String sql = String.format("SELECT * FROM notes WHERE name = '%s'", name);
        // ruleid: java-android-sqlite-injection
        db.rawQuery(sql, null).close();
    }

    void built() {
        String name = getIntent().getStringExtra("name");
        StringBuilder sb = new StringBuilder("SELECT * FROM notes WHERE name = '");
        sb.append(name);
        sb.append("'");
        // ruleid: java-android-sqlite-injection
        db.rawQuery(sb.toString(), null).close();
    }

    // --- safe twins ---

    void bound() {
        String owner = getIntent().getStringExtra("owner");
        // ok: java-android-sqlite-injection
        Cursor c = db.rawQuery("SELECT * FROM notes WHERE owner = ?", new String[] { owner });
        c.close();
    }

    void boundSelection() {
        String folder = getIntent().getStringExtra("folder");
        // ok: java-android-sqlite-injection
        db.query(TABLE, new String[] { "title" }, "folder = ?", new String[] { folder }, null, null, null).close();
    }

    void boundDelete() {
        String title = getIntent().getStringExtra("title");
        // ok: java-android-sqlite-injection
        db.delete(TABLE, "title = ?", new String[] { title });
    }

    void boundExec() {
        String tag = getIntent().getData().getQueryParameter("tag");
        // ok: java-android-sqlite-injection
        db.execSQL("DELETE FROM notes WHERE tag = ?", new Object[] { tag });
    }

    void escaped() {
        String owner = getIntent().getStringExtra("owner");
        String quoted = DatabaseUtils.sqlEscapeString(owner);
        // ok: java-android-sqlite-injection
        db.rawQuery("SELECT * FROM notes WHERE owner = " + quoted, null).close();
    }

    void numeric() {
        long id = Long.parseLong(getIntent().getStringExtra("id"));
        // ok: java-android-sqlite-injection
        db.execSQL("DELETE FROM notes WHERE _id = " + id);
    }

    void numericExtra() {
        long id = getIntent().getLongExtra("id", -1);
        // ok: java-android-sqlite-injection
        db.execSQL("DELETE FROM notes WHERE _id = " + id);
    }

    void allowlistedOrder() {
        String order = getIntent().getStringExtra("order");
        if (!ALLOWED_ORDERS.contains(order)) {
            return;
        }
        // ok: java-android-sqlite-injection
        db.query(TABLE, null, null, null, null, null, order).close();
    }

    void mappedOrder() {
        String order = SORT_COLUMNS.get(getIntent().getStringExtra("order"));
        // ok: java-android-sqlite-injection
        db.query(TABLE, null, null, null, null, null, order).close();
    }

    void digitsOnly() {
        String id = getIntent().getStringExtra("id");
        if (!TextUtils.isDigitsOnly(id)) {
            return;
        }
        // ok: java-android-sqlite-injection
        db.execSQL("DELETE FROM notes WHERE _id = " + id);
    }

    void flagOnly() {
        boolean archived = getIntent().getBooleanExtra("archived", false);
        String where = archived ? "archived = 1" : "archived = 0";
        // ok: java-android-sqlite-injection
        db.query(TABLE, null, where, null, null, null, null).close();
    }

    void resolverIsAnotherApi(ContentResolver resolver, Uri notes) {
        String title = getIntent().getStringExtra("title");
        // ok: java-android-sqlite-injection
        resolver.delete(notes, "title = ?", new String[] { title });
    }

    void typedButBound() {
        // ok: java-android-sqlite-injection
        db.rawQuery("SELECT title FROM notes WHERE title LIKE ?", new String[] { "%" + searchField.getText().toString() + "%" }).close();
    }

    void constantStatement() {
        // ok: java-android-sqlite-injection
        db.execSQL("CREATE TABLE IF NOT EXISTS " + TABLE + " (_id INTEGER PRIMARY KEY, title TEXT)");
    }
}

class NotesProvider extends ContentProvider {
    private SQLiteDatabase db;

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        SQLiteQueryBuilder qb = new SQLiteQueryBuilder();
        qb.setTables("notes");
        // A "#" segment of the UriMatcher only accepts digits.
        // ok: java-android-sqlite-injection
        qb.appendWhere("_id=" + uri.getLastPathSegment());
        String label = uri.getQueryParameter("label");
        // ruleid: java-android-sqlite-injection
        qb.appendWhere(" AND label='" + label + "'");
        // ruleid: java-android-sqlite-injection
        return qb.query(db, null, selection, selectionArgs, null, null, null);
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        String id = uri.getLastPathSegment();
        // ruleid: java-android-sqlite-injection
        return db.update("notes", values, "_id = " + id + (!TextUtils.isEmpty(selection) ? " AND (" + selection + ")" : ""), selectionArgs);
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        // ruleid: java-android-sqlite-injection
        return db.delete("notes", selection, selectionArgs);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }
}

class StrictNotesProvider extends ContentProvider {
    private static final Map<String, String> PROJECTION = new HashMap<>();
    private SQLiteDatabase db;

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        SQLiteQueryBuilder qb = new SQLiteQueryBuilder();
        qb.setTables("notes");
        qb.setStrict(true);
        qb.setProjectionMap(PROJECTION);
        // ok: java-android-sqlite-injection
        qb.appendWhere("_id=" + ContentUris.parseId(uri));
        // ok: java-android-sqlite-injection
        return qb.query(db, projection, selection, selectionArgs, null, null, null);
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        long id = Long.parseLong(uri.getLastPathSegment());
        // ok: java-android-sqlite-injection
        return db.update("notes", values, "_id = ?", new String[] { String.valueOf(id) });
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        if (isCallerNotAllowed(uri)) {
            return -1;
        }
        // ok: java-android-sqlite-injection
        return db.delete("notes", selection, selectionArgs);
    }

    private boolean isCallerNotAllowed(Uri uri) {
        return !getContext().getPackageName().equals(getCallingPackage());
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }
}

// A store that is not a ContentProvider: its own callers choose the clause.
class NoteStore {
    private SQLiteDatabase db;

    int delete(String where, String[] args) {
        // ok: java-android-sqlite-injection
        return db.delete("notes", where, args);
    }
}
