// Annotated test file for kotlin-android-sqlite-injection. Deliberately vulnerable: do not run.
package com.example.notes

import android.app.Activity
import android.content.ContentProvider
import android.content.ContentUris
import android.content.ContentValues
import android.content.Intent
import android.database.Cursor
import android.database.DatabaseUtils
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteQueryBuilder
import android.net.Uri
import android.os.Bundle
import android.text.TextUtils
import android.widget.EditText

class NoteSearchActivity : Activity() {
    private lateinit var db: SQLiteDatabase
    private lateinit var searchField: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val owner = intent.getStringExtra("owner")
        // ruleid: kotlin-android-sqlite-injection
        val c = db.rawQuery("SELECT * FROM notes WHERE owner = '$owner'", null)
        c.close()
    }

    fun deepLink() {
        val tag = intent?.data?.getQueryParameter("tag")
        val sql = "DELETE FROM notes WHERE tag = '" + tag + "'"
        // ruleid: kotlin-android-sqlite-injection
        db.execSQL(sql)
    }

    fun typed() {
        val q = "SELECT title FROM notes WHERE title LIKE '%" + searchField.text + "%'"
        // ruleid: kotlin-android-sqlite-injection
        val c = db?.rawQuery(q, null)
        c?.close()
    }

    fun selectionFromExtra(incoming: Intent) {
        val folder = incoming.getStringExtra("folder") ?: return
        // ruleid: kotlin-android-sqlite-injection
        db.query("notes", arrayOf("title"), "folder = '$folder'", null, null, null, null).close()
    }

    fun orderFromExtra() {
        val order = intent.getStringExtra("order")
        // ruleid: kotlin-android-sqlite-injection
        db.query("notes", null, "archived = 0", null, null, null, order).close()
    }

    fun deleteFromExtra() {
        val title = intent.getStringExtra("title")
        // ruleid: kotlin-android-sqlite-injection
        db.delete("notes", "title = '$title'", null)
    }

    fun compiled() {
        val name = intent.extras?.getString("name")
        // ruleid: kotlin-android-sqlite-injection
        val st = db.compileStatement("UPDATE notes SET seen = 1 WHERE name = '$name'")
        st.execute()
    }

    fun built() {
        val name = intent.getStringExtra("name")
        val sb = StringBuilder("SELECT * FROM notes WHERE name = '")
        sb.append(name)
        sb.append("'")
        // ruleid: kotlin-android-sqlite-injection
        db.rawQuery(sb.toString(), null).close()
    }

    // --- safe twins ---

    fun bound() {
        val owner = intent.getStringExtra("owner")
        // ok: kotlin-android-sqlite-injection
        val c = db.rawQuery("SELECT * FROM notes WHERE owner = ?", arrayOf(owner))
        c.close()
    }

    fun boundSelection() {
        val folder = intent.getStringExtra("folder") ?: return
        // ok: kotlin-android-sqlite-injection
        db.query("notes", arrayOf("title"), "folder = ?", arrayOf(folder), null, null, null).close()
    }

    fun boundDelete() {
        val title = intent.getStringExtra("title")
        // ok: kotlin-android-sqlite-injection
        db.delete("notes", "title = ?", arrayOf(title))
    }

    fun boundExec() {
        val tag = intent?.data?.getQueryParameter("tag")
        // ok: kotlin-android-sqlite-injection
        db.execSQL("DELETE FROM notes WHERE tag = ?", arrayOf(tag))
    }

    fun escaped() {
        val owner = intent.getStringExtra("owner")
        val quoted = DatabaseUtils.sqlEscapeString(owner)
        // ok: kotlin-android-sqlite-injection
        db.rawQuery("SELECT * FROM notes WHERE owner = $quoted", null).close()
    }

    fun numeric() {
        val id = intent.getStringExtra("id")?.toLongOrNull() ?: return
        // ok: kotlin-android-sqlite-injection
        db.execSQL("DELETE FROM notes WHERE _id = $id")
    }

    fun numericExtra() {
        val id = intent.getLongExtra("id", -1)
        // ok: kotlin-android-sqlite-injection
        db.execSQL("DELETE FROM notes WHERE _id = " + id)
    }

    fun allowlistedOrder() {
        val order = intent.getStringExtra("order")
        if (order !in ALLOWED_ORDERS) return
        // ok: kotlin-android-sqlite-injection
        db.query("notes", null, null, null, null, null, order).close()
    }

    fun mappedOrder() {
        val order = SORT_COLUMNS[intent.getStringExtra("order")] ?: "title"
        // ok: kotlin-android-sqlite-injection
        db.query("notes", null, null, null, null, null, order).close()
    }

    fun constantStatement() {
        // ok: kotlin-android-sqlite-injection
        db.execSQL("CREATE TABLE IF NOT EXISTS $TABLE ($COL_ID INTEGER PRIMARY KEY, $COL_TITLE TEXT)")
    }

    fun flagOnly() {
        val archived = intent.getBooleanExtra("archived", false)
        val where = if (archived) "archived = 1" else "archived = 0"
        // ok: kotlin-android-sqlite-injection
        db.query("notes", null, where, null, null, null, null).close()
    }

    fun resolverIsAnotherApi() {
        val title = intent.getStringExtra("title")
        // ok: kotlin-android-sqlite-injection
        contentResolver.delete(NOTES_URI, "title = ?", arrayOf(title))
    }

    fun typedButBound() {
        // ok: kotlin-android-sqlite-injection
        db.rawQuery("SELECT title FROM notes WHERE title LIKE ?", arrayOf("%" + searchField.text + "%")).close()
    }

    companion object {
        const val TABLE = "notes"
        const val COL_ID = "_id"
        const val COL_TITLE = "title"
        val ALLOWED_ORDERS = setOf("title", "created")
        val SORT_COLUMNS = mapOf("t" to "title", "c" to "created")
        val NOTES_URI: Uri = Uri.parse("content://com.example.notes/notes")
    }
}

class NotesProvider : ContentProvider() {
    private lateinit var db: SQLiteDatabase

    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<String>?,
        selection: String?,
        selectionArgs: Array<String>?,
        sortOrder: String?,
    ): Cursor? {
        val qb = SQLiteQueryBuilder()
        qb.tables = "notes"
        // A "#" segment of the UriMatcher only accepts digits.
        // ok: kotlin-android-sqlite-injection
        qb.appendWhere("_id=${uri.lastPathSegment}")
        val label = uri.getQueryParameter("label")
        // ruleid: kotlin-android-sqlite-injection
        qb.appendWhere(" AND label='$label'")
        // ruleid: kotlin-android-sqlite-injection
        return qb.query(db, null, selection, selectionArgs, null, null, null)
    }

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<String>?): Int {
        val id = uri.lastPathSegment
        val where = "_id = $id" + if (!TextUtils.isEmpty(selection)) " AND ($selection)" else ""
        // ruleid: kotlin-android-sqlite-injection
        return db.update("notes", values, where, selectionArgs)
    }

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<String>?): Int {
        // ruleid: kotlin-android-sqlite-injection
        return db.delete("notes", selection, selectionArgs)
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun getType(uri: Uri): String? = null
}

class StrictNotesProvider : ContentProvider() {
    private lateinit var db: SQLiteDatabase

    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<String>?,
        selection: String?,
        selectionArgs: Array<String>?,
        sortOrder: String?,
    ): Cursor? {
        val qb = SQLiteQueryBuilder()
        qb.tables = "notes"
        qb.setStrict(true)
        qb.projectionMap = PROJECTION
        // ok: kotlin-android-sqlite-injection
        qb.appendWhere("_id=" + ContentUris.parseId(uri))
        // ok: kotlin-android-sqlite-injection
        return qb.query(db, projection, selection, selectionArgs, null, null, null)
    }

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<String>?): Int {
        val id = uri.lastPathSegment?.toLongOrNull() ?: return 0
        // ok: kotlin-android-sqlite-injection
        return db.update("notes", values, "_id = ?", arrayOf(id.toString()))
    }

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<String>?): Int {
        if (!isCallerTrusted()) return 0
        // ok: kotlin-android-sqlite-injection
        return db.delete("notes", selection, selectionArgs)
    }

    private fun isCallerTrusted(): Boolean = callingPackage == context?.packageName

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun getType(uri: Uri): String? = null

    companion object {
        val PROJECTION = mapOf("_id" to "_id", "title" to "title")
    }
}

// A repository that is not a ContentProvider: its own callers choose the clause.
class NoteStore(private val db: SQLiteDatabase) {
    fun delete(where: String, args: Array<String>): Int {
        // ok: kotlin-android-sqlite-injection
        return db.delete("notes", where, args)
    }

    fun byIds(ids: List<Long>): Cursor {
        val marks = ids.joinToString(",") { "?" }
        // ok: kotlin-android-sqlite-injection
        return db.rawQuery("SELECT * FROM notes WHERE _id IN ($marks)", ids.map { it.toString() }.toTypedArray())
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
class AndroidSqliteInjectionFlowActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val input = intent.getStringExtra("input")!!
        // The Intent extra is handed to a method of the activity, to another
        // class and to a top-level function.
        openPrivate(input)
        AndroidSqliteInjectionFlowWorker().open(input)
        androidSqliteInjectionTopLevel(input)
        val constant = constantValue(input)
        // ok: kotlin-android-sqlite-injection
        db.rawQuery("SELECT * FROM notes WHERE owner = '" + constant + "'", null)
    }

    private fun openPrivate(value: String) {
        // ruleid: kotlin-android-sqlite-injection
        db.rawQuery("SELECT * FROM notes WHERE owner = '" + value + "'", null)
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }
}

class AndroidSqliteInjectionFlowWorker {
    fun open(value: String) {
        // ruleid: kotlin-android-sqlite-injection
        db.rawQuery("SELECT * FROM notes WHERE owner = '" + value + "'", null)
    }
}

fun androidSqliteInjectionTopLevel(value: String) {
    // ruleid: kotlin-android-sqlite-injection
    db.rawQuery("SELECT * FROM notes WHERE owner = '" + value + "'", null)
}
