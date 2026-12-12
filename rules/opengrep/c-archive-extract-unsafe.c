// Annotated test file for c-archive-extract-unsafe. Deliberately vulnerable: do not run.
#include <archive.h>
#include <archive_entry.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unzip.h>
#include <zip.h>

int unpack_all(const char *path) {
    struct archive *a = archive_read_new();
    struct archive_entry *entry;
    archive_read_support_format_all(a);
    archive_read_open_filename(a, path, 10240);
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // ruleid: c-archive-extract-unsafe
        archive_read_extract(a, entry, ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM);
    }
    return archive_read_free(a);
}

int unpack_no_flags(struct archive *a, struct archive_entry *entry) {
    // ruleid: c-archive-extract-unsafe
    return archive_read_extract(a, entry, 0);
}

int unpack_flags_variable(struct archive *a, int keep_owner) {
    struct archive_entry *entry;
    struct archive *ext = archive_write_disk_new();
    int flags = ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM | ARCHIVE_EXTRACT_ACL;
    if (keep_owner)
        flags |= ARCHIVE_EXTRACT_OWNER;
    // ruleid: c-archive-extract-unsafe
    archive_write_disk_set_options(ext, flags);
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // ok: c-archive-extract-unsafe
        archive_write_header(ext, entry);
    }
    return archive_write_free(ext);
}

int unpack_partial_protection(struct archive *a) {
    struct archive_entry *entry;
    struct archive *ext = archive_write_disk_new();
    int flags = ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_TIME;
    // ruleid: c-archive-extract-unsafe
    archive_write_disk_set_options(ext, flags);
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK)
        archive_read_extract2(a, entry, ext);
    return archive_write_free(ext);
}

int unpack_default_writer(struct archive *a) {
    struct archive_entry *entry;
    struct archive *ext = archive_write_disk_new();
    archive_write_disk_set_standard_lookup(ext);
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // ruleid: c-archive-extract-unsafe
        archive_write_header(ext, entry);
    }
    return archive_write_free(ext);
}

int unpack_default_writer_extract2(struct archive *a, struct archive_entry *entry) {
    struct archive *ext = archive_write_disk_new();
    // ruleid: c-archive-extract-unsafe
    int r = archive_read_extract2(a, entry, ext);
    archive_write_free(ext);
    return r;
}

void run_extract(const char *file, int flags);

void choose_flags(const char *file, int verbose) {
    int flags;
    flags = ARCHIVE_EXTRACT_TIME;
    if (verbose)
        flags |= ARCHIVE_EXTRACT_PERM;
    // ruleid: c-archive-extract-unsafe
    run_extract(file, flags);
}

int unzip_entry(unzFile uf, const char *dest) {
    char name[256];
    char out[512];
    unz_file_info info;
    unzGetCurrentFileInfo(uf, &info, name, sizeof(name), NULL, 0, NULL, 0);
    snprintf(out, sizeof(out), "%s/%s", dest, name);
    // ruleid: c-archive-extract-unsafe
    FILE *fp = fopen(out, "wb");
    if (fp == NULL)
        return -1;
    fclose(fp);
    return 0;
}

int libzip_entry(zip_t *za, zip_uint64_t i, const char *dest) {
    char out[512];
    const char *name = zip_get_name(za, i, 0);
    strcpy(out, dest);
    strcat(out, "/");
    strcat(out, name);
    // ruleid: c-archive-extract-unsafe
    int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    return fd;
}

int manual_entry(struct archive_entry *entry, const char *dest) {
    char out[512];
    snprintf(out, sizeof(out), "%s/%s", dest, archive_entry_pathname(entry));
    // ruleid: c-archive-extract-unsafe
    FILE *fp = fopen(out, "w");
    return fp != NULL;
}

/* --- safe twins --- */

int unpack_all_secure(struct archive *a, struct archive_entry *entry) {
    // ok: c-archive-extract-unsafe
    return archive_read_extract(a, entry,
        ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM | ARCHIVE_EXTRACT_SECURE_NODOTDOT |
        ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS);
}

int unpack_flags_variable_secure(struct archive *a) {
    struct archive_entry *entry;
    struct archive *ext = archive_write_disk_new();
    int flags = ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_SECURE_NODOTDOT
        | ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
    // ok: c-archive-extract-unsafe
    archive_write_disk_set_options(ext, flags);
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // ok: c-archive-extract-unsafe
        archive_write_header(ext, entry);
    }
    return archive_write_free(ext);
}

int unpack_flags_added_later(struct archive *a, struct archive_entry *entry) {
    int flags = ARCHIVE_EXTRACT_TIME;
    flags |= ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS
        | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
    // ok: c-archive-extract-unsafe
    return archive_read_extract(a, entry, flags);
}

int unpack_secure_then_more(struct archive *a, struct archive_entry *entry, int keep_time) {
    int flags = ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS
        | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
    if (keep_time)
        flags |= ARCHIVE_EXTRACT_TIME;
    // ok: c-archive-extract-unsafe
    return archive_read_extract(a, entry, flags);
}

/* The flags come from the caller: nothing is known about them here. */
int unpack_caller_flags(struct archive *a, struct archive_entry *entry, int flags) {
    // ok: c-archive-extract-unsafe
    return archive_read_extract(a, entry, flags);
}

struct unpacker { int extract_flags; struct archive *disk; };

int unpack_configured(struct unpacker *u, struct archive *a, struct archive_entry *entry) {
    // ok: c-archive-extract-unsafe
    archive_write_disk_set_options(u->disk, u->extract_flags);
    // ok: c-archive-extract-unsafe
    return archive_read_extract2(a, entry, u->disk);
}

/* Reading an archive into memory writes nothing to disk. */
long read_entry(struct archive *a, struct archive_entry *entry, char *buf, size_t len) {
    const char *name = archive_entry_pathname(entry);
    // ok: c-archive-extract-unsafe
    FILE *log = fopen("/var/log/unpack.log", "a");
    if (log != NULL) {
        fprintf(log, "%s\n", name);
        fclose(log);
    }
    return archive_read_data(a, buf, len);
}

int unzip_entry_checked(unzFile uf, const char *dest) {
    char name[256];
    char out[512];
    unz_file_info info;
    unzGetCurrentFileInfo(uf, &info, name, sizeof(name), NULL, 0, NULL, 0);
    if (name[0] == '/' || strstr(name, "..") != NULL)
        return -1;
    snprintf(out, sizeof(out), "%s/%s", dest, name);
    // ok: c-archive-extract-unsafe
    FILE *fp = fopen(out, "wb");
    if (fp == NULL)
        return -1;
    fclose(fp);
    return 0;
}

int is_safe_member(const char *name);

int libzip_entry_checked(zip_t *za, zip_uint64_t i, const char *dest) {
    char out[512];
    const char *name = zip_get_name(za, i, 0);
    if (!is_safe_member(name))
        return -1;
    snprintf(out, sizeof(out), "%s/%s", dest, name);
    // ok: c-archive-extract-unsafe
    return open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
}

int unzip_entry_flat(unzFile uf, const char *dest) {
    char name[256];
    char out[512];
    unz_file_info info;
    unzGetCurrentFileInfo(uf, &info, name, sizeof(name), NULL, 0, NULL, 0);
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : "entry";
    snprintf(out, sizeof(out), "%s/%s", dest, base);
    // ok: c-archive-extract-unsafe
    FILE *fp = fopen(out, "wb");
    return fp != NULL;
}

/* The entry is only read back for comparison. */
int compare_entry(unzFile uf, const char *dest) {
    char name[256];
    char path[512];
    unz_file_info info;
    unzGetCurrentFileInfo(uf, &info, name, sizeof(name), NULL, 0, NULL, 0);
    snprintf(path, sizeof(path), "%s/%s", dest, name);
    // ok: c-archive-extract-unsafe
    FILE *fp = fopen(path, "rb");
    return fp != NULL;
}

/* A fixed output name. */
int unzip_manifest(unzFile uf, const char *dest) {
    char out[512];
    if (unzLocateFile(uf, "manifest.json", 0) != UNZ_OK)
        return -1;
    snprintf(out, sizeof(out), "%s/manifest.json", dest);
    // ok: c-archive-extract-unsafe
    FILE *fp = fopen(out, "wb");
    return fp != NULL;
}

/* --- Flows across functions (Opengrep 2.1.0, --enable-interfile) --- */

static int xf_extract(struct archive *a, struct archive_entry *entry, int flags) {
    /* Called by xf_unpack() with flags that miss the three protections: reported here. */
    // ruleid: c-archive-extract-unsafe
    return archive_read_extract(a, entry, flags);
}

static int xf_extract_safe_callers(struct archive *a, struct archive_entry *entry, int flags) {
    /* Every caller passes the three protections. */
    // ok: c-archive-extract-unsafe
    return archive_read_extract(a, entry, flags);
}

int xf_unpack(struct archive *a) {
    struct archive_entry *entry;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        /* Also reported here: the incomplete flags go to a function named "extract". */
        // ruleid: c-archive-extract-unsafe
        xf_extract(a, entry, ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM);
        // ok: c-archive-extract-unsafe
        xf_extract_safe_callers(a, entry, ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS);
    }
    return 0;
}

static void xf_entry_path(char *out, size_t size, const char *dest, struct archive_entry *entry) {
    snprintf(out, size, "%s/%s", dest, archive_entry_pathname(entry));
}

int xf_unpack_by_hand(struct archive *a, const char *dest) {
    struct archive_entry *entry;
    char out[512];
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        /* The helper builds the output path from the entry name. */
        xf_entry_path(out, sizeof(out), dest, entry);
        // ruleid: c-archive-extract-unsafe
        FILE *fp = fopen(out, "wb");
        if (fp) fclose(fp);
    }
    return 0;
}

/* --- zziplib: entry names of the ZIP directory --- */
static FILE *zz_create_fopen(char *name, char *mode) {
    // ruleid: c-archive-extract-unsafe
    return fopen(name, mode);
}

static void zz_remove_dotdotslash(char *path);

void zz_extract_all(ZZIP_MEM_DISK *disk) {
    ZZIP_MEM_ENTRY *entry = zzip_mem_disk_findfirst(disk);
    for (; entry; entry = zzip_mem_disk_findnext(disk, entry)) {
        char *name = zzip_mem_entry_to_name(entry);
        FILE *out = zz_create_fopen(name, "wb");
        if (out) fclose(out);
    }
}

void zz_extract_cleaned(ZZIP_MEM_DISK *disk) {
    ZZIP_MEM_ENTRY *entry = zzip_mem_disk_findfirst(disk);
    for (; entry; entry = zzip_mem_disk_findnext(disk, entry)) {
        char *name = zzip_mem_entry_to_name(entry);
        zz_remove_dotdotslash(name);
        // ok: c-archive-extract-unsafe
        FILE *out = fopen(name, "wb");
        if (out) fclose(out);
    }
}

void zz_extract_dirent(ZZIP_DIR *dir) {
    ZZIP_DIRENT entry;
    while (zzip_dir_read(dir, &entry)) {
        char *name = entry.d_name;
        // ruleid: c-archive-extract-unsafe
        FILE *out = fopen(name, "wb");
        if (out) fclose(out);
    }
}
