// Annotated test file for c-command-injection-local-input. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>

int main(int argc, char **argv) {
    char cmd[512];
    snprintf(cmd, sizeof cmd, "tar -xzf %s -C /srv/data", argv[1]);
    // ruleid: c-command-injection-local-input
    system(cmd);

    // ruleid: c-command-injection-local-input
    FILE *p = popen(argv[2], "r");
    pclose(p);

    int c;
    char *target = NULL;
    while ((c = getopt(argc, argv, "t:")) != -1) {
        if (c == 't')
            target = optarg;
    }
    char line[256];
    snprintf(line, sizeof line, "ssh %s uptime", target);
    // ruleid: c-command-injection-local-input
    system(line);

    /* numeric argument only */
    char sleep_cmd[64];
    snprintf(sleep_cmd, sizeof sleep_cmd, "sleep %d", atoi(argv[3]));
    // ok: c-command-injection-local-input
    system(sleep_cmd);

    /* Known limit: rewriting a buffer that held a tainted value does not clear its taint
       (snprintf/strcpy only add taint), so reusing cmd for a numeric command is reported. */
    snprintf(cmd, sizeof cmd, "sleep %d", atoi(argv[3]));
    // todook: c-command-injection-local-input
    system(cmd);

    /* the argument goes to execv as its own argv element: no shell */
    char *args[] = {"/bin/tar", "-xzf", argv[1], NULL};
    // ok: c-command-injection-local-input
    execv("/bin/tar", args);

    // ok: c-command-injection-local-input
    system("clear");

    /* a launcher re-executing the program it was asked to start: no shell involved */
    // ok: c-command-injection-local-input
    execvp(argv[1], &argv[1]);
    return 0;
}

void from_stdin(void) {
    char name[128], cmd[256];
    if (fgets(name, sizeof name, stdin) == NULL)
        return;
    name[strcspn(name, "\n")] = '\0';
    snprintf(cmd, sizeof cmd, "finger %s", name);
    // ruleid: c-command-injection-local-input
    system(cmd);
}

void from_stdin_validated(void) {
    char name[128], cmd[256];
    fgets(name, sizeof name, stdin);
    if (!valid_user_name(name))
        return;
    snprintf(cmd, sizeof cmd, "finger %s", name);
    // ok: c-command-injection-local-input
    system(cmd);
}

void from_config_file(FILE *cfg) {
    char line[256];
    /* a configuration file written by the administrator */
    fgets(line, sizeof line, cfg);
    // ok: c-command-injection-local-input
    system(line);
}

int helper(int argc, char **argv) {
    /* not main: argv here is just a parameter name */
    // ok: c-command-injection-local-input
    return system(argv[0]);
}

int launcher(int argc, char **argv) {
    return 0;
}
int main2(int argc, char *argv[]);

void appended_console_command(void) {
    char cmd[100] = "ls ";
    size_t used = strlen(cmd);
    if (fgets(cmd + used, (int)(sizeof(cmd) - used), stdin) == NULL) return;
    // ruleid: c-command-injection-local-input
    system(cmd);
}

void editor_from_environment(const char *file) {
    /* an environment variable chosen by the same user who runs the tool: not reported */
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "%s %s", getenv("EDITOR"), "notes.txt");
    // ok: c-command-injection-local-input
    system(cmd);
}

/* --- Flows across functions (Opengrep 2.1.0, --enable-interfile) --- */

static void xf_sink(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "tar -xzf %s -C /srv/data", value);
    /* Called by the function below with the request value: reported here, on the sink. */
    // ruleid: c-command-injection-local-input
    system(buf);
}

static void xf_sink_fixed_callers(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "tar -xzf %s -C /srv/data", value);
    /* Every caller passes a fixed string. */
    // ok: c-command-injection-local-input
    system(buf);
}

static const char *xf_same(const char *value) {
    return value;
}

static const char *xf_fixed(const char *value) {
    return "backup.tgz";
}

static const char *xf_request_value(void) {
    return optarg;
}

static void xf_build(char *out, size_t size, const char *value) {
    snprintf(out, size, "tar -xzf %s -C /srv/data", value);
}

void xf_cgi(void) {
    char buf[512];
    const char *value = optarg;
    xf_sink(value);
    xf_sink_fixed_callers("backup.tgz");
    /* The helper returns its argument. */
    snprintf(buf, sizeof buf, "tar -xzf %s -C /srv/data", xf_same(value));
    // ruleid: c-command-injection-local-input
    system(buf);
}

void xf_cgi_fixed(void) {
    char buf[512];
    const char *value = optarg;
    /* The helper returns a fixed string. */
    snprintf(buf, sizeof buf, "tar -xzf %s -C /srv/data", xf_fixed(value));
    // ok: c-command-injection-local-input
    system(buf);
}

void xf_cgi_returned(void) {
    char buf[512];
    /* The request value is read in a helper and returned. */
    snprintf(buf, sizeof buf, "tar -xzf %s -C /srv/data", xf_request_value());
    // ruleid: c-command-injection-local-input
    system(buf);
}

void xf_cgi_built(void) {
    char buf[512];
    const char *value = optarg;
    /* The helper writes the request value into the buffer it is given. */
    xf_build(buf, sizeof buf, value);
    // ruleid: c-command-injection-local-input
    system(buf);
}

static int xf_run_arguments(int count, char **args) {
    char cmd[512];
    if (count < 2) return 1;
    snprintf(cmd, sizeof cmd, "gzip -d %s", args[1]);
    /* main() hands its argument vector to this function. */
    // ruleid: c-command-injection-local-input
    return system(cmd);
}

static int xf_count_arguments(int count, char **args) {
    /* Only the number of arguments is used. */
    char cmd[64];
    snprintf(cmd, sizeof cmd, "echo %d", count);
    // ok: c-command-injection-local-input
    return system(cmd);
}

/* A second program (test files are not compiled). */
int main(int argc, char **argv) {
    xf_count_arguments(argc, argv);
    return xf_run_arguments(argc, argv);
}

/* The file name is refused when it holds a shell metacharacter. */
static int xf_thumbnail_checked(const char *file_name) {
    char cmd[512];
    if (strpbrk(file_name, "\";'&|`$")) return -1;
    snprintf(cmd, sizeof cmd, "mogrify -thumbnail 160x120 \"%s\"", file_name);
    // ok: c-command-injection-local-input
    return system(cmd);
}

static int xf_thumbnail(const char *file_name) {
    char cmd[512];
    snprintf(cmd, sizeof cmd, "mogrify -thumbnail 160x120 \"%s\"", file_name);
    // ruleid: c-command-injection-local-input
    return system(cmd);
}

static void xf_each_file(const char *file_name) {
    xf_thumbnail_checked(file_name);
    xf_thumbnail(file_name);
}

/* A third program: each argument goes through two functions. */
int main(int argc, char **argv) {
    int i;
    for (i = 1; i < argc; i++) xf_each_file(argv[i]);
    return 0;
}
