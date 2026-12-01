/* loggrep.c - the loggrep command line, in C.
 *
 * It does what "python loggrep.py" does -- same options, same queries.json, same
 * output and summary -- but without starting Python, which is most of the time a
 * search takes on a small or medium file. It uses the same modules as the engine
 * (log_searcher), so searches give the same results.
 *
 * Whatever this program does not cover is handed over to loggrep.py, which must be
 * in the same folder as this program (see lg_delegate.h): --help, mistakes in the
 * command line, regular expressions the C engine cannot run, non-ASCII characters in
 * the arguments or in queries.json, --engine python, a queries.json it cannot read,
 * and coloured output together with regular expressions.
 *
 * Usage: the same as loggrep.py (python loggrep.py --help)
 *     loggrep FILE [-p PROFILE] [-q QUERIES] [-e TEXT]... [-r REGEX]... [-x TEXT]...
 *             [-i] [-m N] [--count] [--export FILE] [--no-color] [-j N] [--no-mmap]
 *     loggrep --list-profiles
 *
 * Build (queries.json and loggrep.py go in the same folder):
 *     gcc -O2 -Wall -Wextra -o loggrep loggrep.c           (Windows)
 *     gcc -O2 -Wall -Wextra -pthread -o loggrep loggrep.c  (Linux, macOS)
 */

#include "lg_platform.h"
#include "lg_thread.h"
#include "lg_regex.h"
#include "lg_pattern.h"
#include "lg_query.h"
#include "lg_export.h"
#include "lg_scan.h"
#include "lg_run.h"
#include "lg_json.h"
#include "lg_delegate.h"

#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#define EOL "\r\n" /* what Python's print writes on Windows */
#else
#define EOL "\n"
#endif

static double lg_now(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (double)count.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
#endif
}

/* Copies a number written with printf into out, with a comma every three digits
 * of the integer part, like Python's "{:,}". */
static void group_digits(char *out, size_t cap, const char *raw) {
    const char *dot = strchr(raw, '.');
    size_t int_len = dot ? (size_t)(dot - raw) : strlen(raw);
    size_t o = 0;
    for (size_t i = 0; i < int_len && o + 2 < cap; i++) {
        if (i > 0 && (int_len - i) % 3 == 0 && raw[i - 1] != '-') {
            out[o++] = ',';
        }
        out[o++] = raw[i];
    }
    snprintf(out + o, cap - o, "%s", dot ? dot : "");
}

static void fmt_int(char *out, size_t cap, unsigned long long v) {
    char raw[32];
    snprintf(raw, sizeof raw, "%llu", v);
    group_digits(out, cap, raw);
}

static void fmt_float(char *out, size_t cap, double v, int decimals) {
    char raw[64];
    snprintf(raw, sizeof raw, "%.*f", decimals, v);
    group_digits(out, cap, raw);
}

static int is_terminal(void) {
#ifdef _WIN32
    return _isatty(_fileno(stdout));
#else
    return isatty(fileno(stdout));
#endif
}

static void prepare_console(int colour) {
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    if (is_terminal()) {
        SetConsoleOutputCP(CP_UTF8); /* the text we write is UTF-8 */
        if (colour) {
            HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
            DWORD mode = 0;
            if (GetConsoleMode(h, &mode)) {
                SetConsoleMode(h, mode | 0x0004); /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
            }
        }
    }
#else
    (void)colour;
#endif
}

static int is_regular_file(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* ---- Command line (the same forms loggrep.py reads without argparse) ------------ */

typedef struct {
    const char *file, *profile, *queries, *export_path, *engine;
    const char *patterns[MAX_PATTERNS + 1], *regexes[MAX_PATTERNS + 1], *excludes[MAX_PATTERNS + 1];
    int n_patterns, n_regexes, n_excludes;
    int ignore_case, count, no_color, no_mmap, list_profiles;
    long max;      /* 0 = no limit */
    long threads;  /* -1 = not given */
} Args;

enum { O_PROFILE, O_QUERIES, O_PATTERN, O_REGEX, O_EXCLUDE, O_ICASE, O_MAX, O_COUNT, O_EXPORT, O_NOCOLOR,
       O_ENGINE, O_THREADS, O_NOMMAP, O_LIST };

static const struct {
    const char *short_name, *long_name;
    int id, takes_value;
} OPTIONS[] = {
    {"-p", "--profile", O_PROFILE, 1},   {"-q", "--queries", O_QUERIES, 1}, {"-e", "--pattern", O_PATTERN, 1},
    {"-r", "--regex", O_REGEX, 1},       {"-x", "--exclude", O_EXCLUDE, 1}, {"-i", "--ignore-case", O_ICASE, 0},
    {"-m", "--max", O_MAX, 1},           {NULL, "--count", O_COUNT, 0},     {NULL, "--export", O_EXPORT, 1},
    {NULL, "--no-color", O_NOCOLOR, 0},  {NULL, "--engine", O_ENGINE, 1},   {"-j", "--threads", O_THREADS, 1},
    {NULL, "--no-mmap", O_NOMMAP, 0},    {NULL, "--list-profiles", O_LIST, 0},
};

static int parse_number(const char *s, long *out) {
    if (!*s || strlen(s) > 9) {
        return 0;
    }
    long v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') {
            return 0;
        }
        v = v * 10 + (*s - '0');
    }
    *out = v;
    return 1;
}

/* Returns NULL if the command line was understood, or the reason it was not (the
 * command is then handed to loggrep.py, which also gives the proper errors). */
static const char *parse_args(int argc, char **argv, Args *a) {
    memset(a, 0, sizeof *a);
    a->threads = -1;
    for (int i = 1; i < argc; i++) {
        const char *token = argv[i];
        if (!*token) {
            return "empty argument";
        }
        for (const char *c = token; *c; c++) {
            if ((unsigned char)*c >= 0x80) {
                return "non-ASCII argument";
            }
        }
        if (token[0] != '-') {
            if (a->file) {
                return "more than one file";
            }
            a->file = token;
            continue;
        }
        char name[40];
        const char *value = NULL;
        const char *eq = token[1] == '-' ? strchr(token, '=') : NULL;
        size_t name_len = eq ? (size_t)(eq - token) : strlen(token);
        if (name_len >= sizeof name) {
            return "unknown option";
        }
        memcpy(name, token, name_len);
        name[name_len] = '\0';
        int found = -1;
        for (size_t k = 0; k < sizeof OPTIONS / sizeof OPTIONS[0]; k++) {
            if ((OPTIONS[k].short_name && strcmp(name, OPTIONS[k].short_name) == 0) ||
                strcmp(name, OPTIONS[k].long_name) == 0) {
                found = (int)k;
                break;
            }
        }
        if (found < 0) {
            return "unknown, abbreviated or combined option";
        }
        if (OPTIONS[found].takes_value) {
            if (eq) {
                value = eq + 1;
            } else if (i + 1 < argc && argv[i + 1][0] != '-') {
                value = argv[++i];
            } else {
                return "option without a value";
            }
            if (!*value) {
                return "empty value";
            }
        } else if (eq) {
            return "a flag with a value";
        }
        switch (OPTIONS[found].id) {
        case O_PROFILE: a->profile = value; break;
        case O_QUERIES: a->queries = value; break;
        case O_EXPORT: a->export_path = value; break;
        case O_ENGINE: a->engine = value; break;
        case O_PATTERN:
            if (a->n_patterns >= MAX_PATTERNS) return "too many -e";
            a->patterns[a->n_patterns++] = value;
            break;
        case O_REGEX:
            if (a->n_regexes >= MAX_PATTERNS) return "too many -r";
            a->regexes[a->n_regexes++] = value;
            break;
        case O_EXCLUDE:
            if (a->n_excludes >= MAX_PATTERNS) return "too many -x";
            a->excludes[a->n_excludes++] = value;
            break;
        case O_MAX:
            if (!parse_number(value, &a->max)) return "--max is not a plain number";
            break;
        case O_THREADS:
            if (!parse_number(value, &a->threads) || a->threads > 256) return "--threads out of range";
            break;
        case O_ICASE: a->ignore_case = 1; break;
        case O_COUNT: a->count = 1; break;
        case O_NOCOLOR: a->no_color = 1; break;
        case O_NOMMAP: a->no_mmap = 1; break;
        case O_LIST: a->list_profiles = 1; break;
        }
    }
    if (a->engine && strcmp(a->engine, "auto") != 0 && strcmp(a->engine, "c") != 0 &&
        strcmp(a->engine, "python") != 0) {
        return "unknown --engine";
    }
    return NULL;
}

/* ---- queries.json ----------------------------------------------------------------- */

static JsonValue *load_config(const char *path, const char **why) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        *why = "queries.json could not be opened";
        return NULL;
    }
    size_t cap = 1 << 14, len = 0;
    unsigned char *text = malloc(cap);
    size_t got;
    while (text && (got = fread(text + len, 1, cap - len, f)) > 0) {
        len += got;
        if (len == cap) {
            unsigned char *bigger = realloc(text, cap * 2);
            if (!bigger) {
                free(text);
                text = NULL;
                break;
            }
            text = bigger;
            cap *= 2;
        }
    }
    fclose(f);
    if (!text) {
        *why = "out of memory";
        return NULL;
    }
    JsonValue *root = json_parse(text, len);
    free(text);
    if (!root || root->type != J_OBJECT) {
        json_free(root);
        *why = "queries.json is not a JSON object this program reads";
        return NULL;
    }
    return root;
}

static const char *string_of(const JsonValue *v) {
    return v && v->type == J_STRING ? v->string : NULL;
}

static int is_ascii(const char *s) {
    for (; *s; s++) {
        if ((unsigned char)*s >= 0x80) {
            return 0;
        }
    }
    return 1;
}

/* Adds the strings of a JSON array to a list. Returns NULL, or why it cannot. */
static const char *add_strings(const JsonValue *array, const char **list, int *n, int cap) {
    if (!array) {
        return NULL;
    }
    if (array->type != J_ARRAY) {
        return "a pattern list in queries.json is not an array";
    }
    for (size_t i = 0; i < array->count; i++) {
        const char *s = string_of(array->items[i]);
        if (!s) {
            return "a pattern in queries.json is not a string";
        }
        if (*n >= cap) {
            return "too many patterns";
        }
        list[(*n)++] = s;
    }
    return NULL;
}

/* "NAME=WORD,WORD" for each level of queries.json, or the reason they are not
 * usable by the C engine (the limits loggrep.py checks too). */
static const char *read_levels(const JsonValue *levels, char **args, int *n) {
    if (!levels) {
        return NULL;
    }
    if (levels->type != J_OBJECT || levels->count > MAX_LEVELS) {
        return "unusual levels in queries.json";
    }
    for (size_t i = 0; i < levels->count; i++) {
        const char *name = levels->keys[i];
        const JsonValue *words = levels->items[i];
        size_t name_len = strlen(name);
        if (name_len == 0 || name_len >= MAX_LEVEL_NAME || !strcmp(name, "-") || !is_ascii(name) ||
            strpbrk(name, "|,:=") || words->type != J_ARRAY || words->count == 0 || words->count > MAX_LEVEL_WORDS) {
            return "unusual levels in queries.json";
        }
        size_t cap = name_len + 2;
        for (size_t w = 0; w < words->count; w++) {
            const char *word = string_of(words->items[w]);
            if (!word || !*word || strlen(word) >= MAX_WORD_LEN || !is_ascii(word) || strchr(word, ',')) {
                return "unusual level words in queries.json";
            }
            cap += strlen(word) + 1;
        }
        char *arg = malloc(cap);
        if (!arg) {
            return "out of memory";
        }
        char *o = arg + sprintf(arg, "%s=", name);
        for (size_t w = 0; w < words->count; w++) {
            o += sprintf(o, "%s%s", w ? "," : "", words->items[w]->string);
        }
        args[(*n)++] = arg;
    }
    return NULL;
}

static int display_width(const char *s) { /* characters, not bytes: what Python pads by */
    int width = 0;
    for (; *s; s++) {
        if (((unsigned char)*s & 0xC0) != 0x80) {
            width++;
        }
    }
    return width;
}

static int hand_over(int argc, char **argv, const char *why) {
    int code = lg_delegate(argc, argv, why);
    return code;
}

int main(int argc, char **argv) {
    Args a;
    const char *why = parse_args(argc, argv, &a);
    if (why) {
        return hand_over(argc, argv, why);
    }
    if (a.engine && strcmp(a.engine, "python") == 0) {
        return hand_over(argc, argv, "--engine python was asked for");
    }

    char dir[4096], default_queries[4200];
    lg_exe_dir(argv[0], dir, sizeof dir);
    snprintf(default_queries, sizeof default_queries, "%s/queries.json", dir);
    JsonValue *root = load_config(a.queries ? a.queries : default_queries, &why);
    if (!root) {
        return hand_over(argc, argv, why);
    }
    const JsonValue *profiles = json_get(root, "profiles");
    if (profiles && profiles->type != J_OBJECT) {
        return hand_over(argc, argv, "unusual profiles in queries.json");
    }
    prepare_console(0);

    if (a.list_profiles) {
        for (size_t i = 0; profiles && i < profiles->count; i++) {
            const JsonValue *prof = profiles->items[i];
            const JsonValue *desc = prof->type == J_OBJECT ? json_get(prof, "description") : NULL;
            if (prof->type != J_OBJECT || (desc && desc->type != J_STRING)) {
                return hand_over(argc, argv, "unusual profile in queries.json");
            }
        }
        for (size_t i = 0; profiles && i < profiles->count; i++) {
            const char *name = profiles->keys[i];
            const char *desc = string_of(json_get(profiles->items[i], "description"));
            printf("%s%*s %s" EOL, name, display_width(name) < 16 ? 16 - display_width(name) : 0, "", desc ? desc : "");
        }
        return 0;
    }
    if (!a.file) {
        fputs("Error: specify the log file. Example: python loggrep.py app.log -p errors\n", stderr);
        return 1;
    }
    if (!is_regular_file(a.file)) {
        fprintf(stderr, "Error: file '%s' not found.\n", a.file);
        return 1;
    }

    /* The patterns: the command line first, then the profile's. */
    const char *literals[MAX_PATTERNS + 1], *regexes[MAX_PATTERNS + 1], *excludes[MAX_PATTERNS + 1];
    int n_lit = a.n_patterns, n_rx = a.n_regexes, n_exc = a.n_excludes;
    memcpy(literals, a.patterns, sizeof(const char *) * (size_t)n_lit);
    memcpy(regexes, a.regexes, sizeof(const char *) * (size_t)n_rx);
    memcpy(excludes, a.excludes, sizeof(const char *) * (size_t)n_exc);
    const char *severity = NULL;
    int ignore_case = a.ignore_case;
    if (a.profile) {
        const JsonValue *prof = json_get(profiles, a.profile);
        if (!prof) {
            fprintf(stderr, "Error: profile '%s' does not exist. Available:", a.profile);
            if (!profiles || profiles->count == 0) {
                fputs(" (none)", stderr);
            }
            for (size_t i = 0; profiles && i < profiles->count; i++) {
                fprintf(stderr, "%s %s", i ? "," : "", profiles->keys[i]);
            }
            fputc('\n', stderr);
            return 1;
        }
        if (prof->type != J_OBJECT) {
            return hand_over(argc, argv, "unusual profile in queries.json");
        }
        const JsonValue *rx = json_get(prof, "regex"), *sev = json_get(prof, "severity"), *ic = json_get(prof, "ignore_case");
        const char *problem = add_strings(json_get(prof, "patterns"), literals, &n_lit, MAX_PATTERNS);
        if (!problem && rx && rx->type == J_STRING) {
            if (n_rx >= MAX_PATTERNS) {
                problem = "too many patterns";
            } else {
                regexes[n_rx++] = rx->string;
            }
        } else if (!problem) {
            problem = add_strings(rx, regexes, &n_rx, MAX_PATTERNS);
        }
        if (!problem) {
            problem = add_strings(json_get(prof, "exclude"), excludes, &n_exc, MAX_PATTERNS);
        }
        if (!problem && sev && sev->type != J_NULL && sev->type != J_STRING) {
            problem = "unusual severity in queries.json";
        }
        if (!problem && ic && ic->type != J_BOOL) {
            problem = "unusual ignore_case in queries.json";
        }
        if (problem) {
            return hand_over(argc, argv, problem);
        }
        severity = string_of(sev);
        ignore_case = ignore_case || (ic && ic->boolean);
    }
    if (n_lit == 0 && n_rx == 0) {
        fputs("Error: specify a profile (-p) or at least one pattern (-e) or regex (-r).\n", stderr);
        return 1;
    }

    /* The export format comes from the file name, like in loggrep.py. */
    int kind = FMT_NONE;
    if (a.export_path) {
        const char *base = a.export_path;
        for (const char *c = a.export_path; *c; c++) {
            if (*c == '/' || *c == '\\') {
                base = c + 1;
            }
        }
        const char *dot = strrchr(base, '.');
        char ext[8] = "";
        if (dot && dot > base) {
            for (size_t i = 1; dot[i] && i < sizeof ext; i++) {
                ext[i - 1] = (char)tolower((unsigned char)dot[i]);
                ext[i] = '\0';
            }
        }
        kind = !strcmp(ext, "txt") ? FMT_TXT : !strcmp(ext, "csv") ? FMT_CSV : !strcmp(ext, "json") ? FMT_JSON : FMT_NONE;
        if (kind == FMT_NONE) {
            fputs("Error: --export must end in .txt, .csv or .json\n", stderr);
            return 1;
        }
    }

    /* Anything the C engine would refuse is left to loggrep.py. */
    for (int i = 0; i < n_lit; i++) {
        if (!*literals[i] || !is_ascii(literals[i]) || strpbrk(literals[i], "\r\n")) {
            return hand_over(argc, argv, "a pattern the C engine does not support");
        }
    }
    for (int i = 0; i < n_exc; i++) {
        if (!*excludes[i] || !is_ascii(excludes[i]) || strpbrk(excludes[i], "\r\n")) {
            return hand_over(argc, argv, "an exclusion the C engine does not support");
        }
    }
    for (int i = 0; i < n_rx; i++) {
        if (!is_ascii(regexes[i])) {
            return hand_over(argc, argv, "a non-ASCII regular expression");
        }
    }
    if (n_lit + n_rx > MAX_PATTERNS || (severity && !is_ascii(severity))) {
        return hand_over(argc, argv, "more patterns than the C engine takes, or a non-ASCII severity");
    }
    char *level_args[MAX_LEVELS];
    int n_levels = 0;
    why = read_levels(json_get(root, "levels"), level_args, &n_levels);
    if (why) {
        return hand_over(argc, argv, why);
    }
    int colour = !a.no_color && is_terminal();
    if (colour && !a.count && n_rx > 0) {
        return hand_over(argc, argv, "coloured output with a regular expression");
    }

    Query *q = &query;
    for (int i = 0; i < n_rx; i++) {
        q->regex_args[i] = regexes[i];
    }
    q->n_regex = n_rx;
    q->n_include = n_lit;
    q->n_exclude = n_exc;
    q->ignore_case = ignore_case;
    q->max_matches = (unsigned long long)a.max;
    q->count_only = a.count;
    q->no_mmap = a.no_mmap;
    q->threads = a.threads < 0 ? 0 : (int)a.threads;
    q->console = a.count ? 0 : (colour ? 2 : 1);
    if (compile_regexes(q, &why) != 0) {
        return hand_over(argc, argv, why ? why : "a regular expression the C engine does not support");
    }
    if (prepare_query(q, literals, excludes, (const char *const *)level_args, n_levels) != 0) {
        return 1;
    }
    prepare_console(colour);

    Exporter ex;
    memset(&ex, 0, sizeof ex);
    ex.fmt = kind;
    ex.fallback_level = severity && *severity ? severity : NULL;
    RunResult res;
    double start = lg_now();
    if (run_search(q, &ex, a.export_path, a.file, &res) != 0) {
        return 1;
    }
    double elapsed = lg_now() - start;
    if (res.stdout_failed) {
        return 0; /* for example "| head": nobody is reading any more */
    }
    if (res.export_failed) {
        fputs("Error from log_searcher: Error: could not write the export file.\n", stderr);
        return 1;
    }

    /* The summary, as loggrep.py prints it. */
    typedef struct {
        const char *name;
        unsigned long long count;
    } LevelCount;
    LevelCount by_level[MAX_LEVELS + 1];
    int n_by_level = 0;
    for (int i = 0; n_levels && i < q->n_levels; i++) {
        if (res.total.level[i]) {
            by_level[n_by_level].name = q->levels[i].name;
            by_level[n_by_level++].count = res.total.level[i];
        }
    }
    if (n_levels && res.total.unclassified) {
        const char *key = severity && *severity ? severity : "NO_LEVEL";
        int at = -1;
        for (int i = 0; i < n_by_level; i++) {
            if (!strcmp(by_level[i].name, key)) {
                at = i;
            }
        }
        if (at >= 0) {
            by_level[at].count += res.total.unclassified;
        } else {
            by_level[n_by_level].name = key;
            by_level[n_by_level++].count = res.total.unclassified;
        }
    }
    for (int i = 1; i < n_by_level; i++) { /* most frequent first; ties keep their order */
        LevelCount item = by_level[i];
        int j = i - 1;
        while (j >= 0 && by_level[j].count < item.count) {
            by_level[j + 1] = by_level[j];
            j--;
        }
        by_level[j + 1] = item;
    }
    char lines[48], matches[48], speed[48], rate[48], count_text[48];
    fmt_int(lines, sizeof lines, res.lines);
    fmt_int(matches, sizeof matches, res.total.matches);
    fmt_float(speed, sizeof speed, elapsed > 0 ? (double)res.bytes / 1e6 / elapsed : 0, 1);
    fmt_float(rate, sizeof rate, elapsed > 0 ? (double)res.lines / elapsed : 0, 0);
    fputs("\n--- Summary ---\n", stderr);
    fprintf(stderr, "Lines scanned : %s\nMatches       : %s\n", lines, matches);
    if (n_by_level) {
        fputs("By level      : ", stderr);
        for (int i = 0; i < n_by_level; i++) {
            fmt_int(count_text, sizeof count_text, by_level[i].count);
            fprintf(stderr, "%s%s=%s", i ? ", " : "", by_level[i].name, count_text);
        }
        fputc('\n', stderr);
    }
    fprintf(stderr, "Time          : %.2f s\nSpeed         : %s MB/s (%s lines/s)\nEngine        : c\n", elapsed, speed, rate);
    return 0;
}
