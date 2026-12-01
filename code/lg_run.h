/* lg_run.h - from a filled-in Query to a finished search. Both programs
 * (log_searcher and loggrep) use these steps, so they behave the same. */
#ifndef LG_RUN_H
#define LG_RUN_H

#include "lg_scan.h"

typedef struct {
    unsigned long long lines;    /* lines of the file that were looked at */
    unsigned long long bytes;    /* bytes of the file that were looked at */
    Counters total;              /* matches, and how many per level */
    int export_failed;           /* the export file could not be written */
    int stdout_failed;           /* writing to stdout failed (for example a closed pipe) */
} RunResult;

/* Compiles the -r expressions into q->dfa. Returns 0, or -1 if the C engine
 * cannot handle them (*why then says why). Does nothing without -r. */
static int compile_regexes(Query *q, const char **why) {
    if (q->n_regex == 0) {
        return 0;
    }
    q->dfa = dfa_build(q->regex_args, q->n_regex, q->ignore_case, why);
    return q->dfa ? 0 : -1;
}

/* Turns the text of the patterns and levels into what the scan uses: the literal
 * patterns, the strings to look for before running the DFA, the exclusions and
 * the level table. compile_regexes() must have been called first. Returns 0, or 2
 * after printing an error. */
static int prepare_query(Query *q, const char *const *include_args, const char *const *exclude_args,
                         const char *const *level_args, int n_level_args) {
    init_tables();
    const unsigned char *fold = q->ignore_case ? fold_lower : fold_exact;
    for (int i = 0; i < q->n_include; i++) {
        if (pattern_init(&q->include[i], include_args[i], fold) != 0) {
            fputs("Error: empty pattern or out of memory.\n", stderr);
            return 2;
        }
    }
    q->n_cand = 0;
    for (int i = 0; i < q->n_include; i++) {
        q->cand[q->n_cand++] = &q->include[i];
    }
    if (q->dfa && q->dfa->has_prefilter) {
        for (int i = 0; i < q->dfa->prefilter.n; i++) {
            Pattern *pf = &q->prefilter[q->n_prefilter];
            char text[LIT_LEN + 1];
            memcpy(text, q->dfa->prefilter.s[i], (size_t)q->dfa->prefilter.len[i]);
            text[q->dfa->prefilter.len[i]] = '\0';
            if (pattern_init(pf, text, fold) == 0) {
                q->cand[q->n_cand++] = pf;
                q->n_prefilter++;
            }
        }
        if (q->n_prefilter != q->dfa->prefilter.n) { /* could not set them all up: do not skip */
            q->n_cand -= q->n_prefilter;
            q->n_prefilter = 0;
        }
    }
    for (int i = 0; i < q->n_exclude; i++) {
        if (pattern_init(&q->exclude[i], exclude_args[i], fold) != 0) {
            fputs("Error: empty exclude pattern or out of memory.\n", stderr);
            return 2;
        }
    }
    for (int i = 0; i < n_level_args; i++) {
        if (add_level(q, level_args[i]) != 0) {
            fprintf(stderr, "Error: invalid level definition '%s' (expected NAME=WORD,WORD).\n", level_args[i]);
            return 2;
        }
    }
    build_level_table(q);
    return 0;
}

/* Searches the file. Opens the export file first when export_path is given.
 * Returns 0, or 2 after printing an error. */
static int run_search(Query *q, Exporter *ex, const char *export_path, const char *path, RunResult *res) {
    memset(res, 0, sizeof *res);
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "Error: cannot open '%s'.\n", path);
        return 2;
    }
    if (export_path) {
        ex->fp = fopen(export_path, "wb"); /* binary: no newline translation */
        if (!ex->fp) {
            fprintf(stderr, "Error: cannot write '%s'.\n", export_path);
            fclose(f);
            return 2;
        }
        setvbuf(ex->fp, NULL, _IOFBF, 1u << 16);
        export_start(ex);
    }

#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY); /* no \n -> \r\n translation */
#endif
    setvbuf(stdout, NULL, _IOFBF, 1u << 16);

    Scanner sc;
    scanner_init(&sc, q, q->dfa, ex, 0, 0);
    unsigned long long line_no = 0, consumed = 0;
    int failed = 0;
    MappedFile map;
    if (!q->no_mmap && map_open(path, &map) == 0) {
        prepare_mapped(q, map.data, map.size);
        int threads = q->threads ? q->threads : lg_cpu_count();
        if (!q->threads && threads > MAX_AUTO_THREADS) {
            threads = MAX_AUTO_THREADS;
        }
        size_t chunks = chunk_count(map.size);
        /* -m makes the first matches the only ones that matter: not worth the threads */
        if (q->max_matches || map.size < PAR_MIN_BYTES || chunks < 2) {
            threads = 1;
        }
        if ((size_t)threads > chunks) {
            threads = (int)chunks;
        }
        if (threads > 1) {
            scan_mapped_parallel(q, ex, map.data, map.size, threads, &line_no, &res->total, &failed);
            consumed = map.size;
        } else {
            scan_mapped(&sc, map.data, map.size, &line_no, &consumed);
            res->total = sc.count;
        }
        map_close(&map);
    } else if (scan_buffered(&sc, f, &line_no, &consumed) != 0) {
        fclose(f);
        return 2;
    } else {
        res->total = sc.count;
    }
    fclose(f);

    res->lines = line_no;
    res->bytes = consumed;
    res->export_failed = export_finish(ex);
    fflush(stdout);
    res->stdout_failed = failed || ferror(stdout);
    return 0;
}

#endif
