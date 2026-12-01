/* lg_delegate.h - hand a command over to loggrep.py.
 *
 * loggrep (the C program) handles the common searches by itself. Whatever it does
 * not cover (--help, mistakes in the command line, regular expressions the C engine
 * cannot run, accents in the arguments, a queries.json it does not understand...)
 * is passed, untouched, to "python loggrep.py", which lives next to it. That way the
 * answer is always the one loggrep.py would give. Set LOGGREP_DEBUG=1 to see why
 * a command was handed over, and LOGGREP_PYTHON to choose the interpreter. */
#ifndef LG_DELEGATE_H
#define LG_DELEGATE_H

#include "lg_platform.h"

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

/* The folder the running program lives in. */
static void lg_exe_dir(const char *argv0, char *dir, size_t cap) {
    char path[4096];
    path[0] = '\0';
#ifdef _WIN32
    DWORD n = GetModuleFileNameA(NULL, path, (DWORD)sizeof path);
    if (n == 0 || n >= sizeof path) {
        snprintf(path, sizeof path, "%s", argv0);
    }
    char *slash = strrchr(path, '\\');
    char *slash2 = strrchr(path, '/');
    if (slash2 && (!slash || slash2 > slash)) {
        slash = slash2;
    }
#else
    ssize_t n = readlink("/proc/self/exe", path, sizeof path - 1);
    if (n > 0) {
        path[n] = '\0';
    } else {
#ifdef __APPLE__
        uint32_t size = (uint32_t)sizeof path;
        if (_NSGetExecutablePath(path, &size) != 0) {
            snprintf(path, sizeof path, "%s", argv0);
        }
#else
        snprintf(path, sizeof path, "%s", argv0);
#endif
    }
    char *slash = strrchr(path, '/');
#endif
    if (slash) {
        *slash = '\0';
        snprintf(dir, cap, "%s", path);
    } else {
        snprintf(dir, cap, "%s", ".");
    }
}

static int lg_file_exists(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f) {
        fclose(f);
        return 1;
    }
    return 0;
}

#ifdef _WIN32

/* Adds one argument to a command line, quoted the way CreateProcess expects. */
static int lg_append_quoted(char **line, size_t *len, size_t *cap, const char *arg) {
    size_t need = strlen(arg) * 2 + 4;
    if (*len + need + 2 > *cap) {
        size_t bigger = (*len + need + 2) * 2;
        char *p = realloc(*line, bigger);
        if (!p) {
            return -1;
        }
        *line = p;
        *cap = bigger;
    }
    char *o = *line + *len;
    if (*len > 0) {
        *o++ = ' ';
    }
    if (*arg && !strpbrk(arg, " \t\"")) {
        size_t n = strlen(arg);
        memcpy(o, arg, n);
        o += n;
    } else {
        *o++ = '"';
        for (const char *a = arg;; a++) {
            size_t slashes = 0;
            while (*a == '\\') {
                slashes++;
                a++;
            }
            if (*a == '\0') {
                memset(o, '\\', slashes * 2);
                o += slashes * 2;
                break;
            }
            if (*a == '"') {
                memset(o, '\\', slashes * 2 + 1);
                o += slashes * 2 + 1;
            } else {
                memset(o, '\\', slashes);
                o += slashes;
            }
            *o++ = *a;
        }
        *o++ = '"';
    }
    *len = (size_t)(o - *line);
    return 0;
}

#endif

/* Runs "python loggrep.py <the same arguments>". On POSIX it replaces this process
 * and only returns if no Python could be started; on Windows it waits and returns
 * the exit code of the child. */
static int lg_delegate(int argc, char **argv, const char *why) {
    if (getenv("LOGGREP_DEBUG")) {
        fprintf(stderr, "loggrep: handing over to loggrep.py (%s)\n", why);
    }
    char dir[4096], script[4200];
    lg_exe_dir(argv[0], dir, sizeof dir);
    snprintf(script, sizeof script, "%s/loggrep.py", dir);
    if (!lg_file_exists(script)) {
        fprintf(stderr,
                "Error: this search needs loggrep.py (%s), but it was not found next to loggrep.\n"
                "Copy loggrep.py into the same folder, or run: python loggrep.py <the same arguments>\n",
                why);
        return 2;
    }
    const char *forced = getenv("LOGGREP_PYTHON");
#ifdef _WIN32
    const char *candidates[] = {forced, "python", "py", "python3", NULL};
#else
    const char *candidates[] = {forced, "python3", "python", NULL};
#endif
    for (int c = 0; candidates[c] || c == 0; c++) {
        const char *python = candidates[c];
        if (!python) {
            if (forced) {
                break;
            }
            continue;
        }
        if (c > 0 && forced) {
            break; /* an interpreter was chosen explicitly: no others */
        }
#ifdef _WIN32
        char *line = NULL;
        size_t len = 0, cap = 0;
        int ok = lg_append_quoted(&line, &len, &cap, python) == 0 && lg_append_quoted(&line, &len, &cap, script) == 0;
        for (int i = 1; ok && i < argc; i++) {
            ok = lg_append_quoted(&line, &len, &cap, argv[i]) == 0;
        }
        if (!ok) {
            free(line);
            break;
        }
        line[len] = '\0';
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        if (CreateProcessA(NULL, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            DWORD code = 1;
            WaitForSingleObject(pi.hProcess, INFINITE);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            free(line);
            return (int)code;
        }
        free(line);
#else
        char **args = malloc(((size_t)argc + 3) * sizeof *args);
        if (!args) {
            break;
        }
        args[0] = (char *)python;
        args[1] = script;
        for (int i = 1; i < argc; i++) {
            args[i + 1] = argv[i];
        }
        args[argc + 1] = NULL;
        fflush(stdout);
        fflush(stderr);
        execvp(python, args); /* only returns if it failed */
        free(args);
#endif
    }
    fputs("Error: this search needs Python, which could not be started.\n"
          "Install Python, or set LOGGREP_PYTHON to the interpreter to use.\n",
          stderr);
    return 2;
}

#endif
