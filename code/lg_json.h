/* lg_json.h - a small, strict JSON reader (RFC 8259), enough to read queries.json.
 *
 * It accepts only documents that Python's json module also accepts and reads
 * the same way (it is stricter in a few corners: NaN/Infinity, lone surrogates and
 * \u0000 are refused). Anything it refuses is simply left to loggrep.py, which then
 * reports the precise error. Strings are kept as UTF-8. */
#ifndef LG_JSON_H
#define LG_JSON_H

#include "lg_platform.h"

typedef enum { J_NULL, J_BOOL, J_NUMBER, J_STRING, J_ARRAY, J_OBJECT } JsonType;

typedef struct JsonValue JsonValue;
struct JsonValue {
    JsonType type;
    int boolean;       /* J_BOOL */
    char *string;      /* J_STRING: UTF-8, NUL-terminated */
    size_t count;      /* J_ARRAY, J_OBJECT: number of items */
    size_t cap;
    JsonValue **items; /* the items of an array, or the values of an object */
    char **keys;       /* J_OBJECT: the keys, in file order */
};

#define JSON_MAX_DEPTH 100

typedef struct {
    const unsigned char *p, *end;
    int depth;
} JsonReader;

static void json_free(JsonValue *v) {
    if (!v) {
        return;
    }
    for (size_t i = 0; i < v->count; i++) {
        json_free(v->items[i]);
        if (v->keys) {
            free(v->keys[i]);
        }
    }
    free(v->items);
    free(v->keys);
    free(v->string);
    free(v);
}

static JsonValue *json_new(JsonType type) {
    JsonValue *v = calloc(1, sizeof *v);
    if (v) {
        v->type = type;
    }
    return v;
}

static void json_skip_space(JsonReader *r) {
    while (r->p < r->end && (*r->p == ' ' || *r->p == '\t' || *r->p == '\n' || *r->p == '\r')) {
        r->p++;
    }
}

/* Length of the well-formed UTF-8 sequence at s (at most n bytes), or 0. */
static size_t json_utf8_len(const unsigned char *s, size_t n) {
    unsigned char c = s[0];
    size_t need;
    unsigned char lo = 0x80, hi = 0xBF;
    if (c < 0x80) {
        return 1;
    } else if (c >= 0xC2 && c <= 0xDF) {
        need = 1;
    } else if (c >= 0xE0 && c <= 0xEF) {
        need = 2;
        if (c == 0xE0) {
            lo = 0xA0;
        } else if (c == 0xED) {
            hi = 0x9F;
        }
    } else if (c >= 0xF0 && c <= 0xF4) {
        need = 3;
        if (c == 0xF0) {
            lo = 0x90;
        } else if (c == 0xF4) {
            hi = 0x8F;
        }
    } else {
        return 0;
    }
    if (n < need + 1 || s[1] < lo || s[1] > hi) {
        return 0;
    }
    for (size_t i = 2; i <= need; i++) {
        if (s[i] < 0x80 || s[i] > 0xBF) {
            return 0;
        }
    }
    return need + 1;
}

static int json_hex4(const unsigned char *s, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned c = s[i], d;
        if (c >= '0' && c <= '9') {
            d = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            d = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            d = c - 'A' + 10;
        } else {
            return 0;
        }
        v = v * 16 + d;
    }
    *out = v;
    return 1;
}

static size_t json_put_utf8(unsigned char *out, unsigned cp) {
    if (cp < 0x80) {
        out[0] = (unsigned char)cp;
        return 1;
    } else if (cp < 0x800) {
        out[0] = (unsigned char)(0xC0 | (cp >> 6));
        out[1] = (unsigned char)(0x80 | (cp & 0x3F));
        return 2;
    } else if (cp < 0x10000) {
        out[0] = (unsigned char)(0xE0 | (cp >> 12));
        out[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (unsigned char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (unsigned char)(0xF0 | (cp >> 18));
    out[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (unsigned char)(0x80 | (cp & 0x3F));
    return 4;
}

/* Reads a string; r->p is on the opening quote. Returns a malloc'ed UTF-8 string or NULL. */
static char *json_read_string(JsonReader *r) {
    const unsigned char *p = r->p + 1;
    size_t cap = (size_t)(r->end - p) + 1; /* decoded text is never longer than the source */
    unsigned char *out = malloc(cap), *o = out;
    if (!out) {
        return NULL;
    }
    for (;;) {
        if (p >= r->end) {
            goto fail; /* unterminated */
        }
        unsigned char c = *p;
        if (c == '"') {
            p++;
            break;
        }
        if (c < 0x20) {
            goto fail; /* raw control characters are not allowed */
        }
        if (c == '\\') {
            if (p + 1 >= r->end) {
                goto fail;
            }
            unsigned char e = p[1];
            p += 2;
            switch (e) {
            case '"': *o++ = '"'; break;
            case '\\': *o++ = '\\'; break;
            case '/': *o++ = '/'; break;
            case 'b': *o++ = '\b'; break;
            case 'f': *o++ = '\f'; break;
            case 'n': *o++ = '\n'; break;
            case 'r': *o++ = '\r'; break;
            case 't': *o++ = '\t'; break;
            case 'u': {
                unsigned cp;
                if (r->end - p < 4 || !json_hex4(p, &cp)) {
                    goto fail;
                }
                p += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF) { /* a surrogate pair */
                    unsigned low;
                    if (r->end - p < 6 || p[0] != '\\' || p[1] != 'u' || !json_hex4(p + 2, &low) ||
                        low < 0xDC00 || low > 0xDFFF) {
                        goto fail;
                    }
                    p += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    goto fail; /* a lone surrogate */
                }
                if (cp == 0) {
                    goto fail; /* NUL cannot live in a C string */
                }
                o += json_put_utf8(o, cp);
                break;
            }
            default:
                goto fail;
            }
            continue;
        }
        size_t n = json_utf8_len(p, (size_t)(r->end - p));
        if (n == 0) {
            goto fail;
        }
        memcpy(o, p, n);
        o += n;
        p += n;
    }
    *o = '\0';
    r->p = p;
    return (char *)out;
fail:
    free(out);
    return NULL;
}

static int json_read_number(JsonReader *r) {
    const unsigned char *p = r->p;
    if (p < r->end && *p == '-') {
        p++;
    }
    if (p >= r->end) {
        return 0;
    }
    if (*p == '0') {
        p++;
    } else if (*p >= '1' && *p <= '9') {
        while (p < r->end && *p >= '0' && *p <= '9') {
            p++;
        }
    } else {
        return 0;
    }
    if (p < r->end && *p == '.') {
        p++;
        if (p >= r->end || *p < '0' || *p > '9') {
            return 0;
        }
        while (p < r->end && *p >= '0' && *p <= '9') {
            p++;
        }
    }
    if (p < r->end && (*p == 'e' || *p == 'E')) {
        p++;
        if (p < r->end && (*p == '+' || *p == '-')) {
            p++;
        }
        if (p >= r->end || *p < '0' || *p > '9') {
            return 0;
        }
        while (p < r->end && *p >= '0' && *p <= '9') {
            p++;
        }
    }
    r->p = p;
    return 1;
}

static int json_push(JsonValue *container, char *key, JsonValue *item) {
    if (container->count == container->cap) {
        size_t cap = container->cap ? container->cap * 2 : 8;
        JsonValue **items = realloc(container->items, cap * sizeof *items);
        if (!items) {
            return 0;
        }
        container->items = items;
        if (container->type == J_OBJECT) {
            char **keys = realloc(container->keys, cap * sizeof *keys);
            if (!keys) {
                return 0;
            }
            container->keys = keys;
        }
        container->cap = cap;
    }
    container->items[container->count] = item;
    if (container->type == J_OBJECT) {
        container->keys[container->count] = key;
    }
    container->count++;
    return 1;
}

static JsonValue *json_read_value(JsonReader *r);

static JsonValue *json_read_container(JsonReader *r, JsonType type) {
    unsigned char close = type == J_ARRAY ? ']' : '}';
    JsonValue *v = json_new(type);
    if (!v || ++r->depth > JSON_MAX_DEPTH) {
        json_free(v);
        return NULL;
    }
    r->p++; /* the opening bracket */
    json_skip_space(r);
    if (r->p < r->end && *r->p == close) {
        r->p++;
        r->depth--;
        return v;
    }
    for (;;) {
        char *key = NULL;
        if (type == J_OBJECT) {
            json_skip_space(r);
            if (r->p >= r->end || *r->p != '"' || !(key = json_read_string(r))) {
                goto fail;
            }
            json_skip_space(r);
            if (r->p >= r->end || *r->p != ':') {
                free(key);
                goto fail;
            }
            r->p++;
        }
        JsonValue *item = json_read_value(r);
        if (!item) {
            free(key);
            goto fail;
        }
        int replaced = 0;
        for (size_t i = 0; key && i < v->count; i++) { /* a repeated key: the last value wins, in the first's place */
            if (strcmp(v->keys[i], key) == 0) {
                json_free(v->items[i]);
                v->items[i] = item;
                free(key);
                replaced = 1;
                break;
            }
        }
        if (!replaced && !json_push(v, key, item)) {
            json_free(item);
            free(key);
            goto fail;
        }
        json_skip_space(r);
        if (r->p < r->end && *r->p == ',') {
            r->p++;
            continue;
        }
        if (r->p < r->end && *r->p == close) {
            r->p++;
            r->depth--;
            return v;
        }
        goto fail;
    }
fail:
    json_free(v);
    return NULL;
}

static int json_literal(JsonReader *r, const char *word) {
    size_t n = strlen(word);
    if ((size_t)(r->end - r->p) >= n && memcmp(r->p, word, n) == 0) {
        r->p += n;
        return 1;
    }
    return 0;
}

static JsonValue *json_read_value(JsonReader *r) {
    json_skip_space(r);
    if (r->p >= r->end) {
        return NULL;
    }
    JsonValue *v;
    switch (*r->p) {
    case '{':
        return json_read_container(r, J_OBJECT);
    case '[':
        return json_read_container(r, J_ARRAY);
    case '"':
        v = json_new(J_STRING);
        if (v && !(v->string = json_read_string(r))) {
            json_free(v);
            return NULL;
        }
        return v;
    case 't':
    case 'f':
        v = json_new(J_BOOL);
        if (v && json_literal(r, "true")) {
            v->boolean = 1;
        } else if (v && json_literal(r, "false")) {
            v->boolean = 0;
        } else {
            json_free(v);
            return NULL;
        }
        return v;
    case 'n':
        v = json_new(J_NULL);
        if (v && !json_literal(r, "null")) {
            json_free(v);
            return NULL;
        }
        return v;
    default:
        v = json_new(J_NUMBER);
        if (v && !json_read_number(r)) {
            json_free(v);
            return NULL;
        }
        return v;
    }
}

/* Parses a whole document. Returns NULL if it is not valid JSON. */
static JsonValue *json_parse(const unsigned char *text, size_t len) {
    JsonReader r = {text, text + len, 0};
    JsonValue *v = json_read_value(&r);
    if (!v) {
        return NULL;
    }
    json_skip_space(&r);
    if (r.p != r.end) { /* extra data after the value */
        json_free(v);
        return NULL;
    }
    return v;
}

/* The value of 'key' in an object, or NULL. */
static const JsonValue *json_get(const JsonValue *object, const char *key) {
    if (!object || object->type != J_OBJECT) {
        return NULL;
    }
    for (size_t i = 0; i < object->count; i++) {
        if (strcmp(object->keys[i], key) == 0) {
            return object->items[i];
        }
    }
    return NULL;
}

#endif
