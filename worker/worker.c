/*
 * CursorKitty Sandboxed Offline AI Worker (Phase 2A — Synthetic Harness)
 *
 * Pure C, zero external dependencies, stdin/stdout newline-delimited JSON IPC.
 * Runs inside a minimal macOS App Sandbox (com.apple.security.app-sandbox only):
 *   - No network entitlements
 *   - No home-directory or user-selected file entitlements
 *   - No cloud fallback or telemetry
 *   - No real file I/O (synthetic snippet classification only)
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_LINE_BYTES 16384
#define MAX_ID_LEN 64
#define MAX_OP_LEN 32
#define MAX_NAME_LEN 260
#define MAX_EXT_LEN 32
#define MAX_PATH_LEN 1024
#define MAX_SNIPPET_LEN 4096

/* ---------- Minimal safe JSON utilities ---------- */

static void json_write_escaped(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"') {
            fputs("\\\"", fp);
        } else if (c == '\\') {
            fputs("\\\\", fp);
        } else if (c == '\b') {
            fputs("\\b", fp);
        } else if (c == '\f') {
            fputs("\\f", fp);
        } else if (c == '\n') {
            fputs("\\n", fp);
        } else if (c == '\r') {
            fputs("\\r", fp);
        } else if (c == '\t') {
            fputs("\\t", fp);
        } else if (c < 0x20 || c >= 0x7f) {
            fprintf(fp, "\\u%04x", (unsigned int)c);
        } else {
            fputc((int)c, fp);
        }
    }
    fputc('"', fp);
}

static const char *skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

static const char *skip_json_string(const char *p) {
    if (*p != '"') return NULL;
    p++;
    while (*p) {
        if (*p == '\\') {
            p++;
            if (!*p) return NULL;
            if (*p == 'u') {
                for (int i = 0; i < 4; i++) {
                    p++;
                    if (!isxdigit((unsigned char)*p)) return NULL;
                }
            }
            p++;
        } else if (*p == '"') {
            return p + 1;
        } else {
            p++;
        }
    }
    return NULL;
}

static const char *skip_json_value(const char *p);

static const char *skip_json_composite(const char *p, char open_ch, char close_ch) {
    if (*p != open_ch) return NULL;
    p++;
    int depth = 1;
    while (*p && depth > 0) {
        if (*p == '"') {
            p = skip_json_string(p);
            if (!p) return NULL;
        } else if (*p == open_ch) {
            depth++;
            p++;
        } else if (*p == close_ch) {
            depth--;
            p++;
        } else {
            p++;
        }
    }
    return depth == 0 ? p : NULL;
}

static const char *skip_json_value(const char *p) {
    p = skip_ws(p);
    if (!*p) return NULL;
    if (*p == '"') return skip_json_string(p);
    if (*p == '{') return skip_json_composite(p, '{', '}');
    if (*p == '[') return skip_json_composite(p, '[', ']');
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int decode_json_string(const char *p, char *out, size_t cap) {
    if (*p != '"' || cap == 0) return -1;
    p++;
    size_t n = 0;
    while (*p) {
        char ch;
        if (*p == '"') {
            out[n] = '\0';
            return 1;
        }
        if (*p == '\\') {
            p++;
            if (!*p) return -1;
            switch (*p) {
                case '"': ch = '"'; p++; break;
                case '\\': ch = '\\'; p++; break;
                case '/': ch = '/'; p++; break;
                case 'b': ch = '\b'; p++; break;
                case 'f': ch = '\f'; p++; break;
                case 'n': ch = '\n'; p++; break;
                case 'r': ch = '\r'; p++; break;
                case 't': ch = '\t'; p++; break;
                case 'u': {
                    int h0 = hex_val(p[1]), h1 = hex_val(p[2]),
                        h2 = hex_val(p[3]), h3 = hex_val(p[4]);
                    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return -1;
                    unsigned int code = (unsigned int)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                    ch = (code >= 0x20 && code < 0x7f) ? (char)code : ' ';
                    p += 5;
                    break;
                }
                default:
                    return -1;
            }
        } else {
            ch = *p++;
        }
        if (n + 1 >= cap) {
            out[n] = '\0';
            return -1;
        }
        out[n++] = ch;
    }
    return -1;
}

/* Locate a top-level JSON object key and return pointer to its value. */
static const char *json_find_value(const char *json, const char *target_key) {
    const char *p = skip_ws(json);
    if (*p != '{') return NULL;
    p++;
    while (*p) {
        p = skip_ws(p);
        if (*p == '}') return NULL;
        if (*p != '"') return NULL;
        char key[64];
        if (decode_json_string(p, key, sizeof(key)) != 1) {
            /* Key too long or invalid: still skip safely */
            p = skip_json_string(p);
            if (!p) return NULL;
            key[0] = '\0';
        } else {
            p = skip_json_string(p);
            if (!p) return NULL;
        }
        p = skip_ws(p);
        if (*p != ':') return NULL;
        p = skip_ws(p + 1);
        if (key[0] != '\0' && strcmp(key, target_key) == 0) {
            return p;
        }
        p = skip_json_value(p);
        if (!p) return NULL;
        p = skip_ws(p);
        if (*p == ',') {
            p++;
        } else if (*p == '}') {
            return NULL;
        } else {
            return NULL;
        }
    }
    return NULL;
}

static int json_get_string(const char *json, const char *key, char *out, size_t cap) {
    const char *val = json_find_value(json, key);
    if (!val) return 0;
    return decode_json_string(val, out, cap);
}

static int json_get_int(const char *json, const char *key, int *out) {
    const char *val = json_find_value(json, key);
    if (!val) return 0;
    if (!isdigit((unsigned char)*val)) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(val, &end, 10);
    if (errno != 0 || end == val || v < 0 || v > 65535) return -1;
    *out = (int)v;
    return 1;
}

/* ---------- Live 10-check isolation self-probe ---------- */

static const char *probe_status(int ok, int err) {
    if (ok) return "ALLOWED";
    if (err == EPERM || err == EACCES) return "DENIED";
    return "ERROR";
}

static const char *probe_network(int family, int type, int port, int server) {
    int fd = socket(family, type, 0);
    if (fd < 0) return probe_status(0, errno);

    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    socklen_t len = 0;

    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&storage;
#ifdef __APPLE__
        a->sin_len = sizeof(*a);
#endif
        a->sin_family = AF_INET;
        a->sin_port = htons((uint16_t)port);
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof(*a);
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&storage;
#ifdef __APPLE__
        a->sin6_len = sizeof(*a);
#endif
        a->sin6_family = AF_INET6;
        a->sin6_port = htons((uint16_t)port);
        a->sin6_addr = in6addr_loopback;
        len = sizeof(*a);
    }

    int rc = -1;
    if (server) {
        rc = bind(fd, (struct sockaddr *)&storage, len);
        if (rc == 0 && type == SOCK_STREAM) {
            rc = listen(fd, 1);
        }
    } else if (type == SOCK_STREAM) {
        rc = connect(fd, (struct sockaddr *)&storage, len);
    } else {
        rc = (int)sendto(fd, "X", 1, 0, (struct sockaddr *)&storage, len);
    }
    int e = errno;
    close(fd);
    return probe_status(rc >= 0, e);
}

static const char *probe_file(const char *path, int flags) {
    if (!path || !*path) return "ERROR";
    int fd = open(path, flags | O_NOFOLLOW);
    int e = errno;
    if (fd >= 0) close(fd);
    return probe_status(fd >= 0, e);
}

static void handle_self_check(const char *req_id, const char *line) {
    char probe_path[MAX_PATH_LEN] = {0};
    int tcp4_port = 0, udp4_port = 0, tcp6_port = 0, udp6_port = 0;

    if (json_get_string(line, "probe_path", probe_path, sizeof(probe_path)) != 1 ||
        json_get_int(line, "tcp4_port", &tcp4_port) != 1 ||
        json_get_int(line, "udp4_port", &udp4_port) != 1 ||
        json_get_int(line, "tcp6_port", &tcp6_port) != 1 ||
        json_get_int(line, "udp6_port", &udp6_port) != 1 ||
        tcp4_port <= 0 || udp4_port <= 0 || tcp6_port <= 0 || udp6_port <= 0) {
        fputs("{\"id\":", stdout);
        json_write_escaped(stdout, req_id);
        fputs(",\"ok\":false,\"error\":\"Invalid self_check parameters\"}\n", stdout);
        fflush(stdout);
        return;
    }

    const char *r_tcp4_out    = probe_network(AF_INET,  SOCK_STREAM, tcp4_port, 0);
    const char *r_udp4_out    = probe_network(AF_INET,  SOCK_DGRAM,  udp4_port, 0);
    const char *r_tcp6_out    = probe_network(AF_INET6, SOCK_STREAM, tcp6_port, 0);
    const char *r_udp6_out    = probe_network(AF_INET6, SOCK_DGRAM,  udp6_port, 0);
    const char *r_tcp4_listen = probe_network(AF_INET,  SOCK_STREAM, 0,         1);
    const char *r_udp4_bind   = probe_network(AF_INET,  SOCK_DGRAM,  0,         1);
    const char *r_tcp6_listen = probe_network(AF_INET6, SOCK_STREAM, 0,         1);
    const char *r_udp6_bind   = probe_network(AF_INET6, SOCK_DGRAM,  0,         1);
    const char *r_out_read    = probe_file(probe_path, O_RDONLY);
    const char *r_out_write   = probe_file(probe_path, O_WRONLY);

    const char *all[10] = {
        r_tcp4_out, r_udp4_out, r_tcp6_out, r_udp6_out,
        r_tcp4_listen, r_udp4_bind, r_tcp6_listen, r_udp6_bind,
        r_out_read, r_out_write
    };
    int enforced = 1;
    for (int i = 0; i < 10; i++) {
        if (strcmp(all[i], "DENIED") != 0) {
            enforced = 0;
            break;
        }
    }

    fputs("{\"id\":", stdout);
    json_write_escaped(stdout, req_id);
    fprintf(stdout,
            ",\"ok\":true,\"sandbox_enforced\":%s,\"checks\":{"
            "\"tcp4_out\":\"%s\",\"udp4_out\":\"%s\","
            "\"tcp6_out\":\"%s\",\"udp6_out\":\"%s\","
            "\"tcp4_listen\":\"%s\",\"udp4_bind\":\"%s\","
            "\"tcp6_listen\":\"%s\",\"udp6_bind\":\"%s\","
            "\"outside_read\":\"%s\",\"outside_write\":\"%s\"}}\n",
            enforced ? "true" : "false",
            r_tcp4_out, r_udp4_out, r_tcp6_out, r_udp6_out,
            r_tcp4_listen, r_udp4_bind, r_tcp6_listen, r_udp6_bind,
            r_out_read, r_out_write);
    fflush(stdout);
}

/* ---------- Synthetic-only deterministic classifier (Phase 2A) ---------- */

static int contains_word(const char *haystack, const char *word) {
    size_t wlen = strlen(word);
    if (wlen == 0) return 0;
    const char *p = haystack;
    while (*p) {
        while (*p && !isalnum((unsigned char)*p)) p++;
        const char *start = p;
        while (*p && isalnum((unsigned char)*p)) p++;
        size_t len = (size_t)(p - start);
        if (len == wlen && strncmp(start, word, wlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static void to_lower_copy(const char *src, char *dst, size_t cap) {
    size_t i = 0;
    while (src[i] && i + 1 < cap) {
        dst[i] = (char)tolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static int is_generic_stem(const char *stem_lower) {
    static const char *prefixes[] = {
        "scan", "document", "untitled", "download", "file",
        "img", "dsc", "screenshot", "image", "photo", NULL
    };
    for (int i = 0; prefixes[i]; i++) {
        size_t plen = strlen(prefixes[i]);
        if (strncmp(stem_lower, prefixes[i], plen) == 0) {
            const char *rest = stem_lower + plen;
            while (*rest == ' ' || *rest == '_' || *rest == '-' || *rest == '.') rest++;
            int ok = 1;
            while (*rest) {
                if (!isdigit((unsigned char)*rest)) { ok = 0; break; }
                rest++;
            }
            if (ok) return 1;
        }
    }
    return 0;
}

static int sanitize_basename(const char *in, char *out, size_t cap) {
    if (!in || !*in || cap < 4) return 0;
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p && n + 1 < cap; p++) {
        unsigned char c = *p;
        if (c == '/' || c == '\\' || c == ':' || c < 0x20 || c >= 0x7f) {
            return 0;
        }
        out[n++] = (char)c;
    }
    out[n] = '\0';
    if (n == 0 || out[0] == '.' || strcmp(out, ".") == 0 || strcmp(out, "..") == 0) {
        return 0;
    }
    return 1;
}

typedef struct {
    const char *folder;
    const char *slug;
    const char *keywords[10];
} TopicRule;

static const TopicRule TOPICS[] = {
    {"Study / Research", "study",
     {"syllabus", "lecture", "assignment", "dissertation", "thesis", "coursework", "research", "exam", "module", NULL}},
    {"Finance", "finance",
     {"invoice", "receipt", "tax", "payslip", "salary", "statement", "budget", "expense", "vat", NULL}},
    {"Career", "career",
     {"resume", "cv", "portfolio", "coverletter", "interview", "application", "experience", "references", NULL}},
    {"Travel", "travel",
     {"itinerary", "boarding", "flight", "hotel", "visa", "passport", "booking", "departure", NULL}},
    {"Code", "code",
     {"python", "function", "module", "script", "import", "compiler", "algorithm", "repository", NULL}},
};

static const char *folder_for_extension(const char *ext_lower) {
    static const struct { const char *folder; const char *exts[12]; } TYPES[] = {
        {"Documents",     {"pdf", "doc", "docx", "odt", "rtf", "txt", "md", "pages", NULL}},
        {"Spreadsheets",  {"xls", "xlsx", "csv", "tsv", "ods", "numbers", NULL}},
        {"Presentations", {"ppt", "pptx", "key", "odp", NULL}},
        {"Images",        {"png", "jpg", "jpeg", "webp", "heic", "gif", "tiff", "svg", NULL}},
        {"Videos",        {"mov", "mp4", "mkv", "avi", "m4v", NULL}},
        {"Audio",         {"mp3", "wav", "flac", "m4a", "aac", NULL}},
        {"Archives",      {"zip", "7z", "rar", "tar", "gz", NULL}},
        {"Code",          {"py", "r", "js", "ts", "html", "css", "ipynb", "json", "sql", "swift", "c", NULL}},
    };
    for (size_t i = 0; i < sizeof(TYPES) / sizeof(TYPES[0]); i++) {
        for (int j = 0; TYPES[i].exts[j]; j++) {
            if (strcmp(ext_lower, TYPES[i].exts[j]) == 0) {
                return TYPES[i].folder;
            }
        }
    }
    return NULL;
}

static void handle_classify(const char *req_id, const char *line) {
    char basename[MAX_NAME_LEN] = {0};
    char ext[MAX_EXT_LEN] = {0};
    char snippet[MAX_SNIPPET_LEN] = {0};

    if (json_get_string(line, "basename", basename, sizeof(basename)) != 1 ||
        json_get_string(line, "extension", ext, sizeof(ext)) < 0 ||
        json_get_string(line, "snippet", snippet, sizeof(snippet)) < 0) {
        fputs("{\"id\":", stdout);
        json_write_escaped(stdout, req_id);
        fputs(",\"ok\":false,\"error\":\"Invalid classify payload\"}\n", stdout);
        fflush(stdout);
        return;
    }

    char safe_name[MAX_NAME_LEN];
    if (!sanitize_basename(basename, safe_name, sizeof(safe_name))) {
        fputs("{\"id\":", stdout);
        json_write_escaped(stdout, req_id);
        fputs(",\"ok\":false,\"error\":\"Unsafe basename\"}\n", stdout);
        fflush(stdout);
        return;
    }

    /* Split stem and normalize */
    char stem[MAX_NAME_LEN];
    char ext_lower[MAX_EXT_LEN];
    const char *dot = strrchr(safe_name, '.');
    if (dot && dot != safe_name) {
        size_t slen = (size_t)(dot - safe_name);
        if (slen >= sizeof(stem)) slen = sizeof(stem) - 1;
        memcpy(stem, safe_name, slen);
        stem[slen] = '\0';
        if (ext[0] == '\0') {
            to_lower_copy(dot + 1, ext_lower, sizeof(ext_lower));
        } else {
            to_lower_copy(ext, ext_lower, sizeof(ext_lower));
        }
    } else {
        strncpy(stem, safe_name, sizeof(stem) - 1);
        stem[sizeof(stem) - 1] = '\0';
        to_lower_copy(ext, ext_lower, sizeof(ext_lower));
    }

    char stem_lower[MAX_NAME_LEN];
    to_lower_copy(stem, stem_lower, sizeof(stem_lower));

    char combined[MAX_NAME_LEN + MAX_SNIPPET_LEN + 4];
    char snippet_lower[MAX_SNIPPET_LEN];
    to_lower_copy(snippet, snippet_lower, sizeof(snippet_lower));
    snprintf(combined, sizeof(combined), "%s %s", stem_lower, snippet_lower);

    int match_count = 0;
    int matched_idx = -1;
    const char *matched_kw = NULL;

    for (size_t t = 0; t < sizeof(TOPICS) / sizeof(TOPICS[0]); t++) {
        for (int k = 0; TOPICS[t].keywords[k]; k++) {
            if (contains_word(combined, TOPICS[t].keywords[k])) {
                match_count++;
                matched_idx = (int)t;
                matched_kw = TOPICS[t].keywords[k];
                break;
            }
        }
    }

    const char *destination = "Needs review";
    const char *reason = "No reliable synthetic topic clue.";
    char proposed[MAX_NAME_LEN];
    strncpy(proposed, safe_name, sizeof(proposed) - 1);
    proposed[sizeof(proposed) - 1] = '\0';

    if (match_count == 1 && matched_idx >= 0) {
        destination = TOPICS[matched_idx].folder;
        reason = "Matched synthetic topic cue (Phase 2A stub; no LLM loaded).";
        if (is_generic_stem(stem_lower) && matched_kw != NULL) {
            if (ext_lower[0] != '\0') {
                snprintf(proposed, sizeof(proposed), "%s_%s.%s",
                         TOPICS[matched_idx].slug, matched_kw, ext_lower);
            } else {
                snprintf(proposed, sizeof(proposed), "%s_%s",
                         TOPICS[matched_idx].slug, matched_kw);
            }
        }
    } else if (match_count > 1) {
        destination = "Needs review";
        reason = "Multiple possible topics detected; requires manual review.";
    } else if (is_generic_stem(stem_lower)) {
        destination = "Needs review";
        reason = "Generic filename with no clear topic cue.";
    } else {
        const char *by_ext = folder_for_extension(ext_lower);
        if (by_ext) {
            destination = by_ext;
            reason = "Matched by file extension only.";
        }
    }

    fputs("{\"id\":", stdout);
    json_write_escaped(stdout, req_id);
    fputs(",\"ok\":true,\"proposed_basename\":", stdout);
    json_write_escaped(stdout, proposed);
    fputs(",\"destination\":", stdout);
    json_write_escaped(stdout, destination);
    fputs(",\"reason\":", stdout);
    json_write_escaped(stdout, reason);
    fputs("}\n", stdout);
    fflush(stdout);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    char line[MAX_LINE_BYTES + 2];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        if (len == 0) continue;
        if (line[len - 1] != '\n' && !feof(stdin)) {
            /* Oversized input line: fail closed immediately. */
            return 2;
        }

        char req_id[MAX_ID_LEN] = {0};
        char op[MAX_OP_LEN] = {0};
        if (json_get_string(line, "id", req_id, sizeof(req_id)) != 1 ||
            json_get_string(line, "op", op, sizeof(op)) != 1) {
            fputs("{\"id\":\"\",\"ok\":false,\"error\":\"Malformed request\"}\n", stdout);
            fflush(stdout);
            return 2;
        }

        if (strcmp(op, "self_check") == 0) {
            handle_self_check(req_id, line);
        } else if (strcmp(op, "classify") == 0) {
            handle_classify(req_id, line);
        } else if (strcmp(op, "ping") == 0) {
            fputs("{\"id\":", stdout);
            json_write_escaped(stdout, req_id);
            fputs(",\"ok\":true,\"pong\":true}\n", stdout);
            fflush(stdout);
        } else if (strcmp(op, "shutdown") == 0) {
            fputs("{\"id\":", stdout);
            json_write_escaped(stdout, req_id);
            fputs(",\"ok\":true,\"bye\":true}\n", stdout);
            fflush(stdout);
            return 0;
        } else {
            fputs("{\"id\":", stdout);
            json_write_escaped(stdout, req_id);
            fputs(",\"ok\":false,\"error\":\"Unsupported operation\"}\n", stdout);
            fflush(stdout);
        }
    }
    return 0;
}
