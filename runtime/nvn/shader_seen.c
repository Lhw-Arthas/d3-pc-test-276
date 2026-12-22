// The player's own shader list (shader_prep.h): every variant this player's game builds that the shipped list doesn't
// have, kept in cache/shader_seen.txt and prepared after the shipped list on the next start.
//
// Hot path (render thread, once per new pipeline / compute program of the process): the record's text form goes into
// an in-memory queue unless this process queued it already. A writer thread (started at the first record) loads what
// is known (the shipped list and the file), drops records already there and appends the rest in batches about a second
// apart; an atexit handler writes what is still queued. No file I/O on the render thread.
//
// The file is in the shipped list's format (G / C lines, shader_rec_format) plus one header line
// "# shader_seen game <id>": the id of the game files' shaders (shader_seen_prep_done), so a game update drops the
// records whose shaders are gone. Records hold no translator id (they are in NVN terms), so a new translator keeps
// them. Only hashes and pipeline state, as in the shipped list: no game data, no paths.
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "nvn.h"
#include "shader_prep.h"

#define SEEN_FILE "cache/shader_seen.txt"
#define SEEN_MAX 20000  // records kept at most

bool shader_seen_on(void) {
    static int v = -1;
    if (v < 0) {
        const char *e = getenv("LARECOMP_SHADER_SEEN");
        v = !(e && *e && !atoi(e)) && !shader_cold();  // (the cold player: neither read nor written)
    }
    return v;
}

// ------------------------------------------------------------------ a set of line hashes (open addressing, 0 = empty)
typedef struct { uint64_t *t; size_t cap, n; } HSet;

static uint64_t line_hash(const char *l, size_t n) {
    uint64_t h = shader_code_hash((const uint8_t *)l, n);
    return h ? h : 1;
}

static bool hs_add(HSet *s, uint64_t h) {  // false: already there
    if (s->n >= s->cap / 2) {
        if (s->cap > SIZE_MAX / 2) return false;
        size_t cap = s->cap ? s->cap * 2 : 4096;
        uint64_t *t = calloc(cap, sizeof *t);
        if (!t) return false;
        for (size_t i = 0; i < s->cap; i++)
            if (s->t[i]) {
                size_t j = s->t[i] & (cap - 1);
                while (t[j]) j = (j + 1) & (cap - 1);
                t[j] = s->t[i];
            }
        free(s->t);
        s->t = t, s->cap = cap;
    }
    size_t j = h & (s->cap - 1);
    while (s->t[j]) {
        if (s->t[j] == h) return false;
        j = (j + 1) & (s->cap - 1);
    }
    s->t[j] = h;
    s->n++;
    return true;
}

static bool hs_has(const HSet *s, uint64_t h) {
    if (!s->cap) return false;
    for (size_t j = h & (s->cap - 1); s->t[j]; j = (j + 1) & (s->cap - 1))
        if (s->t[j] == h) return true;
    return false;
}

// Each G / C line of text (trimmed of \r) -> fn
static void each_record(const char *text, void (*fn)(const char *line, size_t n, void *ctx), void *ctx) {
    for (const char *p = text; p && *p;) {
        const char *e = strchr(p, '\n');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        size_t m = n;
        while (m && (p[m - 1] == '\r' || p[m - 1] == ' ')) m--;
        if (m && (p[0] == 'G' || p[0] == 'C')) fn(p, m, ctx);
        p += n + (e != NULL);
    }
}

static void add_line(const char *l, size_t n, void *s) { hs_add(s, line_hash(l, n)); }

static HSet shipped;  // the shipped list's records (built once, read-only after)
static void shipped_load_once(void) { each_record(shader_prep_shipped_list(), add_line, &shipped); }
static void shipped_load(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, shipped_load_once);
}

bool shader_seen_shipped(const char *line) {
    shipped_load();
    return hs_has(&shipped, line_hash(line, strlen(line)));
}

static char *read_all(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long n = ftell(f);
    if (n < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    size_t len = (size_t)n;
    if (len == SIZE_MAX) { fclose(f); return NULL; }
    char *d = calloc(1, len + 1);
    if (d && len && (fread(d, 1, len, f) != len || ferror(f))) { free(d); d = NULL; }
    fclose(f);
    return d;
}

// ------------------------------------------------------------------ the queue and the writer
static pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;   // the queue, the process set
static pthread_cond_t q_cond = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t f_lock = PTHREAD_MUTEX_INITIALIZER;   // the file, the known set
static HSet q_seen;     // queued by this process
static char **q_tab;
static size_t q_n, q_cap;
static char **q_retry;  // (failed disk writes retained for the next writer pass)
static size_t q_retry_n;
static bool writer_started;

static HSet known;      // the shipped list and the file
static bool known_loaded;
static size_t file_n;   // records in the file
static uint64_t game_id;  // (shader_seen_prep_done; 0: not known yet)

static void known_load(void) {  // (f_lock held)
    if (known_loaded) return;
    known_loaded = true;
    shipped_load();
    for (size_t i = 0; i < shipped.cap; i++)
        if (shipped.t[i]) hs_add(&known, shipped.t[i]);
    char *d = read_all(SEEN_FILE);
    size_t before = known.n;
    each_record(d, add_line, &known);
    file_n = known.n - before;
    free(d);
}

static bool write_lines(char **tab, size_t n) {  // (f_lock held) retain the unwritten suffix for retry
    known_load();
    FILE *f = NULL;
    for (size_t i = 0; i < n; i++) {
        uint64_t h = line_hash(tab[i], strlen(tab[i]));
        if (file_n >= SEEN_MAX || hs_has(&known, h)) { free(tab[i]); tab[i] = NULL; continue; }
        if (!f) {
            struct stat sb;
            mkdir("cache", 0755);
            bool fresh = stat(SEEN_FILE, &sb) != 0 || sb.st_size == 0;
            f = fopen(SEEN_FILE, "ab");
            if (f && fresh && game_id && (fprintf(f, "# shader_seen game %016llx\n", (unsigned long long)game_id) < 0 || fflush(f) != 0)) {
                fclose(f);
                if (fresh) remove(SEEN_FILE);
                f = NULL;
            }
        }
        if (!f || fprintf(f, "%s\n", tab[i]) <= 0 || fflush(f) != 0) {
            if (f) fclose(f);
            memmove(tab, tab + i, (n - i) * sizeof *tab);
            pthread_mutex_lock(&q_lock);
            q_retry = tab;
            q_retry_n = n - i;
            pthread_cond_signal(&q_cond);
            pthread_mutex_unlock(&q_lock);
            return false;
        }
        hs_add(&known, h);
        file_n++;
        free(tab[i]);
        tab[i] = NULL;
        if (file_n == SEEN_MAX) LOG("[shader] seen list full (%d records)\n", SEEN_MAX);
    }
    if (f) fclose(f);
    free(tab);
    return true;
}

static void write_batch(void) {  // (f_lock held) retry old writes before taking newer queue entries
    pthread_mutex_lock(&q_lock);
    char **retry = q_retry;
    size_t retry_n = q_retry_n;
    q_retry = NULL, q_retry_n = 0;
    pthread_mutex_unlock(&q_lock);
    if (retry && !write_lines(retry, retry_n)) return;
    pthread_mutex_lock(&q_lock);
    char **tab = q_tab;
    size_t n = q_n;
    q_tab = NULL, q_n = q_cap = 0;
    pthread_mutex_unlock(&q_lock);
    if (n) write_lines(tab, n);
}

static void *writer(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&q_lock);
        while (!q_n && !q_retry) pthread_cond_wait(&q_cond, &q_lock);
        pthread_mutex_unlock(&q_lock);
        struct timespec ts = {1, 0};  // (gather a batch: new pipelines come in bursts)
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&f_lock);
        write_batch();
        pthread_mutex_unlock(&f_lock);
    }
    return NULL;
}

static void at_exit(void) {
    if (pthread_mutex_trylock(&f_lock)) return;  // (the writer is at it, or quit came from inside it)
    write_batch();
    pthread_mutex_unlock(&f_lock);
}

void shader_seen_note(const ShaderRec *r) {
    if (!shader_seen_on() || !r->vs || (r->kind == 'G' && !r->fs)) return;
    char line[2048];
    shader_rec_format(r, line, sizeof line);
    pthread_mutex_lock(&q_lock);
    char *copy = strdup(line);
    if (!copy) { pthread_mutex_unlock(&q_lock); return; }
    if (q_n == q_cap) {
        if (q_cap > SIZE_MAX / (2 * sizeof *q_tab)) { free(copy); pthread_mutex_unlock(&q_lock); return; }
        size_t cap = q_cap ? q_cap * 2 : 256;
        char **tab = realloc(q_tab, sizeof *q_tab * cap);
        if (!tab) { free(copy); pthread_mutex_unlock(&q_lock); return; }
        q_tab = tab, q_cap = cap;
    }
    if (!hs_add(&q_seen, line_hash(line, strlen(line)))) {
        free(copy);
        pthread_mutex_unlock(&q_lock);
        return;
    }
    q_tab[q_n++] = copy;
    if (!writer_started) {
        pthread_t t;
        if (pthread_create(&t, NULL, writer, NULL) == 0) {
            pthread_detach(t);
            writer_started = true;
        }
        static bool exit_registered;
        if (!exit_registered) { atexit(at_exit); exit_registered = true; }
    }
    pthread_cond_signal(&q_cond);
    pthread_mutex_unlock(&q_lock);
}

// ------------------------------------------------------------------ preparation (shader_prep.c)
char *shader_seen_read(uint64_t *file_game) {
    *file_game = 0;
    if (!shader_seen_on()) return NULL;
    pthread_mutex_lock(&f_lock);
    char *d = read_all(SEEN_FILE);
    pthread_mutex_unlock(&f_lock);
    unsigned long long g;
    if (d && sscanf(d, "# shader_seen game %llx", &g) == 1) *file_game = g;
    return d;
}

void shader_seen_prep_done(uint64_t game, const char *keep) {
    if (!shader_seen_on()) return;
    pthread_mutex_lock(&f_lock);
    game_id = game;
    if (keep) {  // another game: the records whose shaders it still has, under its id
        size_t n = strlen(keep);
        char *d = n <= SIZE_MAX - 64 ? malloc(n + 64) : NULL;
        if (d) {
            int o = snprintf(d, 64, "# shader_seen game %016llx\n", (unsigned long long)game);
            if (o > 0 && o < 64) {
                memcpy(d + o, keep, n);
                bool written = shader_cache_write(SEEN_FILE, d, (size_t)o + n);
                if (written && known_loaded) {  // (written records now gone stay known: this run doesn't add them again)
                    HSet k = {0};
                    each_record(keep, add_line, &k);
                    file_n = k.n;
                    free(k.t);
                }
            }
            free(d);
        }
    }
    pthread_mutex_unlock(&f_lock);
}
