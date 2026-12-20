#include "db.h"
#include "protocol.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * SQLite3 持久化：users（用户/密码哈希/是否管理员）+ audit_log（操作审计）
 * 所有函数内部用一把互斥锁串行化：同一个 sqlite3* 连接被多个客户端线程共用
 */

static sqlite3 *g_db = NULL;
static pthread_mutex_t g_db_lock = PTHREAD_MUTEX_INITIALIZER;

/* 密码哈希（FNV-1a 64 位，带用户名做盐）。仅演示用，实际产品应使用 bcrypt/argon2 */
static void hash_password(const char *user, const char *pass, char out[17])
{
    uint64_t h = 1469598103934665603ULL;
    const char *s;
    for (s = user; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    }
    h ^= (unsigned char)':';
    h *= 1099511628211ULL;
    for (s = pass; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    }
    snprintf(out, 17, "%016llx", (unsigned long long)h);
}

int db_init(const char *path)
{
    pthread_mutex_lock(&g_db_lock);
    if (sqlite3_open(path, &g_db) != SQLITE_OK) {
        fprintf(stderr, "db: open %s failed: %s\n", path, sqlite3_errmsg(g_db));
        if (g_db) { sqlite3_close(g_db); g_db = NULL; }
        pthread_mutex_unlock(&g_db_lock);
        return -1;
    }
    const char *sql =
        "CREATE TABLE IF NOT EXISTS users("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  username TEXT UNIQUE NOT NULL,"
        "  pass_hash TEXT NOT NULL,"
        "  is_admin INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE IF NOT EXISTS audit_log("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts TEXT NOT NULL,"
        "  username TEXT NOT NULL,"
        "  action TEXT NOT NULL,"
        "  filename TEXT,"
        "  result TEXT NOT NULL"
        ");";
    char *err = NULL;
    int rc = sqlite3_exec(g_db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "db: create tables failed: %s\n", err ? err : "?");
        sqlite3_free(err);
        sqlite3_close(g_db);
        g_db = NULL;
        pthread_mutex_unlock(&g_db_lock);
        return -1;
    }
    pthread_mutex_unlock(&g_db_lock);
    return 0;
}

int db_register(const char *user, const char *pass)
{
    char hash[17];
    hash_password(user, pass, hash);

    pthread_mutex_lock(&g_db_lock);
    sqlite3_stmt *st = NULL;
    int ret = -2;
    if (sqlite3_prepare_v2(g_db, "INSERT INTO users(username, pass_hash) VALUES(?, ?)", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, user, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, hash, -1, SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) ret = 0;
        else if (rc == SQLITE_CONSTRAINT) ret = -1;  /* UNIQUE 冲突：用户名已存在 */
        sqlite3_finalize(st);
    }
    pthread_mutex_unlock(&g_db_lock);
    return ret;
}

int db_check_login(const char *user, const char *pass)
{
    char hash[17];
    hash_password(user, pass, hash);

    int ok = 0;
    pthread_mutex_lock(&g_db_lock);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, "SELECT pass_hash FROM users WHERE username=?", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, user, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const char *stored = (const char *)sqlite3_column_text(st, 0);
            ok = (stored != NULL && strcmp(stored, hash) == 0);
        }
        sqlite3_finalize(st);
    }
    pthread_mutex_unlock(&g_db_lock);
    return ok;
}

int db_is_admin(const char *user)
{
    int admin = 0;
    pthread_mutex_lock(&g_db_lock);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, "SELECT is_admin FROM users WHERE username=?", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, user, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) admin = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    pthread_mutex_unlock(&g_db_lock);
    return admin;
}

void db_audit(const char *user, const char *action, const char *filename, const char *result)
{
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tmv);

    pthread_mutex_lock(&g_db_lock);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_db, "INSERT INTO audit_log(ts, username, action, filename, result) VALUES(?,?,?,?,?)", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ts, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, user, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, action, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, filename ? filename : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, result, -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    pthread_mutex_unlock(&g_db_lock);
}

int db_query_audit(const char *user, int is_admin, char *out, size_t outsz)
{
    size_t used = 0;
    if (outsz == 0) return 0;
    out[0] = '\0';

    pthread_mutex_lock(&g_db_lock);
    sqlite3_stmt *st = NULL;
    const char *sql_admin =
        "SELECT ts, username, action, filename, result FROM audit_log ORDER BY id DESC LIMIT 100";
    const char *sql_user =
        "SELECT ts, username, action, filename, result FROM audit_log WHERE username=? ORDER BY id DESC LIMIT 100";
    if (sqlite3_prepare_v2(g_db, is_admin ? sql_admin : sql_user, -1, &st, NULL) == SQLITE_OK) {
        if (!is_admin) sqlite3_bind_text(st, 1, user, -1, SQLITE_TRANSIENT);
        while (sqlite3_step(st) == SQLITE_ROW) {
            const char *ts = (const char *)sqlite3_column_text(st, 0);
            const char *un = (const char *)sqlite3_column_text(st, 1);
            const char *ac = (const char *)sqlite3_column_text(st, 2);
            const char *fn = (const char *)sqlite3_column_text(st, 3);
            const char *rs = (const char *)sqlite3_column_text(st, 4);
            int n = snprintf(out + used, outsz - used, "%s | %s | %s | %s | %s\n",
                             ts ? ts : "", un ? un : "", ac ? ac : "",
                             fn ? fn : "", rs ? rs : "");
            if (n < 0 || (size_t)n >= outsz - used) break;
            used += (size_t)n;
        }
        sqlite3_finalize(st);
    }
    pthread_mutex_unlock(&g_db_lock);
    return (int)used;
}

void db_close(void)
{
    pthread_mutex_lock(&g_db_lock);
    if (g_db) {
        sqlite3_close(g_db);
        g_db = NULL;
    }
    pthread_mutex_unlock(&g_db_lock);
}
