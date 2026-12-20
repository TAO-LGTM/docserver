#include "handler.h"
#include "db.h"

#include <ctype.h>
#include <dirent.h>
#include <stdlib.h>
#include <sys/stat.h>

#define UPLOAD_DIR      "uploads"
#define MAX_FILE_SIZE   (512ULL * 1024 * 1024)   /* 单文件上限 512MB */
#define LIST_BUF_SIZE   8192
#define AUDIT_BUF_SIZE  16384

/* 每个连接一个上下文：fd + 登录状态（用户名） */
typedef struct {
    int fd;
    char user[MAX_PASS_LEN];
    int logged_in;
} ClientCtx;

static void reply(int fd, uint16_t type, const char *text)
{
    send_pkt(fd, type, text, (uint32_t)strlen(text));
}

/* 从定长字段安全拷贝字符串（payload 里的字段不一定以 '\0' 结尾） */
static void copy_str(char *dst, size_t dstsz, const char *src, size_t srcsz)
{
    size_t n = strnlen(src, srcsz);
    if (n >= dstsz) n = dstsz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int valid_username(const char *u)
{
    size_t n = strlen(u);
    if (n == 0 || n >= MAX_PASS_LEN) return 0;
    for (size_t i = 0; i < n; i++) {
        if (!isalnum((unsigned char)u[i]) && u[i] != '_') return 0;
    }
    return 1;
}

static int valid_password(const char *p)
{
    size_t n = strlen(p);
    if (n < 3 || n >= MAX_PASS_LEN) return 0;
    for (size_t i = 0; i < n; i++) {
        if (!isprint((unsigned char)p[i]) || isspace((unsigned char)p[i])) return 0;
    }
    return 1;
}

/* 文件名白名单：字母数字 . _ -，且禁止 ".." 和路径分隔符（防目录穿越） */
static int valid_filename(const char *name)
{
    size_t n = strlen(name);
    if (n == 0 || n >= MAX_NAME_LEN) return 0;
    if (strstr(name, "..") != NULL) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return 0;
    }
    if (name[0] == '.') return 0;
    return 1;
}

/* ---------------- 六类业务处理 ---------------- */

static int do_register(ClientCtx *ctx, const unsigned char *payload, uint32_t len)
{
    if (len != sizeof(AuthReq)) {
        reply(ctx->fd, MSG_ERR, "bad register request size");
        return 0;
    }
    const AuthReq *r = (const AuthReq *)payload;
    char user[MAX_PASS_LEN], pass[MAX_PASS_LEN];
    copy_str(user, sizeof user, r->user, sizeof r->user);
    copy_str(pass, sizeof pass, r->pass, sizeof r->pass);

    if (!valid_username(user) || !valid_password(pass)) {
        db_audit(user[0] ? user : "?", "REGISTER", "", "FAIL:invalid input");
        reply(ctx->fd, MSG_ERR, "invalid username or password");
        return 0;
    }
    int rc = db_register(user, pass);
    if (rc == 0) {
        db_audit(user, "REGISTER", "", "OK");
        reply(ctx->fd, MSG_OK, "register ok");
    } else if (rc == -1) {
        db_audit(user, "REGISTER", "", "FAIL:user exists");
        reply(ctx->fd, MSG_ERR, "user already exists");
    } else {
        reply(ctx->fd, MSG_ERR, "server error");
    }
    return 0;
}

static int do_login(ClientCtx *ctx, const unsigned char *payload, uint32_t len)
{
    if (len != sizeof(AuthReq)) {
        reply(ctx->fd, MSG_ERR, "bad login request size");
        return 0;
    }
    const AuthReq *r = (const AuthReq *)payload;
    char user[MAX_PASS_LEN], pass[MAX_PASS_LEN];
    copy_str(user, sizeof user, r->user, sizeof r->user);
    copy_str(pass, sizeof pass, r->pass, sizeof r->pass);

    int ok = (valid_username(user) && valid_password(pass)) ? db_check_login(user, pass) : 0;
    if (ok) {
        ctx->logged_in = 1;
        strncpy(ctx->user, user, sizeof ctx->user - 1);
        ctx->user[sizeof ctx->user - 1] = '\0';
        db_audit(user, "LOGIN", "", "OK");
        reply(ctx->fd, MSG_OK, "login ok");
    } else {
        db_audit(user[0] ? user : "?", "LOGIN", "", "FAIL:bad credentials");
        reply(ctx->fd, MSG_ERR, "login failed");
    }
    return 0;
}

/* 返回 -1 表示连接已不可用 */
static int do_upload(ClientCtx *ctx, const unsigned char *payload, uint32_t len)
{
    if (len != sizeof(UploadReq)) {
        reply(ctx->fd, MSG_ERR, "bad upload request size");
        return 0;
    }
    UploadReq req;
    memcpy(&req, payload, sizeof req);
    char filename[MAX_NAME_LEN];
    copy_str(filename, sizeof filename, req.filename, sizeof req.filename);
    uint64_t size = req.size;

    if (!valid_filename(filename)) {
        db_audit(ctx->user, "UPLOAD", filename[0] ? filename : "", "FAIL:bad filename");
        reply(ctx->fd, MSG_ERR, "invalid filename");
        return 0;
    }
    if (size > MAX_FILE_SIZE) {
        reply(ctx->fd, MSG_ERR, "file too large");
        return 0;
    }

    char path[MAX_NAME_LEN + 16];
    snprintf(path, sizeof path, UPLOAD_DIR "/%s", filename);
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        db_audit(ctx->user, "UPLOAD", filename, "FAIL:cannot create file");
        reply(ctx->fd, MSG_ERR, "cannot create file on server");
        return 0;
    }

    /* 握手：先告诉客户端可以发了，再分块收文件内容 */
    reply(ctx->fd, MSG_OK, "ready");

    unsigned char buf[FILE_CHUNK];
    uint64_t left = size;
    int ok = 1;
    while (left > 0) {
        size_t chunk = left > sizeof buf ? sizeof buf : (size_t)left;
        if (sock_recv_all(ctx->fd, buf, chunk) < 0) {
            ok = 0;
            break;
        }
        if (fwrite(buf, 1, chunk, fp) != chunk) {
            ok = 0;
            break;
        }
        left -= chunk;
    }
    fclose(fp);

    if (!ok) {
        remove(path);   /* 收残了就删掉半截文件 */
        db_audit(ctx->user, "UPLOAD", filename, "FAIL:transfer aborted");
        return -1;
    }

    db_audit(ctx->user, "UPLOAD", filename, "OK");
    char msg[96];
    snprintf(msg, sizeof msg, "uploaded %llu bytes", (unsigned long long)size);
    reply(ctx->fd, MSG_OK, msg);
    return 0;
}

static int do_download(ClientCtx *ctx, const unsigned char *payload, uint32_t len)
{
    if (len != sizeof(FileReq)) {
        reply(ctx->fd, MSG_ERR, "bad download request size");
        return 0;
    }
    const FileReq *r = (const FileReq *)payload;
    char filename[MAX_NAME_LEN];
    copy_str(filename, sizeof filename, r->filename, sizeof r->filename);

    if (!valid_filename(filename)) {
        db_audit(ctx->user, "DOWNLOAD", filename[0] ? filename : "", "FAIL:bad filename");
        reply(ctx->fd, MSG_ERR, "invalid filename");
        return 0;
    }

    char path[MAX_NAME_LEN + 16];
    snprintf(path, sizeof path, UPLOAD_DIR "/%s", filename);
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        db_audit(ctx->user, "DOWNLOAD", filename, "FAIL:not found");
        reply(ctx->fd, MSG_ERR, "file not found");
        return 0;
    }

    struct stat st;
    if (fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(fp);
        reply(ctx->fd, MSG_ERR, "file not accessible");
        return 0;
    }
    uint32_t size = (uint32_t)st.st_size;

    /* MSG_OK 消息头的 length 字段直接表示文件大小，随后紧跟文件字节 */
    if (send_pkt(ctx->fd, MSG_OK, NULL, size) < 0) {
        fclose(fp);
        return -1;
    }

    unsigned char buf[FILE_CHUNK];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, fp)) > 0) {
        if (sock_send_all(ctx->fd, buf, n) < 0) {
            fclose(fp);
            return -1;
        }
    }
    fclose(fp);
    db_audit(ctx->user, "DOWNLOAD", filename, "OK");
    return 0;
}

static int do_list(ClientCtx *ctx)
{
    char buf[LIST_BUF_SIZE];
    size_t used = 0;

    DIR *d = opendir(UPLOAD_DIR);
    if (!d) {
        reply(ctx->fd, MSG_ERR, "cannot open upload dir");
        return 0;
    }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char path[512];
        snprintf(path, sizeof path, UPLOAD_DIR "/%s", e->d_name);
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        int n = snprintf(buf + used, sizeof buf - used, "%-40s %10lld bytes\n",
                         e->d_name, (long long)st.st_size);
        if (n < 0 || (size_t)n >= sizeof buf - used) break;
        used += (size_t)n;
    }
    closedir(d);

    if (used == 0) {
        const char *empty = "(empty)\n";
        memcpy(buf, empty, strlen(empty));
        used = strlen(empty);
    }
    db_audit(ctx->user, "LIST", "", "OK");
    send_pkt(ctx->fd, MSG_OK, buf, (uint32_t)used);
    return 0;
}

static int do_audit_query(ClientCtx *ctx)
{
    char buf[AUDIT_BUF_SIZE];
    int is_admin = db_is_admin(ctx->user);
    int n = db_query_audit(ctx->user, is_admin, buf, sizeof buf);
    if (n <= 0) {
        const char *empty = "(no records)\n";
        n = (int)strlen(empty);
        memcpy(buf, empty, (size_t)n);
    }
    send_pkt(ctx->fd, MSG_OK, buf, (uint32_t)n);
    db_audit(ctx->user, "AUDIT", "", "OK");
    return 0;
}

/* ---------------- 连接线程主循环 ---------------- */

void *client_thread(void *arg)
{
    Conn *c = (Conn *)arg;
    ClientCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.fd = c->fd;

    printf("[conn %s:%d] connected\n", c->ip, c->port);
    fflush(stdout);

    for (;;) {
        MsgHeader h;
        if (recv_header(c->fd, &h) < 0) break;
        if (h.length > MAX_PAYLOAD) {
            reply(c->fd, MSG_ERR, "payload too large");
            break;
        }

        unsigned char *payload = NULL;
        if (h.length > 0) {
            payload = malloc(h.length + 1);
            if (!payload) break;
            if (sock_recv_all(c->fd, payload, h.length) < 0) {
                free(payload);
                break;
            }
            payload[h.length] = 0;
        }

        int rc = 0;
        switch (h.type) {
        case MSG_REGISTER:
            rc = do_register(&ctx, payload, h.length);
            break;
        case MSG_LOGIN:
            rc = do_login(&ctx, payload, h.length);
            break;
        case MSG_UPLOAD:
            if (!ctx.logged_in) { reply(c->fd, MSG_ERR, "please login first"); break; }
            rc = do_upload(&ctx, payload, h.length);
            break;
        case MSG_DOWNLOAD:
            if (!ctx.logged_in) { reply(c->fd, MSG_ERR, "please login first"); break; }
            rc = do_download(&ctx, payload, h.length);
            break;
        case MSG_LIST:
            if (!ctx.logged_in) { reply(c->fd, MSG_ERR, "please login first"); break; }
            rc = do_list(&ctx);
            break;
        case MSG_AUDIT_QUERY:
            if (!ctx.logged_in) { reply(c->fd, MSG_ERR, "please login first"); break; }
            rc = do_audit_query(&ctx);
            break;
        default:
            reply(c->fd, MSG_ERR, "unknown message type");
            break;
        }
        free(payload);
        if (rc < 0) break;
    }

    printf("[conn %s:%d] disconnected (%s)\n", c->ip, c->port,
           ctx.logged_in ? ctx.user : "anonymous");
    fflush(stdout);
    close(c->fd);
    free(c);
    return NULL;
}
