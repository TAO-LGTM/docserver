#include "protocol.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/*
 * docclient：命令行客户端
 * 用法：./client <server_ip> <port>
 * 命令：register <user> <pass> | login <user> <pass> | put <本地文件> [远程文件名]
 *       get <远程文件名> [本地文件名] | ls | log | help | quit
 */

#define LINE_BUF    1024
#define TEXT_BUF    32768

static int connect_to(const char *ip, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "bad server ip: %s\n", ip);
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    return fd;
}

/* 读取一条应答（MSG_OK / MSG_ERR）的文本 payload；返回消息类型，出错 -1 */
static int wait_reply(int fd, char *buf, size_t bufsz)
{
    MsgHeader h;
    if (recv_header(fd, &h) < 0) return -1;

    size_t n = h.length < bufsz - 1 ? h.length : bufsz - 1;
    if (n > 0 && sock_recv_all(fd, buf, n) < 0) return -1;

    /* 超出缓冲的部分读掉丢弃，保持连接同步 */
    size_t rest = h.length - n;
    char tmp[256];
    while (rest > 0) {
        size_t c = rest > sizeof tmp ? sizeof tmp : rest;
        if (sock_recv_all(fd, tmp, c) < 0) return -1;
        rest -= c;
    }
    buf[n] = '\0';
    return (int)h.type;
}

/* 简单空格分词：最多 maxargs 个参数，返回个数 */
static int split_args(char *line, char **argv, int maxargs)
{
    int argc = 0;
    char *p = strtok(line, " \t\r\n");
    while (p != NULL && argc < maxargs) {
        argv[argc++] = p;
        p = strtok(NULL, " \t\r\n");
    }
    return argc;
}

static int do_auth(int fd, uint16_t type, const char *user, const char *pass)
{
    AuthReq req;
    memset(&req, 0, sizeof req);
    strncpy(req.user, user, sizeof req.user - 1);
    strncpy(req.pass, pass, sizeof req.pass - 1);

    if (send_pkt(fd, type, &req, sizeof req) < 0) {
        fprintf(stderr, "send failed\n");
        return -1;
    }
    char buf[TEXT_BUF];
    int rtype = wait_reply(fd, buf, sizeof buf);
    if (rtype < 0) {
        fprintf(stderr, "connection lost\n");
        return -1;
    }
    printf("%s %s\n", rtype == MSG_OK ? "[OK]" : "[ERR]", buf);
    return rtype == MSG_OK ? 0 : -1;
}

static int do_put(int fd, const char *local, const char *remote)
{
    FILE *fp = fopen(local, "rb");
    if (!fp) {
        perror("open local file");
        return -1;
    }
    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    UploadReq req;
    memset(&req, 0, sizeof req);
    strncpy(req.filename, remote, sizeof req.filename - 1);
    req.size = (uint64_t)fsize;

    if (send_pkt(fd, MSG_UPLOAD, &req, sizeof req) < 0) {
        fclose(fp);
        fprintf(stderr, "send failed\n");
        return -1;
    }

    char buf[TEXT_BUF];
    int rtype = wait_reply(fd, buf, sizeof buf);
    if (rtype < 0) { fclose(fp); fprintf(stderr, "connection lost\n"); return -1; }
    if (rtype != MSG_OK) {
        printf("[ERR] %s\n", buf);
        fclose(fp);
        return -1;
    }

    /* 服务端已就绪，分块发送文件内容 */
    unsigned char chunk[FILE_CHUNK];
    size_t n;
    while ((n = fread(chunk, 1, sizeof chunk, fp)) > 0) {
        if (sock_send_all(fd, chunk, n) < 0) {
            fclose(fp);
            fprintf(stderr, "send file failed\n");
            return -1;
        }
    }
    fclose(fp);

    rtype = wait_reply(fd, buf, sizeof buf);
    if (rtype < 0) { fprintf(stderr, "connection lost\n"); return -1; }
    printf("%s %s\n", rtype == MSG_OK ? "[OK]" : "[ERR]", buf);
    return rtype == MSG_OK ? 0 : -1;
}

static int do_get(int fd, const char *remote, const char *local)
{
    FileReq req;
    memset(&req, 0, sizeof req);
    strncpy(req.filename, remote, sizeof req.filename - 1);

    if (send_pkt(fd, MSG_DOWNLOAD, &req, sizeof req) < 0) {
        fprintf(stderr, "send failed\n");
        return -1;
    }

    MsgHeader h;
    if (recv_header(fd, &h) < 0) {
        fprintf(stderr, "connection lost\n");
        return -1;
    }
    char buf[TEXT_BUF];
    if (h.type == MSG_ERR) {
        size_t n = h.length < sizeof buf - 1 ? h.length : sizeof buf - 1;
        if (sock_recv_all(fd, buf, n) < 0) return -1;
        buf[n] = '\0';
        printf("[ERR] %s\n", buf);
        return -1;
    }
    if (h.type != MSG_OK) {
        fprintf(stderr, "unexpected reply type %u\n", h.type);
        return -1;
    }

    /* MSG_OK 的 length 字段是文件大小，后面直接跟文件字节 */
    FILE *fp = fopen(local, "wb");
    if (!fp) {
        perror("open local file");
        return -1;
    }
    unsigned char chunk[FILE_CHUNK];
    uint32_t left = h.length;
    while (left > 0) {
        size_t c = left > sizeof chunk ? sizeof chunk : left;
        if (sock_recv_all(fd, chunk, c) < 0) {
            fclose(fp);
            fprintf(stderr, "receive file failed\n");
            return -1;
        }
        fwrite(chunk, 1, c, fp);
        left -= (uint32_t)c;
    }
    fclose(fp);
    printf("[OK] saved %u bytes to %s\n", h.length, local);
    return 0;
}

static int do_simple(int fd, uint16_t type)
{
    if (send_pkt(fd, type, NULL, 0) < 0) {
        fprintf(stderr, "send failed\n");
        return -1;
    }
    char buf[TEXT_BUF];
    int rtype = wait_reply(fd, buf, sizeof buf);
    if (rtype < 0) {
        fprintf(stderr, "connection lost\n");
        return -1;
    }
    printf("%s %s\n", rtype == MSG_OK ? "[OK]" : "[ERR]", buf);
    return rtype == MSG_OK ? 0 : -1;
}

static void usage(void)
{
    printf("commands:\n"
           "  register <user> <pass>\n"
           "  login <user> <pass>\n"
           "  put <localfile> [remotename]\n"
           "  get <remotename> [localfile]\n"
           "  ls\n"
           "  log\n"
           "  quit\n");
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <server_ip> <port>\n", argv[0]);
        return 1;
    }
    int fd = connect_to(argv[1], atoi(argv[2]));
    if (fd < 0) return 1;
    printf("connected to %s:%s, type 'help' for commands\n", argv[1], argv[2]);

    char line[LINE_BUF];
    for (;;) {
        printf("doc> ");
        fflush(stdout);
        if (fgets(line, sizeof line, stdin) == NULL) break;

        char *args[4];
        int n = split_args(line, args, 4);
        if (n == 0) continue;

        if (strcmp(args[0], "quit") == 0 || strcmp(args[0], "exit") == 0) {
            break;
        } else if (strcmp(args[0], "help") == 0) {
            usage();
        } else if (strcmp(args[0], "register") == 0 && n == 3) {
            do_auth(fd, MSG_REGISTER, args[1], args[2]);
        } else if (strcmp(args[0], "login") == 0 && n == 3) {
            do_auth(fd, MSG_LOGIN, args[1], args[2]);
        } else if (strcmp(args[0], "put") == 0 && (n == 2 || n == 3)) {
            const char *local = args[1];
            const char *remote = (n == 3) ? args[2] : local;
            const char *slash = strrchr(local, '/');
            if (n == 2 && slash) remote = slash + 1;
            if (do_put(fd, local, remote) < 0) { /* 连接可能已断，继续循环由下次读失败退出 */ }
        } else if (strcmp(args[0], "get") == 0 && (n == 2 || n == 3)) {
            const char *remote = args[1];
            const char *local = (n == 3) ? args[2] : remote;
            do_get(fd, remote, local);
        } else if (strcmp(args[0], "ls") == 0) {
            do_simple(fd, MSG_LIST);
        } else if (strcmp(args[0], "log") == 0) {
            do_simple(fd, MSG_AUDIT_QUERY);
        } else {
            printf("unknown command or wrong arguments, type 'help'\n");
        }
    }
    close(fd);
    return 0;
}
