#ifndef PROTOCOL_H
#define PROTOCOL_H

/*
 * 二进制通信协议（客户端 <-> 服务端）
 *   所有消息 = 固定 10 字节消息头 MsgHeader + length 字节 payload
 *   多字节字段为本机小端序（两端同为 x86_64 Linux）
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

#define DOC_MAGIC      0x31434F44u   /* "DOC1" (小端) */
#define FILE_CHUNK     4096          /* 文件分块大小 */
#define MAX_NAME_LEN   64            /* 文件名 / 用户名缓冲区长度 */
#define MAX_PASS_LEN   32            /* 用户名 / 密码最长 31 字符 */
#define MAX_PAYLOAD    (1024 * 1024) /* 非文件类 payload 上限 1MB */

/* 消息类型：6 类业务 + 2 类应答 */
enum {
    MSG_REGISTER    = 1,   /* AuthReq      -> OK/ERR */
    MSG_LOGIN       = 2,   /* AuthReq      -> OK/ERR */
    MSG_UPLOAD      = 3,   /* UploadReq    -> OK("ready") + 文件字节 -> OK("uploaded")/ERR */
    MSG_DOWNLOAD    = 4,   /* FileReq      -> OK(length=文件大小) + 文件字节 / ERR */
    MSG_LIST        = 5,   /* 空           -> OK + 文件名列表文本 */
    MSG_AUDIT_QUERY = 6,   /* 空           -> OK + 审计日志文本 */
    MSG_OK          = 100,
    MSG_ERR         = 101,
};

typedef struct {
    uint32_t magic;     /* DOC_MAGIC */
    uint16_t type;      /* enum 上的消息类型 */
    uint32_t length;    /* payload 字节数 */
} __attribute__((packed)) MsgHeader;

typedef struct {
    char user[MAX_PASS_LEN];
    char pass[MAX_PASS_LEN];
} __attribute__((packed)) AuthReq;

typedef struct {
    char filename[MAX_NAME_LEN];
    uint64_t size;      /* 文件字节数 */
} __attribute__((packed)) UploadReq;

typedef struct {
    char filename[MAX_NAME_LEN];
} __attribute__((packed)) FileReq;

/* ---------- 带重试的收发（处理半包/短写/EINTR） ---------- */

static inline int sock_send_all(int fd, const void *buf, size_t len)
{
    const unsigned char *p = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = send(fd, p + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static inline int sock_recv_all(int fd, void *buf, size_t len)
{
    unsigned char *p = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = recv(fd, p + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;   /* 对端关闭 */
        done += (size_t)n;
    }
    return 0;
}

/* 发送一条消息：消息头 + payload（payload 可为 NULL，len 为 0） */
static inline int send_pkt(int fd, uint16_t type, const void *payload, uint32_t len)
{
    MsgHeader h;
    h.magic = DOC_MAGIC;
    h.type = type;
    h.length = len;
    if (sock_send_all(fd, &h, sizeof h) < 0) return -1;
    if (len > 0 && payload != NULL) {
        if (sock_send_all(fd, payload, len) < 0) return -1;
    }
    return 0;
}

/* 接收消息头并校验魔数 */
static inline int recv_header(int fd, MsgHeader *h)
{
    if (sock_recv_all(fd, h, sizeof *h) < 0) return -1;
    if (h->magic != DOC_MAGIC) return -1;
    return 0;
}

#endif
