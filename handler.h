#ifndef HANDLER_H
#define HANDLER_H

#include "protocol.h"

/* 每个客户端连接一条线程，Conn 作为线程参数传入（线程结束时释放） */
typedef struct {
    int fd;
    char ip[16];
    int port;
} Conn;

/* 线程入口：收消息 -> 分发处理 -> 写应答；客户端断开后关闭 fd 并释放 arg */
void *client_thread(void *arg);

#endif
