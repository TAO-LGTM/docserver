#include "db.h"
#include "handler.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * docserver：主线程 socket/bind/listen/accept，每个客户端连接开一条 pthread 线程；
 * 线程里循环收消息、分发到 6 类业务处理、写应答。
 */

static volatile sig_atomic_t g_running = 1;

static void on_signal(int sig)
{
    (void)sig;
    g_running = 0;
}

int main(int argc, char **argv)
{
    int port = (argc > 1) ? atoi(argv[1]) : 8888;

    signal(SIGPIPE, SIG_IGN);   /* 写已关闭的连接不要杀死进程 */
    signal(SIGINT, on_signal);  /* Ctrl+C 优雅退出 */

    if (db_init("doc.db") != 0) {
        fprintf(stderr, "init database failed\n");
        return 1;
    }
    mkdir("uploads", 0755);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        return 1;
    }
    int on = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(srv, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("bind");
        close(srv);
        return 1;
    }
    if (listen(srv, 64) < 0) {
        perror("listen");
        close(srv);
        return 1;
    }
    printf("docserver listening on port %d (db=doc.db, dir=uploads/)\n", port);
    fflush(stdout);

    while (g_running) {
        struct sockaddr_in cli;
        socklen_t len = sizeof cli;
        int fd = accept(srv, (struct sockaddr *)&cli, &len);
        if (fd < 0) {
            if (g_running) perror("accept");
            continue;
        }

        Conn *c = malloc(sizeof *c);
        if (!c) {
            close(fd);
            continue;
        }
        c->fd = fd;
        c->port = ntohs(cli.sin_port);
        inet_ntop(AF_INET, &cli.sin_addr, c->ip, sizeof c->ip);

        pthread_t tid;
        if (pthread_create(&tid, NULL, client_thread, c) != 0) {
            perror("pthread_create");
            close(fd);
            free(c);
            continue;
        }
        pthread_detach(tid);   /* 线程结束时自动回收资源 */
    }

    close(srv);
    db_close();
    printf("docserver stopped\n");
    return 0;
}
