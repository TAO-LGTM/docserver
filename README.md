# 企业内部文档安全交换与操作审计系统（docserver）

Linux 用户态 C/S 架构的文档交换服务：自定义二进制协议完成 **注册 / 登录 / 文件上传 / 文件下载 / 目录浏览 / 审计查询** 六类业务；
服务端 TCP 多线程并发处理客户端连接，SQLite3 持久化用户与操作审计日志，互斥锁保护共享数据库连接。

## 目录

```
protocol.h   二进制协议定义：MsgHeader(魔数+类型+长度) + AuthReq/UploadReq/FileReq；带重试的 send/recv 辅助函数
server.c     主线程 socket/bind/listen/accept → 每连接 pthread_create 一条线程(detach)
handler.c    连接线程：按消息类型分发 6 类业务 + 文件名白名单 + 文件分块传输
db.c/db.h    SQLite3：建表、用户注册/校验(密码 FNV-1a 加盐哈希)、审计写入与查询；pthread_mutex 保护
client.c     命令行客户端：register / login / put / get / ls / log
Makefile     make / make clean
run_demo.sh  一键演示脚本（3 客户端并发 + 下载校验 + sqlite3 查审计表）
```

## 协议

所有消息 = 10 字节消息头 + `length` 字节 payload（本机小端）：

```c
typedef struct {          // 10 字节，__attribute__((packed))
    uint32_t magic;       // 0x31434F44 "DOC1"
    uint16_t type;        // 消息类型
    uint32_t length;      // payload 字节数
} MsgHeader;
```

| type | 名称 | 请求 payload | 应答 |
|---|---|---|---|
| 1 | REGISTER | AuthReq{user[32], pass[32]} | OK / ERR(文本) |
| 2 | LOGIN | AuthReq | OK / ERR；成功后该连接记录用户名 |
| 3 | UPLOAD | UploadReq{filename[64], size(u64)} | OK("ready") → 客户端发 size 字节 → OK("uploaded N bytes") / ERR |
| 4 | DOWNLOAD | FileReq{filename[64]} | OK(header.length = 文件大小) + 文件字节 / ERR |
| 5 | LIST | 空 | OK + 文件列表文本 |
| 6 | AUDIT_QUERY | 空 | OK + 审计日志文本（管理员全部，普通用户仅自己，最近 100 条） |
| 100/101 | OK / ERR | — | 文本消息 |

## 编译运行（Ubuntu）

```bash
sudo apt install build-essential libsqlite3-dev sqlite3
make
./server 8888                 # 终端 1：启动服务端（生成 doc.db 和 uploads/）
./client 127.0.0.1 8888       # 终端 2：客户端交互
doc> register alice 123456
doc> login alice 123456
doc> put ../README.md
doc> ls
doc> get README.md out.md
doc> log
```

一键演示 / 自测：`bash run_demo.sh`

## 设计点（面试可以讲的）

- **为什么用"固定头 + 长度"协议**：TCP 是字节流，没有消息边界。消息头里的 `length` 让接收方能按需 `recv` 精确字节数，解决粘包/半包；`magic` 用于识别/校验。所有 `send/recv` 封装成循环重试（EINTR/短写/半包）。
- **文件传输**：上传两段握手（服务端先确认文件名/建文件，再收数据），4KB 一块；下载先回文件大小（借 `MSG_OK.length`）再流式发送，客户端按字节数接收。传输失败删除半截文件并记审计。
- **线程模型**：主线程只 accept；每个连接一条 pthread（detach），连接状态（fd、用户名、是否登录）放在该线程的局部上下文里，连接间不共享业务状态。
- **数据库并发**：一个 sqlite3 连接被多线程共用，db.c 内 `pthread_mutex_lock` 序列化所有 db 调用；所有 SQL 用 `sqlite3_prepare_v2 + bind`，避免拼接 SQL 注入。
- **安全点**：文件名白名单（字母数字 `._-`，禁止 `..`、`/`、`\`）防目录穿越；密码加盐哈希后入库（演示用 FNV-1a，生产应 bcrypt/argon2）；未登录拒绝业务请求；下载/上传/查询都留审计。
- **健壮性**：`SIGPIPE` 忽略（对端断开写不致死进程）；`SIGINT` 优雅退出；payload 长度上限 1MB、文件上限 512MB；读定长字段用 `strnlen` 限长拷贝。

## 已知局限

- 明文 TCP，未做 TLS（需要可加 OpenSSL）
- 密码哈希选型仅演示级（FNV-1a）
- 审计查询最多返回最近 100 条；无分页
- 未做文件完整性校验（可加 CRC/SHA-256）
