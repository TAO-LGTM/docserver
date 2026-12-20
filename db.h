#ifndef DB_H
#define DB_H

#include <stddef.h>
#include <sqlite3.h>

/* 打开（不存在则创建）数据库并建表。成功返回 0，失败返回 -1 */
int db_init(const char *path);

/* 注册：0 成功；-1 用户名已存在；-2 其他错误 */
int db_register(const char *user, const char *pass);

/* 登录校验：1 成功；0 失败 */
int db_check_login(const char *user, const char *pass);

/* 是否管理员：1 是；0 否 */
int db_is_admin(const char *user);

/* 写一条审计日志（时间取当前本地时间） */
void db_audit(const char *user, const char *action, const char *filename, const char *result);

/* 查询审计日志文本（管理员查全部，普通用户只查自己），返回写入 out 的字节数 */
int db_query_audit(const char *user, int is_admin, char *out, size_t outsz);

void db_close(void);

#endif
