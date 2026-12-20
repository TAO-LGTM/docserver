#!/usr/bin/env bash
# 一键演示 / 自测：注册登录、上传下载、列目录、3 客户端并发、审计查询、SQLite 落库校验
# 用法：在 Ubuntu 里 bash run_demo.sh
set -e

make
rm -f doc.db
rm -rf uploads
mkdir -p uploads

./server 8888 > server.log 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
sleep 0.5

# 准备测试文件
printf 'hello docserver\n' > alice.txt
head -c 200000 /dev/urandom > blob.bin

echo "===== 1) alice 注册/登录/上传/列目录 ====="
printf 'register alice 123456\nlogin alice 123456\nput alice.txt\nls\n' | ./client 127.0.0.1 8888

echo
echo "===== 2) bob / carol 两个客户端并发 上传 + 查审计 ====="
( printf 'register bob 123456\nlogin bob 123456\nput blob.bin bob.bin\nlog\n' | ./client 127.0.0.1 8888 > bob.log 2>&1 ) &
P1=$!
( printf 'register carol 123456\nlogin carol 123456\nput alice.txt carol.txt\nlog\n' | ./client 127.0.0.1 8888 > carol.log 2>&1 ) &
P2=$!
wait $P1 $P2
echo "--- bob.log ---";   cat bob.log
echo "--- carol.log ---"; cat carol.log

echo
echo "===== 3) alice 下载 bob 的文件并校验一致性 ====="
printf 'login alice 123456\nget bob.bin got_blob.bin\nls\nlog\n' | ./client 127.0.0.1 8888
cmp blob.bin got_blob.bin && echo "[check] 下载文件与上传的原文件一致"

echo
echo "===== 4) sqlite3 直接查审计表 ====="
sqlite3 doc.db "select id, ts, username, action, filename, result from audit_log order by id;"

echo
echo "===== 5) server.log ====="
cat server.log
echo
echo "全部演示完成"
