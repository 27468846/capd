# capd — Android 内置抓包器

不依赖外部 tcpdump 二进制，不碰 iptables。按 UID 归属过滤，只抓目标 app 的包，其他 app 网络不受影响。

## 为什么不用 tcpdump 那套

| 方案 | 问题 |
|---|---|
| `tcpdump -i any` + iptables | 按 uid 过滤只能靠 `iptables -A OUTPUT -j DROP` 丢掉别人 → 整机断网、netd 上游 DNS 被丢、游戏自己掉线、规则残留重启才好 |
| PCAPdroid | 好用，但走 VPN，部分游戏会检测到 VPN 接口 |
| **capd** | AF_PACKET 直抓，靠 `/proc/net` 的 `port→uid` 表过滤，不建 VPN、不改路由、不断网 |

## 它比 tcpdump 多的三件事

1. **按 UID 过滤**：解析 `/proc/net/{tcp,tcp6,udp,udp6}` 建 `local_port → uid` 映射（每 2 秒刷新），出向看源端口、入向看目的端口，只把目标 uid 的包写进 pcap。
2. **统一链路层**：eth 接口剥 14 字节、VLAN 剥 4 字节、tun/rmnet 原样，全部按 `LINKTYPE_RAW(101)` 写入，一个 pcap 里所有接口格式一致。
3. **内置流统计**：每 2 秒打印总包数 / 留存 / 文件大小，`-v` 还打 top 流。

## 用法

```sh
# 抓王者（自动 pidof 查 uid）
./capd --pkg com.tencent.tmgp.sgame --out /data/local/tmp/wzry.pcap --duration 900 -v

# 按 uid 抓
./capd --uid 10123

# 全抓（等价 tcpdump any，但输出统一 RAW）
./capd --all --duration 300

# 交互菜单
./capd
```

停止：`Ctrl+C` 或 `kill -INT <pid>`，会刷盘。

## 编译

```sh
# Android NDK
aarch64-linux-android21-clang++ -std=c++11 -O2 -static -s -o capd capd.cpp -pthread

# 本机验证
g++ -std=c++11 -O2 -o capd capd.cpp -pthread
```

或直接下 CI 产物：Actions 会编 arm64 / arm32 / x86_64 三份静态二进制。

## 自检

```sh
./capd --selftest      # 写一份 128 字节样例 pcap 并回读校验
./capd --dump-ports    # 打印解析出的 port→uid 表
```

## 输出格式

标准 libpcap，`linktype=101`（RAW IP），Wireshark / tcpdump / gproto 都能直接读。
