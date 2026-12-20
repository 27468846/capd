// capd.cpp — 安卓内置抓包器（不依赖 tcpdump 二进制）
//
// 参考「lol hook内透.cpp」的单文件风格：零依赖、直接系统调用、printf 菜单。
//
// 比 tcpdump 强的三处（都是 C 才能干的）：
//   1. 按 UID 归属过滤：解析 /proc/net/{tcp,udp,tcp6,udp6} 的 local_port→uid 表，
//      只把目标 app 的包写进 pcap。不需要 iptables，不断网，不影响游戏 DNS。
//   2. 统一输出 LINKTYPE_RAW(101)：eth 接口剥 14 字节、VLAN 剥 4 字节，
//      tun/rmnet 原样，一个 pcap 里所有接口格式一致。
//   3. 内置流统计：实时打印 top 流字节数，不用另开窗口看。
//
// 编译（Android NDK）：
//   aarch64-linux-android21-clang++ -std=c++11 -O2 -static -s -o capd capd.cpp -pthread
// 或者本机验证：
//   g++ -std=c++11 -O2 -o capd capd.cpp -pthread
//
// 用法：
//   ./capd                                 交互菜单
//   ./capd --pkg com.tencent.tmgp.sgame    只抓王者
//   ./capd --uid 10123 --out /data/local/tmp/w.pcap --duration 600
//   ./capd --all                           全抓（等价 tcpdump any）
//   ./capd --list                          列出网卡
//
// 停止：Ctrl+C 或 kill -INT，会安全落盘。

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define CAPD_VERSION "1.0"
#define SNAPLEN 262144
#define MAX_BUF 262144
#define PCAP_MAGIC 0xa1b2c3d4
#define LINKTYPE_RAW 101
#ifndef ARPHRD_ETHER
#define ARPHRD_ETHER 1
#endif
#define MAX_PORTS 4096
#define MAX_FLOWS 512

// ---------------- 配置 ----------------

struct Config {
    char pkg[128];
    uint32_t uid;
    int uid_set;
    char iface[32];
    char out[256];
    int duration;
    long rotate_mb;
    int verbose;
    int all;
};

static Config g_cfg;
static volatile int g_stop = 0;
static volatile int g_running = 0;

static uint64_t g_total_bytes = 0;
static uint64_t g_total_pkts = 0;
static uint64_t g_kept_bytes = 0;
static uint64_t g_kept_pkts = 0;
static uint64_t g_dropped_other = 0;

// ---------------- 端口 -> UID 映射 ----------------

struct PortUid {
    uint16_t port;
    uint32_t inode;
};

static struct PortUid g_ports[MAX_PORTS];
static int g_nports = 0;
static pthread_mutex_t g_port_lock = PTHREAD_MUTEX_INITIALIZER;

struct UidInode {
    uint32_t inode;
    uint32_t uid;
};

static struct UidInode g_inodes[MAX_PORTS];
static int g_ninodes = 0;

// 解析一个 /proc/net 文件：拿 local_port 和 uid
static int parse_proc_net(const char *path, const char *ipv6_path_unused) {
    (void)ipv6_path_unused;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    if (!fgets(line, sizeof(line), f)) {   // 跳过表头
        fclose(f);
        return 0;
    }
    int added = 0;
    while (fgets(line, sizeof(line), f)) {
        // sl local_address rem_address st ... uid timeout inode
        // 例: 0: 0100007F:1F90 00000000:0000 0A ... 1000 0 12345
        char local[128] = {0};
        unsigned int st = 0, uid = 0;
        unsigned long inode = 0;
        // 用 sscanf 只取需要的字段，容忍列数变化
        if (sscanf(line, "%*d: %127s %*s %x %*s %*s %*s %u %*d %lu",
                   local, &st, &uid, &inode) < 4) {
            continue;
        }
        char *colon = strrchr(local, ':');
        if (!colon) continue;
        unsigned int port = 0;
        if (sscanf(colon + 1, "%x", &port) != 1) continue;
        if (port == 0) continue;
        if (g_nports >= MAX_PORTS) break;
        g_ports[g_nports].port = (uint16_t)port;
        g_ports[g_nports].inode = (uint32_t)inode;
        g_nports++;
        if (g_ninodes < MAX_PORTS) {
            g_inodes[g_ninodes].inode = (uint32_t)inode;
            g_inodes[g_ninodes].uid = uid;
            g_ninodes++;
        }
        added++;
    }
    fclose(f);
    return added;
}

static void refresh_port_map(void) {
    pthread_mutex_lock(&g_port_lock);
    g_nports = 0;
    g_ninodes = 0;
    parse_proc_net("/proc/net/tcp", NULL);
    parse_proc_net("/proc/net/tcp6", NULL);
    parse_proc_net("/proc/net/udp", NULL);
    parse_proc_net("/proc/net/udp6", NULL);
    pthread_mutex_unlock(&g_port_lock);
}

// 端口是否属于目标 uid
static int port_belongs_to_target(uint16_t port) {
    if (!g_cfg.uid_set) return 1;   // --all 模式不过滤
    int hit = 0;
    pthread_mutex_lock(&g_port_lock);
    for (int i = 0; i < g_nports; i++) {
        if (g_ports[i].port == port) {
            // 用 inode 反查 uid
            for (int j = 0; j < g_ninodes; j++) {
                if (g_inodes[j].inode == g_ports[i].inode) {
                    if (g_inodes[j].uid == g_cfg.uid) { hit = 1; break; }
                }
            }
        }
        if (hit) break;
    }
    pthread_mutex_unlock(&g_port_lock);
    return hit;
}

// ---------------- pcap 写入 ----------------

static int g_fd = -1;
static long g_written = 0;
static int g_file_idx = 0;

static void put32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
    p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put16(unsigned char *p, uint16_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
}

static void pcap_open_file(void) {
    char path[512];
    const char *base = g_cfg.out[0] ? g_cfg.out : "/data/local/tmp/wzry.pcap";
    if (g_file_idx == 0) {
        snprintf(path, sizeof(path), "%s", base);
    } else {
        // 插入 _N 到扩展名前
        char *dot = strrchr((char *)base, '.');
        if (dot) {
            int n = (int)(dot - base);
            snprintf(path, sizeof(path), "%.*s_%d%s", n, base, g_file_idx, dot);
        } else {
            snprintf(path, sizeof(path), "%s_%d", base, g_file_idx);
        }
    }
    g_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (g_fd < 0) {
        fprintf(stderr, "[!] 打不开 %s: %s\n", path, strerror(errno));
        return;
    }
    unsigned char h[24];
    put32(h + 0, PCAP_MAGIC);
    put16(h + 4, 2);        // version major
    put16(h + 6, 4);        // version minor
    put32(h + 8, 0);        // thiszone
    put32(h + 12, 0);       // sigfigs
    put32(h + 16, SNAPLEN);
    put32(h + 20, LINKTYPE_RAW);
    if (write(g_fd, h, 24) != 24) {
        fprintf(stderr, "[!] 写头失败\n");
    }
    g_written = 24;
    printf("[*] 输出: %s\n", path);
}

static void pcap_write(const unsigned char *data, uint32_t len) {
    if (g_fd < 0) return;
    if (g_cfg.rotate_mb > 0 && g_written >= g_cfg.rotate_mb * 1024L * 1024L) {
        close(g_fd);
        g_fd = -1;
        g_file_idx++;
        pcap_open_file();
        if (g_fd < 0) return;
    }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    unsigned char rh[16];
    put32(rh + 0, (uint32_t)tv.tv_sec);
    put32(rh + 4, (uint32_t)tv.tv_usec);
    put32(rh + 8, len);
    put32(rh + 12, len);
    struct iovec iov[2];
    iov[0].iov_base = rh;
    iov[0].iov_len = 16;
    iov[1].iov_base = (void *)data;
    iov[1].iov_len = len;
    ssize_t n = writev(g_fd, iov, 2);
    if (n > 0) g_written += n;
}

// ---------------- 流统计 ----------------

struct Flow {
    uint32_t sip, dip;
    uint16_t sp, dp;
    uint8_t proto;
    uint64_t bytes;
    uint32_t pkts;
};

static struct Flow g_flows[MAX_FLOWS];
static int g_nflows = 0;
static pthread_mutex_t g_flow_lock = PTHREAD_MUTEX_INITIALIZER;

static void flow_account(uint8_t proto, uint32_t sip, uint32_t dip,
                         uint16_t sp, uint16_t dp, uint32_t len) {
    pthread_mutex_lock(&g_flow_lock);
    for (int i = 0; i < g_nflows; i++) {
        struct Flow *f = &g_flows[i];
        if (f->proto == proto && f->sip == sip && f->dip == dip &&
            f->sp == sp && f->dp == dp) {
            f->bytes += len;
            f->pkts++;
            pthread_mutex_unlock(&g_flow_lock);
            return;
        }
    }
    int idx;
    if (g_nflows < MAX_FLOWS) idx = g_nflows++;
    else {
        // 环形覆盖：找最小的
        idx = 0;
        for (int i = 1; i < MAX_FLOWS; i++)
            if (g_flows[i].bytes < g_flows[idx].bytes) idx = i;
    }
    struct Flow *f = &g_flows[idx];
    f->proto = proto; f->sip = sip; f->dip = dip;
    f->sp = sp; f->dp = dp;
    f->bytes = len; f->pkts = 1;
    pthread_mutex_unlock(&g_flow_lock);
}

static void ip_str(uint32_t ip, char *buf, int n) {
    snprintf(buf, n, "%u.%u.%u.%u",
             ip & 0xff, (ip >> 8) & 0xff, (ip >> 16) & 0xff, (ip >> 24) & 0xff);
}

// ---------------- 抓包主循环 ----------------

static int packet_socket(const char *iface) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        fprintf(stderr, "[!] socket(AF_PACKET) 失败: %s\n", strerror(errno));
        fprintf(stderr, "    需要 root；若 SELinux 拦截，先 setenforce 0\n");
        return -1;
    }
    if (iface && iface[0]) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &ifr, sizeof(ifr)) < 0) {
            fprintf(stderr, "[!] 绑定接口 %s 失败: %s（继续用全部接口）\n",
                    iface, strerror(errno));
        }
    }
    int rcvbuf = 8 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    return fd;
}

// 从链路层提取纯 IP 包，返回 IP 起始指针与长度，失败返回 NULL
static const unsigned char *to_ip(const unsigned char *p, uint32_t len,
                                  int hatype, uint32_t *out_len) {
    if (hatype == ARPHRD_ETHER || hatype == 772 /* ARPHRD_LOOPBACK */) {
        if (len < 14) return NULL;
        uint16_t et = ((uint16_t)p[12] << 8) | p[13];
        uint32_t off = 14;
        while ((et == 0x8100 || et == 0x88a8) && len >= off + 4) {
            et = ((uint16_t)p[off + 2] << 8) | p[off + 3];
            off += 4;
        }
        if (et != 0x0800) return NULL;   // 只处理 IPv4
        *out_len = len - off;
        return p + off;
    }
    // ARPHRD_NONE / RAWIP / PPP：直接是 IP
    if (len < 20) return NULL;
    if ((p[0] >> 4) != 4) return NULL;
    *out_len = len;
    return p;
}

static void capture_loop(int fd) {
    unsigned char *buf = (unsigned char *)malloc(MAX_BUF);
    if (!buf) return;
    struct sockaddr_ll sll;
    socklen_t slen = sizeof(sll);
    time_t start = time(NULL);
    time_t last_refresh = 0;

    while (!g_stop) {
        ssize_t n = recvfrom(fd, buf, MAX_BUF, MSG_DONTWAIT,
                             (struct sockaddr *)&sll, &slen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                usleep(2000);
                // 顺带做定时任务
                time_t now = time(NULL);
                if (now - last_refresh >= 2) {
                    refresh_port_map();
                    last_refresh = now;
                }
                if (g_cfg.duration > 0 && now - start >= g_cfg.duration) {
                    printf("[*] 到达设定时长 %ds，停止\n", g_cfg.duration);
                    g_stop = 1;
                }
                continue;
            }
            if (errno == EINTR) continue;
            fprintf(stderr, "[!] recvfrom: %s\n", strerror(errno));
            break;
        }
        g_total_pkts++;
        g_total_bytes += (uint64_t)n;

        uint32_t iplen = 0;
        const unsigned char *ip = to_ip(buf, (uint32_t)n, sll.sll_hatype, &iplen);
        if (!ip || iplen < 20) continue;

        uint8_t proto = ip[9];
        if (proto != 6 && proto != 17) continue;
        uint16_t tot = ((uint16_t)ip[2] << 8) | ip[3];
        if (tot < 20 || tot > iplen) tot = (uint16_t)iplen;
        uint32_t ihl = (ip[0] & 0x0f) * 4;
        if (ihl < 20 || ihl > tot) continue;

        uint32_t sip, dip;
        memcpy(&sip, ip + 12, 4);
        memcpy(&dip, ip + 16, 4);
        uint16_t sp = 0, dp = 0;
        if (proto == 6) {
            if (tot < ihl + 20) continue;
            sp = ((uint16_t)ip[ihl] << 8) | ip[ihl + 1];
            dp = ((uint16_t)ip[ihl + 2] << 8) | ip[ihl + 3];
        } else {
            if (tot < ihl + 8) continue;
            sp = ((uint16_t)ip[ihl] << 8) | ip[ihl + 1];
            dp = ((uint16_t)ip[ihl + 2] << 8) | ip[ihl + 3];
        }

        flow_account(proto, sip, dip, sp, dp, tot);

        if (g_cfg.uid_set && !g_cfg.all) {
            // 出向看源端口，入向看目的端口
            if (!port_belongs_to_target(sp) && !port_belongs_to_target(dp)) {
                g_dropped_other++;
                continue;
            }
        }

        pcap_write(ip, tot);
        g_kept_pkts++;
        g_kept_bytes += tot;
    }
    free(buf);
}

// ---------------- 统计线程 ----------------

static void *stats_thread(void *arg) {
    (void)arg;
    while (!g_stop) {
        sleep(2);
        if (g_stop) break;
        uint64_t tb = __atomic_load_n(&g_total_bytes, __ATOMIC_RELAXED);
        uint64_t tp = __atomic_load_n(&g_total_pkts, __ATOMIC_RELAXED);
        uint64_t kb = __atomic_load_n(&g_kept_bytes, __ATOMIC_RELAXED);
        uint64_t kp = __atomic_load_n(&g_kept_pkts, __ATOMIC_RELAXED);
        fprintf(stderr, "[stat] 总 %llu 包/%.1f MB   留存 %llu 包/%.1f MB   文件 %.1f MB\n",
                (unsigned long long)tp, tb / 1048576.0,
                (unsigned long long)kp, kb / 1048576.0,
                g_written / 1048576.0);
        if (g_cfg.verbose) {
            pthread_mutex_lock(&g_flow_lock);
            // 找最大的三条
            for (int k = 0; k < 3; k++) {
                int best = -1;
                for (int i = 0; i < g_nflows; i++) {
                    int used = 0;
                    for (int j = 0; j < k; j++) {
                        // 简单去重略过
                    }
                    (void)used;
                    if (g_flows[i].bytes == 0) continue;
                    if (best < 0 || g_flows[i].bytes > g_flows[best].bytes) best = i;
                }
                if (best < 0) break;
                char a[32], b[32];
                ip_str(g_flows[best].sip, a, sizeof(a));
                ip_str(g_flows[best].dip, b, sizeof(b));
                fprintf(stderr, "        %s:%u -> %s:%u  %.1f MB / %u 包\n",
                        a, g_flows[best].sp, b, g_flows[best].dp,
                        g_flows[best].bytes / 1048576.0, g_flows[best].pkts);
                g_flows[best].bytes = 0;  // 用过清零，下次循环不再取
            }
            pthread_mutex_unlock(&g_flow_lock);
        }
    }
    return NULL;
}

// ---------------- 工具函数 ----------------

static int get_pid_by_name(const char *name) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "pidof %s 2>/dev/null", name);
    FILE *f = popen(cmd, "r");
    if (!f) return -1;
    int pid = -1;
    if (fscanf(f, "%d", &pid) != 1) pid = -1;
    pclose(f);
    return pid;
}

static int get_uid_by_pid(int pid) {
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[256];
    int uid = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Uid:", 4) == 0) {
            sscanf(line + 4, "%d", &uid);
            break;
        }
    }
    fclose(f);
    return uid;
}

static void list_ifaces(void) {
    FILE *f = popen("ip -o link 2>/dev/null || ifconfig -a 2>/dev/null", "r");
    if (!f) return;
    char line[512];
    printf("可用接口：\n");
    while (fgets(line, sizeof(line), f)) {
        if (strlen(line) > 0) printf("  %s", line);
    }
    pclose(f);
}

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

// ---------------- 主流程 ----------------

static int run_capture(void) {
    if (g_cfg.pkg[0] && !g_cfg.uid_set) {
        int pid = get_pid_by_name(g_cfg.pkg);
        if (pid <= 0) {
            fprintf(stderr, "[!] 找不到进程 %s，请先打开游戏\n", g_cfg.pkg);
            fprintf(stderr, "    或用 --uid <数字> 指定，或 --all 全抓\n");
            return 1;
        }
        int uid = get_uid_by_pid(pid);
        if (uid < 0) {
            fprintf(stderr, "[!] 读不到 %s 的 uid\n", g_cfg.pkg);
            return 1;
        }
        g_cfg.uid = (uint32_t)uid;
        g_cfg.uid_set = 1;
        printf("[+] %s pid=%d uid=%u\n", g_cfg.pkg, pid, g_cfg.uid);
    }

    refresh_port_map();
    printf("[*] 端口表: %d 条\n", g_nports);
    if (g_cfg.uid_set && !g_cfg.all && g_nports == 0) {
        fprintf(stderr, "[!] 读不到 /proc/net/tcp —— 可能是 SELinux 或内核限制\n");
        fprintf(stderr, "    改用 --all 全抓，或用 --uid + setenforce 0\n");
        return 1;
    }

    int fd = packet_socket(g_cfg.iface);
    if (fd < 0) return 1;

    g_running = 1;
    pcap_open_file();
    if (g_fd < 0) return 1;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGHUP, on_signal);

    pthread_t st;
    pthread_create(&st, NULL, stats_thread, NULL);

    printf("[*] 开始抓包，Ctrl+C 停止\n");
    printf("    过滤: %s\n", g_cfg.all ? "全部" :
           (g_cfg.uid_set ? "按 UID" : "未设置(全抓)"));
    printf("    时长: %s\n", g_cfg.duration > 0 ? "有限" : "不限");

    capture_loop(fd);

    g_stop = 1;
    pthread_join(st, NULL);
    close(fd);
    if (g_fd >= 0) {
        close(g_fd);
        g_fd = -1;
    }
    printf("\n[+] 结束\n");
    printf("    总包 %llu / 留存 %llu\n",
           (unsigned long long)g_total_pkts, (unsigned long long)g_kept_pkts);
    printf("    文件 %.2f MB\n", g_written / 1048576.0);
    return 0;
}

static void menu(void) {
    printf("\n=============================\n");
    printf("  Android 内置抓包器 v%s\n", CAPD_VERSION);
    printf("  不依赖 tcpdump / 不用 iptables\n");
    printf("=============================\n");
    printf("  1. 抓王者荣耀\n");
    printf("  2. 全抓（所有 app）\n");
    printf("  3. 指定包名\n");
    printf("  4. 列出网卡\n");
    printf("  0. 退出\n");
    printf("请选择：");
    int c = 0;
    if (scanf("%d", &c) != 1) return;
    switch (c) {
        case 1:
            strcpy(g_cfg.pkg, "com.tencent.tmgp.sgame");
            strcpy(g_cfg.out, "/data/local/tmp/wzry.pcap");
            g_cfg.duration = 900;
            run_capture();
            break;
        case 2:
            g_cfg.all = 1;
            strcpy(g_cfg.out, "/data/local/tmp/all.pcap");
            g_cfg.duration = 300;
            run_capture();
            break;
        case 3:
            printf("包名：");
            if (scanf("%127s", g_cfg.pkg) != 1) g_cfg.pkg[0] = 0;
            snprintf(g_cfg.out, sizeof(g_cfg.out), "/data/local/tmp/%s.pcap", "cap");
            g_cfg.duration = 900;
            run_capture();
            break;
        case 4:
            list_ifaces();
            break;
        default:
            printf("退出\n");
            break;
    }
}


// ---------------- 自检 ----------------

static void put_ip_pkt(unsigned char *p, int proto, uint16_t sp, uint16_t dp,
                        uint32_t sip, uint32_t dip, uint16_t total) {
    memset(p, 0, total);
    p[0] = 0x45;
    p[2] = (total >> 8) & 0xff; p[3] = total & 0xff;
    p[8] = 64; p[9] = (unsigned char)proto;
    memcpy(p + 12, &sip, 4);
    memcpy(p + 16, &dip, 4);
    if (proto == 6) {
        p[20] = (sp >> 8) & 0xff; p[21] = sp & 0xff;
        p[22] = (dp >> 8) & 0xff; p[23] = dp & 0xff;
        p[32] = 0x50; p[33] = 0x18;
    } else {
        p[20] = (sp >> 8) & 0xff; p[21] = sp & 0xff;
        p[22] = (dp >> 8) & 0xff; p[23] = dp & 0xff;
        p[24] = 0; p[25] = 12;
    }
}

static int selftest(void) {
    strcpy(g_cfg.out, "/data/local/tmp/capd_selftest.pcap");
    if (access("/data/local/tmp", W_OK) != 0) strcpy(g_cfg.out, "/tmp/capd_selftest.pcap");
    g_file_idx = 0;
    pcap_open_file();
    if (g_fd < 0) return 1;
    unsigned char buf[64];
    put_ip_pkt(buf, 6, 1234, 8080, 0x01020304, 0x05060708, 40);
    pcap_write(buf, 40);
    put_ip_pkt(buf, 17, 5353, 53, 0x090a0b0c, 0x0d0e0f10, 32);
    pcap_write(buf, 32);
    close(g_fd); g_fd = -1;
    printf("[selftest] 写入 %s  %ld 字节  (期望 24+16+40+16+32=128)\n",
           g_cfg.out, g_written);
    // 回读校验
    FILE *f = fopen(g_cfg.out, "rb");
    if (!f) return 1;
    unsigned char h[24];
    size_t r = fread(h, 1, 24, f);
    fclose(f);
    if (r != 24) { printf("[selftest] 读头失败\n"); return 1; }
    uint32_t magic = h[0] | (h[1] << 8) | (h[2] << 16) | ((uint32_t)h[3] << 24);
    uint32_t lt = h[20] | (h[21] << 8) | (h[22] << 16) | ((uint32_t)h[23] << 24);
    printf("[selftest] magic=%08x linktype=%u (期望 a1b2c3d4 / 101)\n", magic, lt);
    if (magic != PCAP_MAGIC || lt != LINKTYPE_RAW) {
        printf("[selftest] 失败\n");
        return 1;
    }
    printf("[selftest] 通过\n");
    return 0;
}

static void dump_ports(void) {
    refresh_port_map();
    printf("解析到 %d 条 socket\n", g_nports);
    printf("%-8s %-12s\n", "端口", "inode");
    for (int i = 0; i < g_nports && i < 20; i++) {
        uint32_t uid = 0;
        for (int j = 0; j < g_ninodes; j++)
            if (g_inodes[j].inode == g_ports[i].inode) { uid = g_inodes[j].uid; break; }
        printf("%-8u %-12u uid=%u\n", g_ports[i].port, g_ports[i].inode, uid);
    }
}

static void usage(const char *argv0) {
    printf("capd v%s — 安卓内置抓包器\n\n", CAPD_VERSION);
    printf("用法:\n");
    printf("  %s --pkg com.tencent.tmgp.sgame [--out 文件] [--duration 秒]\n", argv0);
    printf("  %s --uid 10123 [--iface wlan0]\n", argv0);
    printf("  %s --all\n", argv0);
    printf("  %s --list\n", argv0);
    printf("\n选项:\n");
    printf("  --pkg NAME      按包名抓（自动查 uid）\n");
    printf("  --uid N         按 uid 抓\n");
    printf("  --all           全抓，不过滤\n");
    printf("  --iface NAME    绑定网卡（默认全部）\n");
    printf("  --out PATH      pcap 路径（默认 /data/local/tmp/wzry.pcap）\n");
    printf("  --duration N    抓 N 秒后自动停（0=不限）\n");
    printf("  --rotate MB     单文件上限，超过就切（默认 64）\n");
    printf("  -v              打印 top 流\n");
    printf("  --list          列出网卡\n");
    printf("  --selftest      写一份样例 pcap 验证格式\n");
    printf("  --dump-ports    打印 /proc/net 解析出的端口→uid\n");
}

int main(int argc, char **argv) {
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.rotate_mb = 64;
    g_cfg.duration = 0;

    if (argc == 1) {
        menu();
        return 0;
    }

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pkg") && i + 1 < argc) {
            strncpy(g_cfg.pkg, argv[++i], sizeof(g_cfg.pkg) - 1);
        } else if (!strcmp(argv[i], "--uid") && i + 1 < argc) {
            g_cfg.uid = (uint32_t)strtoul(argv[++i], NULL, 10);
            g_cfg.uid_set = 1;
        } else if (!strcmp(argv[i], "--all")) {
            g_cfg.all = 1;
        } else if (!strcmp(argv[i], "--iface") && i + 1 < argc) {
            strncpy(g_cfg.iface, argv[++i], sizeof(g_cfg.iface) - 1);
        } else if (!strcmp(argv[i], "--out") && i + 1 < argc) {
            strncpy(g_cfg.out, argv[++i], sizeof(g_cfg.out) - 1);
        } else if (!strcmp(argv[i], "--duration") && i + 1 < argc) {
            g_cfg.duration = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--rotate") && i + 1 < argc) {
            g_cfg.rotate_mb = atol(argv[++i]);
        } else if (!strcmp(argv[i], "-v")) {
            g_cfg.verbose = 1;
        } else if (!strcmp(argv[i], "--list")) {
            list_ifaces();
            return 0;
        } else if (!strcmp(argv[i], "--selftest")) {
            return selftest();
        } else if (!strcmp(argv[i], "--dump-ports")) {
            dump_ports();
            return 0;
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (getuid() != 0) {
        fprintf(stderr, "[!] 需要 root（当前 uid=%d）\n", getuid());
        return 1;
    }
    return run_capture();
}
