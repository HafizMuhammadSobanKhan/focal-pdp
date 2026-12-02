// SPDX-License-Identifier: GPL-2.0
// AF_XDP True Kernel-Bypass Loader — Multi-Queue Edition
//
// Creates N AF_XDP sockets (one per NIC RX queue), each with its own
// UMEM and lock-free SPSC queue.  RSS distributes client traffic across
// queues by 4-tuple hash, enabling efficient multi-client handling.
//
// Packets are DMA'd directly from the NIC into UMEM frames.
// Python reads them via zero-copy memoryview — no copies at all.
//
// Compile: gcc -O3 -march=native -Wall -o xdp_loader xdp_loader.c
//          -lbpf -lpthread -lrt -lelf -lz
//
// Run: sudo ./xdp_loader <iface> <unix_path> <port> <server|client> [queues] [cpu]
//
// Examples:
//   sudo ./xdp_loader enp2s0f0np0 /tmp/xdp_sock 5020 server 4
//   sudo ./xdp_loader enp2s0f1np1 /tmp/xdp_sock 5020 client 4

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sched.h>
#include <pthread.h>
#include <time.h>
#include <poll.h>
#include <inttypes.h>
#include <libgen.h>
#include <linux/if_link.h>
#include <linux/if_xdp.h>
#include <linux/bpf.h>
#include <linux/memfd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

// ── Tuning ────────────────────────────────────────────────────────────────

#define NUM_FRAMES       4096
#define FRAME_SIZE       4096
#define UMEM_SIZE        ((uint64_t)NUM_FRAMES * FRAME_SIZE)

#define FILL_RING_SIZE   4096
#define COMP_RING_SIZE   4096
#define RX_RING_SIZE     4096

#define QUEUE_SIZE       16384
#define QUEUE_MASK       (QUEUE_SIZE - 1)

#define MAX_QUEUES       16

// ── Shared control (must match Python) ────────────────────────────────────

struct shared_control {
    _Atomic uint32_t queue_head;
    _Atomic uint32_t queue_tail;
    uint32_t         ready_queue[QUEUE_SIZE];
    uint32_t         ready_lengths[QUEUE_SIZE];

    uint32_t frame_size;
    uint32_t frame_count;
    uint32_t version;
    uint32_t filter_port;

    _Atomic uint32_t running;
    _Atomic uint64_t packets_captured;
    _Atomic uint64_t packets_dropped;
    _Atomic uint64_t frames_recycled;

    char _pad[64];
};

#define CONTROL_SHM_SIZE (sizeof(struct shared_control) + 4096)

// ── AF_XDP ring wrappers ──────────────────────────────────────────────────

struct xdp_ring_prod {
    uint32_t cached_prod;
    uint32_t cached_cons;
    uint32_t mask;
    uint32_t size;
    volatile uint32_t *producer;
    volatile uint32_t *consumer;
    volatile uint32_t *flags;
    uint64_t *ring;
};

struct xdp_ring_cons {
    uint32_t cached_prod;
    uint32_t cached_cons;
    uint32_t mask;
    uint32_t size;
    volatile uint32_t *producer;
    volatile uint32_t *consumer;
    volatile uint32_t *flags;
    struct xdp_desc *ring;
};

// ── Per-queue context ─────────────────────────────────────────────────────

struct queue_ctx {
    int queue_id;
    int xsk_fd;
    int umem_fd;
    void *umem_area;

    struct xdp_ring_prod fill_ring;
    struct xdp_ring_cons rx_ring;

    int ctrl_shm_fd;
    struct shared_control *ctrl;
    char ctrl_shm_name[64];

    uint32_t recycle_tail;
    pthread_t rx_thread;
    int thread_started;
};

// ── Global state (shared across all queues) ───────────────────────────────

static int                    xdp_prog_fd   = -1;
static int                    xsks_map_fd   = -1;
static int                    config_map_fd = -1;
static int                    stats_map_fd  = -1;
static struct bpf_object     *bpf_obj       = NULL;

static int                    unix_sock     = -1;
static volatile sig_atomic_t  stop_requested = 0;
static uint16_t               filter_port   = 5020;
static int                    server_mode   = 1;
static int                    ifindex       = 0;
static char                   ifname[IF_NAMESIZE];
static int                    target_cpu    = -1;
static uint32_t               xdp_flags     = 0;
static int                    ntuple_rule_id = -1;

static struct queue_ctx       queues[MAX_QUEUES];
static int                    num_queues    = 1;
static int                    rss_changed   = 0;
static int                    rss_hash_changed = 0;
static int                    channels_changed = 0;
static int                    original_channels = 0;

// ── Flow steering (single-queue mode: steer to queue 0) ──────────────────

static int setup_flow_steering(void)
{
    char cmd[512];
    if (server_mode) {
        snprintf(cmd, sizeof(cmd),
                 "ethtool -N %s flow-type udp4 dst-port %u action 0 2>&1",
                 ifname, filter_port);
    } else {
        snprintf(cmd, sizeof(cmd),
                 "ethtool -N %s flow-type udp4 src-port %u action 0 2>&1",
                 ifname, filter_port);
    }
    printf("Flow steering: %s\n", cmd);

    FILE *fp = popen(cmd, "r");
    if (!fp) return -1;
    char buf[256];
    int rule_id = -1;
    while (fgets(buf, sizeof(buf), fp)) {
        printf("  %s", buf);
        if (sscanf(buf, "Added rule with ID %d", &rule_id) == 1)
            ntuple_rule_id = rule_id;
    }
    int ret = pclose(fp);
    if (ret != 0) {
        fprintf(stderr, "WARNING: ethtool ntuple failed (ret=%d)\n", ret);
        return -1;
    }
    if (ntuple_rule_id >= 0)
        printf("Flow steering rule %d: UDP port %u → queue 0\n",
               ntuple_rule_id, filter_port);
    return 0;
}

static void cleanup_flow_steering(void)
{
    if (ntuple_rule_id >= 0) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "ethtool -N %s delete %d 2>/dev/null",
                 ifname, ntuple_rule_id);
        (void)!system(cmd);
        printf("Removed flow steering rule %d\n", ntuple_rule_id);
        ntuple_rule_id = -1;
    }
}

// ── RSS setup (multi-queue mode: distribute across queues) ────────────────

static int get_current_channels(void)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "ethtool -l %s 2>/dev/null | grep -A4 'Current' | grep Combined | awk '{print $2}'",
             ifname);
    FILE *fp = popen(cmd, "r");
    if (!fp) return -1;
    char buf[64];
    int val = -1;
    if (fgets(buf, sizeof(buf), fp))
        val = atoi(buf);
    pclose(fp);
    return val;
}

static void ensure_nic_queues(void)
{
    char cmd[256];
    FILE *fp;
    char buf[256];

    // Check how many combined channels the NIC currently has
    int current = get_current_channels();
    if (current > 0)
        printf("NIC %s: currently %d combined channels\n", ifname, current);

    if (current >= num_queues) {
        printf("NIC has enough channels (%d >= %d), no change needed\n",
               current, num_queues);
        return;
    }

    // Need more channels — try to increase
    original_channels = current;
    snprintf(cmd, sizeof(cmd),
             "ethtool -L %s combined %d 2>&1", ifname, num_queues);
    printf("Setting NIC channels: %s\n", cmd);
    fp = popen(cmd, "r");
    if (fp) {
        while (fgets(buf, sizeof(buf), fp))
            printf("  %s", buf);
        int ret = pclose(fp);
        if (ret != 0) {
            fprintf(stderr,
                "\n*** ERROR: Cannot set NIC to %d channels (currently %d). ***\n"
                "*** ethtool -X equal %d will FAIL.                        ***\n"
                "*** Packets will land on queues without AF_XDP sockets!   ***\n"
                "*** Fix: run  sudo ethtool -L %s combined %d              ***\n"
                "***   or: reduce --queues to %d or fewer                  ***\n\n",
                num_queues, current, num_queues,
                ifname, num_queues, current > 0 ? current : 1);
        } else {
            channels_changed = 1;
            // NIC may need a moment after channel change
            printf("NIC: set to %d combined channels (was %d)\n",
                   num_queues, current);
            usleep(500000);  // 500ms settle time
        }
    }

    // Verify
    int verify = get_current_channels();
    if (verify > 0)
        printf("NIC %s: verified %d combined channels\n", ifname, verify);
}

static void setup_rss(void)
{
    char cmd[256];
    FILE *fp;
    char buf[256];
    int ret;

    // Step 1: Enable 4-tuple hashing for UDP (src/dst IP + src/dst port).
    // Without this, most NICs only hash on (src_ip, dst_ip) for UDP,
    // which means ALL traffic from the same client IP lands on ONE queue
    // — completely defeating multi-queue distribution.
    snprintf(cmd, sizeof(cmd),
             "ethtool -N %s rx-flow-hash udp4 sdfn 2>&1", ifname);
    printf("RSS 4-tuple: %s\n", cmd);
    fp = popen(cmd, "r");
    if (fp) {
        while (fgets(buf, sizeof(buf), fp))
            printf("  %s", buf);
        ret = pclose(fp);
        if (ret == 0) {
            rss_hash_changed = 1;
            printf("RSS: enabled UDP 4-tuple hashing "
                   "(src/dst IP + src/dst port)\n");
        } else {
            fprintf(stderr, "WARNING: Could not enable UDP 4-tuple "
                    "hashing (ret=%d). Distribution may be uneven "
                    "for clients sharing the same IP.\n", ret);
        }
    }

    // Step 2: Set equal distribution of hash buckets across queues
    snprintf(cmd, sizeof(cmd),
             "ethtool -X %s equal %d 2>&1", ifname, num_queues);
    printf("RSS indirection: %s\n", cmd);
    fp = popen(cmd, "r");
    if (!fp) {
        fprintf(stderr, "WARNING: RSS setup popen failed\n");
        return;
    }
    while (fgets(buf, sizeof(buf), fp))
        printf("  %s", buf);
    ret = pclose(fp);
    if (ret != 0) {
        fprintf(stderr, "WARNING: RSS setup failed (ret=%d). "
                "Packets may land on queues without AF_XDP sockets.\n", ret);
    } else {
        rss_changed = 1;
        printf("RSS: distributing across %d queues\n", num_queues);
    }

    // Step 3: Verify — print actual indirection table (first line)
    snprintf(cmd, sizeof(cmd),
             "ethtool -x %s 2>&1 | head -6", ifname);
    printf("RSS verify: %s\n", cmd);
    fp = popen(cmd, "r");
    if (fp) {
        while (fgets(buf, sizeof(buf), fp))
            printf("  %s", buf);
        pclose(fp);
    }

    // Verify hash config
    snprintf(cmd, sizeof(cmd),
             "ethtool -n %s rx-flow-hash udp4 2>&1", ifname);
    printf("Hash verify: %s\n", cmd);
    fp = popen(cmd, "r");
    if (fp) {
        while (fgets(buf, sizeof(buf), fp))
            printf("  %s", buf);
        pclose(fp);
    }
}

static void cleanup_rss(void)
{
    if (rss_hash_changed) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd),
                 "ethtool -N %s rx-flow-hash udp4 sd 2>/dev/null", ifname);
        (void)!system(cmd);
        printf("RSS: restored default UDP 2-tuple hashing\n");
        rss_hash_changed = 0;
    }
    if (rss_changed) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd),
                 "ethtool -X %s default 2>/dev/null", ifname);
        (void)!system(cmd);
        printf("RSS: restored default indirection table\n");
        rss_changed = 0;
    }
    if (channels_changed && original_channels > 0) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd),
                 "ethtool -L %s combined %d 2>/dev/null",
                 ifname, original_channels);
        (void)!system(cmd);
        printf("NIC: restored %d combined channels\n", original_channels);
        channels_changed = 0;
    }
}

// ── Signal handler ────────────────────────────────────────────────────────

static void handle_signal(int signo)
{
    (void)signo;
    stop_requested = 1;
    for (int i = 0; i < num_queues; i++) {
        if (queues[i].ctrl)
            atomic_store_explicit(&queues[i].ctrl->running, 0,
                                  memory_order_release);
    }
}

// ── SPSC queue ────────────────────────────────────────────────────────────

static inline int queue_enqueue(struct shared_control *c,
                                 uint32_t idx, uint32_t pkt_len)
{
    uint32_t head = atomic_load_explicit(&c->queue_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&c->queue_tail, memory_order_acquire);
    if ((head - tail) >= QUEUE_SIZE)
        return -1;
    c->ready_queue[head & QUEUE_MASK]   = idx;
    c->ready_lengths[head & QUEUE_MASK] = pkt_len;
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&c->queue_head, head + 1, memory_order_release);
    return 0;
}

// ── CPU pinning ───────────────────────────────────────────────────────────

static void pin_thread_to_cpu(pthread_t thread, int cpu)
{
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu, &cpuset);
    pthread_setaffinity_np(thread, sizeof(cpuset), &cpuset);
}

// ── Unix socket FD passing ────────────────────────────────────────────────

static int send_fd(int sock, int fd_to_send)
{
    struct msghdr msg = {0};
    struct iovec iov;
    char buf[1] = {'F'};
    char cmsgbuf[CMSG_SPACE(sizeof(int))];
    iov.iov_base = buf;
    iov.iov_len  = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsgbuf;
    msg.msg_controllen = sizeof(cmsgbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));
    return sendmsg(sock, &msg, 0) < 0 ? -1 : 0;
}

static ssize_t send_all(int fd, const void *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, (const char *)buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += n;
    }
    return (ssize_t)sent;
}

static ssize_t recv_all(int fd, void *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, (char *)buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += n;
    }
    return (ssize_t)got;
}

// ── UMEM setup (per queue) ────────────────────────────────────────────────

static int setup_umem_for_queue(struct queue_ctx *q)
{
    int use_huge = 0;
    char name[64];
    snprintf(name, sizeof(name), "xdp_umem_%d", q->queue_id);

    // Try hugetlb first
    q->umem_fd = memfd_create(name, MFD_HUGETLB | MFD_HUGE_2MB);
    if (q->umem_fd >= 0) {
        if (ftruncate(q->umem_fd, UMEM_SIZE) == 0) {
            q->umem_area = mmap(NULL, UMEM_SIZE, PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_POPULATE, q->umem_fd, 0);
            if (q->umem_area != MAP_FAILED) {
                use_huge = 1;
            } else {
                close(q->umem_fd);
                q->umem_fd = -1;
            }
        } else {
            close(q->umem_fd);
            q->umem_fd = -1;
        }
    }

    if (!use_huge) {
        q->umem_fd = memfd_create(name, 0);
        if (q->umem_fd < 0) { perror("memfd_create"); return -1; }
        if (ftruncate(q->umem_fd, UMEM_SIZE) < 0) {
            perror("ftruncate umem"); return -1;
        }
        q->umem_area = mmap(NULL, UMEM_SIZE, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_POPULATE, q->umem_fd, 0);
        if (q->umem_area == MAP_FAILED) {
            perror("mmap umem"); return -1;
        }
    }

    printf("[Q%d] UMEM: %" PRIu64 " bytes (%u frames × %u) %s\n",
           q->queue_id, (uint64_t)UMEM_SIZE, NUM_FRAMES, FRAME_SIZE,
           use_huge ? "(hugepages)" : "(regular)");
    return 0;
}

// ── AF_XDP socket creation (per queue) ────────────────────────────────────

static int setup_af_xdp_for_queue(struct queue_ctx *q)
{
    int qid = q->queue_id;

    // 1. Create AF_XDP socket
    q->xsk_fd = socket(AF_XDP, SOCK_RAW, 0);
    if (q->xsk_fd < 0) { perror("socket(AF_XDP)"); return -1; }

    // 2. Register UMEM
    struct xdp_umem_reg umem_reg = {
        .addr      = (uint64_t)(uintptr_t)q->umem_area,
        .len       = UMEM_SIZE,
        .chunk_size = FRAME_SIZE,
        .headroom  = 0,
        .flags     = 0,
    };
    if (setsockopt(q->xsk_fd, SOL_XDP, XDP_UMEM_REG,
                   &umem_reg, sizeof(umem_reg)) < 0) {
        perror("setsockopt XDP_UMEM_REG"); return -1;
    }

    // 3. Ring sizes
    uint32_t fill_sz = FILL_RING_SIZE;
    uint32_t comp_sz = COMP_RING_SIZE;
    uint32_t rx_sz   = RX_RING_SIZE;

    if (setsockopt(q->xsk_fd, SOL_XDP, XDP_UMEM_FILL_RING,
                   &fill_sz, sizeof(fill_sz)) < 0) {
        perror("FILL_RING"); return -1;
    }
    if (setsockopt(q->xsk_fd, SOL_XDP, XDP_UMEM_COMPLETION_RING,
                   &comp_sz, sizeof(comp_sz)) < 0) {
        perror("COMP_RING"); return -1;
    }
    if (setsockopt(q->xsk_fd, SOL_XDP, XDP_RX_RING,
                   &rx_sz, sizeof(rx_sz)) < 0) {
        perror("RX_RING"); return -1;
    }

    // 4. Get mmap offsets
    struct xdp_mmap_offsets off;
    socklen_t optlen = sizeof(off);
    if (getsockopt(q->xsk_fd, SOL_XDP, XDP_MMAP_OFFSETS,
                   &off, &optlen) < 0) {
        perror("XDP_MMAP_OFFSETS"); return -1;
    }

    // 5. mmap fill ring
    size_t fill_map_sz = off.fr.desc + FILL_RING_SIZE * sizeof(uint64_t);
    void *fill_map = mmap(NULL, fill_map_sz, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, q->xsk_fd,
                          XDP_UMEM_PGOFF_FILL_RING);
    if (fill_map == MAP_FAILED) { perror("mmap fill ring"); return -1; }

    q->fill_ring.producer = (uint32_t *)((char *)fill_map + off.fr.producer);
    q->fill_ring.consumer = (uint32_t *)((char *)fill_map + off.fr.consumer);
    q->fill_ring.flags    = (uint32_t *)((char *)fill_map + off.fr.flags);
    q->fill_ring.ring     = (uint64_t *)((char *)fill_map + off.fr.desc);
    q->fill_ring.mask     = FILL_RING_SIZE - 1;
    q->fill_ring.size     = FILL_RING_SIZE;
    q->fill_ring.cached_prod = 0;
    q->fill_ring.cached_cons = 0;

    // 6. mmap RX ring
    size_t rx_map_sz = off.rx.desc + RX_RING_SIZE * sizeof(struct xdp_desc);
    void *rx_map = mmap(NULL, rx_map_sz, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE, q->xsk_fd,
                        XDP_PGOFF_RX_RING);
    if (rx_map == MAP_FAILED) { perror("mmap rx ring"); return -1; }

    q->rx_ring.producer = (uint32_t *)((char *)rx_map + off.rx.producer);
    q->rx_ring.consumer = (uint32_t *)((char *)rx_map + off.rx.consumer);
    q->rx_ring.flags    = (uint32_t *)((char *)rx_map + off.rx.flags);
    q->rx_ring.ring     = (struct xdp_desc *)((char *)rx_map + off.rx.desc);
    q->rx_ring.mask     = RX_RING_SIZE - 1;
    q->rx_ring.size     = RX_RING_SIZE;
    q->rx_ring.cached_prod = 0;
    q->rx_ring.cached_cons = 0;

    // 7. Populate fill ring
    for (uint32_t i = 0; i < FILL_RING_SIZE && i < NUM_FRAMES; i++)
        q->fill_ring.ring[i] = (uint64_t)i * FRAME_SIZE;
    uint32_t initial = FILL_RING_SIZE < NUM_FRAMES ? FILL_RING_SIZE : NUM_FRAMES;
    __atomic_store_n(q->fill_ring.producer, initial, __ATOMIC_RELEASE);
    q->fill_ring.cached_prod = initial;

    // 8. Bind to interface + queue
    struct sockaddr_xdp sxdp = {
        .sxdp_family   = AF_XDP,
        .sxdp_ifindex  = ifindex,
        .sxdp_queue_id = qid,
        .sxdp_flags    = XDP_ZEROCOPY | XDP_USE_NEED_WAKEUP,
    };

    if (bind(q->xsk_fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
        sxdp.sxdp_flags = XDP_ZEROCOPY;
        if (bind(q->xsk_fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
            sxdp.sxdp_flags = XDP_COPY | XDP_USE_NEED_WAKEUP;
            if (bind(q->xsk_fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
                sxdp.sxdp_flags = XDP_COPY;
                if (bind(q->xsk_fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
                    fprintf(stderr, "[Q%d] AF_XDP bind failed: %s\n",
                            qid, strerror(errno));
                    return -1;
                }
                printf("[Q%d] AF_XDP bound COPY mode\n", qid);
            } else {
                printf("[Q%d] AF_XDP bound COPY+NEED_WAKEUP mode\n", qid);
            }
        } else {
            printf("[Q%d] AF_XDP bound ZEROCOPY mode\n", qid);
        }
    } else {
        printf("[Q%d] AF_XDP bound ZEROCOPY+NEED_WAKEUP mode\n", qid);
    }

    return 0;
}

// ── BPF program load ──────────────────────────────────────────────────────

static int load_bpf_program(const char *obj_path)
{
    bpf_obj = bpf_object__open_file(obj_path, NULL);
    if (libbpf_get_error(bpf_obj)) {
        fprintf(stderr, "Failed to open BPF: %s\n", obj_path);
        return -1;
    }
    if (bpf_object__load(bpf_obj)) {
        fprintf(stderr, "Failed to load BPF object\n");
        return -1;
    }

    struct bpf_program *prog = bpf_object__find_program_by_name(
        bpf_obj, "xdp_sock_prog");
    if (!prog) { fprintf(stderr, "BPF program not found\n"); return -1; }
    xdp_prog_fd = bpf_program__fd(prog);

    struct bpf_map *map;
    map = bpf_object__find_map_by_name(bpf_obj, "xsks_map");
    if (!map) { fprintf(stderr, "xsks_map not found\n"); return -1; }
    xsks_map_fd = bpf_map__fd(map);

    map = bpf_object__find_map_by_name(bpf_obj, "xdp_config");
    if (!map) { fprintf(stderr, "xdp_config not found\n"); return -1; }
    config_map_fd = bpf_map__fd(map);

    map = bpf_object__find_map_by_name(bpf_obj, "xdp_stats");
    if (!map) { fprintf(stderr, "xdp_stats not found\n"); return -1; }
    stats_map_fd = bpf_map__fd(map);

    // Write config
    uint32_t key, val;
    key = 0; val = (uint32_t)filter_port;
    bpf_map_update_elem(config_map_fd, &key, &val, BPF_ANY);
    key = 1; val = server_mode ? 0 : 1;
    bpf_map_update_elem(config_map_fd, &key, &val, BPF_ANY);

    printf("BPF loaded: port=%u mode=%s\n", filter_port,
           server_mode ? "server(dst)" : "client(src)");
    return 0;
}

// ── XDP attach ────────────────────────────────────────────────────────────

static int attach_xdp(void)
{
    if (bpf_xdp_attach(ifindex, xdp_prog_fd,
                        XDP_FLAGS_DRV_MODE, NULL) < 0) {
        printf("Driver-mode XDP failed, trying SKB mode...\n");
        if (bpf_xdp_attach(ifindex, xdp_prog_fd,
                            XDP_FLAGS_SKB_MODE, NULL) < 0) {
            fprintf(stderr, "XDP attach failed on %s\n", ifname);
            return -1;
        }
        xdp_flags = XDP_FLAGS_SKB_MODE;
        printf("XDP attached in SKB mode on %s\n", ifname);
    } else {
        xdp_flags = XDP_FLAGS_DRV_MODE;
        printf("XDP attached in DRIVER mode on %s\n", ifname);
    }
    return 0;
}

// ── Register XSK in XSKMAP ───────────────────────────────────────────────

static int register_xsk_in_map(struct queue_ctx *q)
{
    uint32_t key = (uint32_t)q->queue_id;
    int fd = q->xsk_fd;
    if (bpf_map_update_elem(xsks_map_fd, &key, &fd, BPF_ANY) < 0) {
        perror("bpf_map_update_elem xsks_map");
        return -1;
    }
    printf("[Q%d] XSK fd=%d registered in xsks_map[%u]\n",
           q->queue_id, fd, key);
    return 0;
}

// ── Shared control (per queue) ────────────────────────────────────────────

static int setup_shared_control_for_queue(struct queue_ctx *q)
{
    snprintf(q->ctrl_shm_name, sizeof(q->ctrl_shm_name),
             "/xdp_ctrl_%d", q->queue_id);

    shm_unlink(q->ctrl_shm_name);
    q->ctrl_shm_fd = shm_open(q->ctrl_shm_name,
                               O_CREAT | O_RDWR | O_EXCL, 0666);
    if (q->ctrl_shm_fd < 0) { perror("shm_open ctrl"); return -1; }
    fchmod(q->ctrl_shm_fd, 0666);
    if (ftruncate(q->ctrl_shm_fd, CONTROL_SHM_SIZE) < 0) {
        perror("ftruncate ctrl"); return -1;
    }
    q->ctrl = mmap(NULL, CONTROL_SHM_SIZE, PROT_READ | PROT_WRITE,
                   MAP_SHARED, q->ctrl_shm_fd, 0);
    if (q->ctrl == MAP_FAILED) { perror("mmap ctrl"); return -1; }
    memset(q->ctrl, 0, CONTROL_SHM_SIZE);

    q->ctrl->frame_size  = FRAME_SIZE;
    q->ctrl->frame_count = NUM_FRAMES;
    q->ctrl->version     = 4;
    q->ctrl->filter_port = filter_port;
    atomic_store(&q->ctrl->running, 1);

    printf("[Q%d] Control SHM: %s\n", q->queue_id, q->ctrl_shm_name);
    return 0;
}

// ── Unix socket ───────────────────────────────────────────────────────────

static int setup_unix_socket(const char *path)
{
    unlink(path);
    unix_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (unix_sock < 0) { perror("socket(unix)"); return -1; }

    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (bind(unix_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind(unix)"); return -1;
    }
    chmod(path, 0777);
    // Allow up to MAX_QUEUES Python readers to queue
    if (listen(unix_sock, MAX_QUEUES) < 0) { perror("listen(unix)"); return -1; }
    printf("Unix socket: %s\n", path);
    return 0;
}

// ── Handle one Python reader connection ───────────────────────────────────

static void *handle_python_connection(void *arg)
{
    int cfd = *(int *)arg;
    free(arg);

    // Read 4-byte queue_id (network order)
    uint32_t qid_net;
    if (recv_all(cfd, &qid_net, 4) < 0) {
        fprintf(stderr, "Failed to read queue_id from Python\n");
        close(cfd);
        return NULL;
    }
    uint32_t qid = ntohl(qid_net);
    if (qid >= (uint32_t)num_queues) {
        fprintf(stderr, "Invalid queue_id %u (max %d)\n", qid, num_queues - 1);
        close(cfd);
        return NULL;
    }

    struct queue_ctx *q = &queues[qid];

    // Send UMEM fd and control SHM fd
    if (send_fd(cfd, q->umem_fd) < 0) { close(cfd); return NULL; }
    if (send_fd(cfd, q->ctrl_shm_fd) < 0) { close(cfd); return NULL; }

    // Send metadata: frame_size, frame_count, version
    uint32_t meta[3] = { htonl(FRAME_SIZE), htonl(NUM_FRAMES), htonl(4) };
    if (send_all(cfd, meta, sizeof(meta)) < 0) { close(cfd); return NULL; }

    printf("[Q%d] Python reader connected\n", qid);

    // Keep connection alive (Python holds it for lifetime).
    // Block until disconnect or shutdown.
    char dummy;
    while (!stop_requested) {
        struct pollfd pfd = { .fd = cfd, .events = POLLIN };
        int ret = poll(&pfd, 1, 1000);
        if (ret > 0) {
            if (recv(cfd, &dummy, 1, MSG_DONTWAIT) <= 0)
                break;
        }
    }

    printf("[Q%d] Python reader disconnected\n", qid);
    close(cfd);
    return NULL;
}

// ── Fill ring refill (per queue) ──────────────────────────────────────────

static void refill_fill_ring(struct queue_ctx *q)
{
    uint32_t py_tail = atomic_load_explicit(&q->ctrl->queue_tail,
                                            memory_order_acquire);
    if (q->recycle_tail == py_tail)
        return;

    uint32_t free = q->fill_ring.size -
        (q->fill_ring.cached_prod -
         __atomic_load_n(q->fill_ring.consumer, __ATOMIC_ACQUIRE));
    if (free == 0)
        return;

    uint32_t recycled = 0;
    while (q->recycle_tail < py_tail && free > 0) {
        uint32_t umem_off =
            q->ctrl->ready_queue[q->recycle_tail & QUEUE_MASK];
        uint64_t addr = (uint64_t)(umem_off / FRAME_SIZE) * FRAME_SIZE;

        q->fill_ring.ring[q->fill_ring.cached_prod & q->fill_ring.mask] = addr;
        q->fill_ring.cached_prod++;
        q->recycle_tail++;
        recycled++;
        free--;
    }

    if (recycled > 0) {
        __atomic_store_n(q->fill_ring.producer, q->fill_ring.cached_prod,
                         __ATOMIC_RELEASE);
        atomic_fetch_add_explicit(&q->ctrl->frames_recycled, recycled,
                                  memory_order_relaxed);
    }
}

// ── RX thread function (one per queue) ────────────────────────────────────

static void *rx_thread_fn(void *arg)
{
    struct queue_ctx *q = (struct queue_ctx *)arg;
    printf("[Q%d] RX thread started\n", q->queue_id);

    struct pollfd pfd = { .fd = q->xsk_fd, .events = POLLIN };
    uint64_t last_print = 0;
    struct timespec ts_start, ts_now;
    clock_gettime(CLOCK_MONOTONIC, &ts_start);

    while (!stop_requested) {
        uint32_t rx_prod = __atomic_load_n(q->rx_ring.producer,
                                           __ATOMIC_ACQUIRE);
        uint32_t entries = rx_prod - q->rx_ring.cached_cons;

        if (entries == 0) {
            if (q->fill_ring.flags &&
                (*q->fill_ring.flags & XDP_RING_NEED_WAKEUP)) {
                poll(&pfd, 1, 10);
            } else {
                __asm__ volatile("pause" ::: "memory");
            }
            refill_fill_ring(q);
            continue;
        }

        uint32_t processed = 0;
        for (uint32_t i = 0; i < entries; i++) {
            uint32_t rx_idx = q->rx_ring.cached_cons & q->rx_ring.mask;
            struct xdp_desc *desc = &q->rx_ring.ring[rx_idx];

            uint64_t addr    = desc->addr;
            uint32_t pkt_len = desc->len;
            uint32_t frame_idx = (uint32_t)(addr / FRAME_SIZE);

            if (frame_idx >= NUM_FRAMES) {
                atomic_fetch_add_explicit(&q->ctrl->packets_dropped, 1,
                                          memory_order_relaxed);
                q->rx_ring.cached_cons++;
                continue;
            }

            uint32_t umem_off = (uint32_t)addr;
            if (queue_enqueue(q->ctrl, umem_off, pkt_len) < 0) {
                uint32_t free = q->fill_ring.size -
                    (q->fill_ring.cached_prod -
                     __atomic_load_n(q->fill_ring.consumer, __ATOMIC_ACQUIRE));
                if (free > 0) {
                    q->fill_ring.ring[q->fill_ring.cached_prod &
                                       q->fill_ring.mask] = addr;
                    q->fill_ring.cached_prod++;
                    __atomic_store_n(q->fill_ring.producer,
                                     q->fill_ring.cached_prod,
                                     __ATOMIC_RELEASE);
                }
                atomic_fetch_add_explicit(&q->ctrl->packets_dropped, 1,
                                          memory_order_relaxed);
            } else {
                atomic_fetch_add_explicit(&q->ctrl->packets_captured, 1,
                                          memory_order_relaxed);
                processed++;
            }

            q->rx_ring.cached_cons++;
        }

        __atomic_store_n(q->rx_ring.consumer, q->rx_ring.cached_cons,
                         __ATOMIC_RELEASE);

        refill_fill_ring(q);

        // Periodic stats
        clock_gettime(CLOCK_MONOTONIC, &ts_now);
        uint64_t elapsed_ms = (ts_now.tv_sec - ts_start.tv_sec) * 1000 +
                              (ts_now.tv_nsec - ts_start.tv_nsec) / 1000000;
        if (elapsed_ms - last_print >= 5000) {
            uint64_t cap  = atomic_load(&q->ctrl->packets_captured);
            uint64_t drop = atomic_load(&q->ctrl->packets_dropped);
            uint64_t recy = atomic_load(&q->ctrl->frames_recycled);
            uint32_t depth = atomic_load(&q->ctrl->queue_head) -
                             atomic_load(&q->ctrl->queue_tail);
            printf("[Q%d] cap=%" PRIu64 " drop=%" PRIu64
                   " recy=%" PRIu64 " depth=%u\n",
                   q->queue_id, cap, drop, recy, depth);
            last_print = elapsed_ms;
        }
    }

    printf("[Q%d] RX thread exited\n", q->queue_id);
    return NULL;
}

// ── Cleanup ───────────────────────────────────────────────────────────────

static void cleanup(void)
{
    printf("Cleaning up...\n");

    // Stop all queues
    for (int i = 0; i < num_queues; i++) {
        if (queues[i].ctrl)
            atomic_store(&queues[i].ctrl->running, 0);
    }

    // Wait for RX threads
    for (int i = 0; i < num_queues; i++) {
        if (queues[i].thread_started)
            pthread_join(queues[i].rx_thread, NULL);
    }

    // Network cleanup
    cleanup_flow_steering();
    cleanup_rss();
    if (ifindex > 0 && xdp_flags)
        bpf_xdp_detach(ifindex, xdp_flags, NULL);

    // Per-queue cleanup
    for (int i = 0; i < num_queues; i++) {
        struct queue_ctx *q = &queues[i];
        if (q->xsk_fd >= 0) close(q->xsk_fd);
        if (q->umem_area && q->umem_area != MAP_FAILED)
            munmap(q->umem_area, UMEM_SIZE);
        if (q->umem_fd >= 0) close(q->umem_fd);
        if (q->ctrl && q->ctrl != MAP_FAILED)
            munmap(q->ctrl, CONTROL_SHM_SIZE);
        if (q->ctrl_shm_fd >= 0) {
            close(q->ctrl_shm_fd);
            shm_unlink(q->ctrl_shm_name);
        }
    }

    if (bpf_obj) bpf_object__close(bpf_obj);
    if (unix_sock >= 0) close(unix_sock);

    printf("Cleanup complete\n");
}

// ── Main ──────────────────────────────────────────────────────────────────

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);

    if (argc < 5) {
        fprintf(stderr,
            "Usage: %s <iface> <unix_path> <port> <server|client> "
            "[num_queues] [cpu]\n"
            "\n  num_queues: number of RX queues (default 1)\n"
            "  cpu:        starting CPU for pinning RX threads\n",
            argv[0]);
        return 1;
    }

    strncpy(ifname, argv[1], IF_NAMESIZE - 1);
    const char *unix_path = argv[2];
    filter_port = (uint16_t)atoi(argv[3]);
    server_mode = strcmp(argv[4], "server") == 0 ? 1 : 0;
    if (argc >= 6) num_queues = atoi(argv[5]);
    if (argc >= 7) target_cpu = atoi(argv[6]);

    if (num_queues < 1) num_queues = 1;
    if (num_queues > MAX_QUEUES) num_queues = MAX_QUEUES;

    ifindex = (int)if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "Interface '%s' not found\n", ifname);
        return 1;
    }

    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rl);

    signal(SIGINT,  handle_signal);
    signal(SIGTERM, handle_signal);
    atexit(cleanup);

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  AF_XDP Multi-Queue Kernel-Bypass Loader            ║\n");
    printf("╠══════════════════════════════════════════════════════╣\n");
    printf("║  Interface : %-38s ║\n", ifname);
    printf("║  Port      : %-38u ║\n", filter_port);
    printf("║  Mode      : %-38s ║\n",
           server_mode ? "server (dst port)" : "client (src port)");
    printf("║  Queues    : %-38d ║\n", num_queues);
    printf("║  Frames    : %-38u ║\n", NUM_FRAMES);
    printf("║  Frame size: %-38u ║\n", FRAME_SIZE);
    printf("║  Transport : UDP → AF_XDP (XDP_REDIRECT)            ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    // Initialize queue contexts
    for (int i = 0; i < MAX_QUEUES; i++) {
        queues[i].queue_id  = i;
        queues[i].xsk_fd    = -1;
        queues[i].umem_fd   = -1;
        queues[i].umem_area = NULL;
        queues[i].ctrl_shm_fd = -1;
        queues[i].ctrl      = NULL;
        queues[i].recycle_tail   = 0;
        queues[i].thread_started = 0;
    }

    // Step 1: Setup UMEM for each queue
    for (int i = 0; i < num_queues; i++) {
        if (setup_umem_for_queue(&queues[i]) < 0) return 1;
    }

    // Step 2: Load BPF program
    char obj_path[512];
    {
        char self_path[512];
        ssize_t n = readlink("/proc/self/exe", self_path, sizeof(self_path)-1);
        if (n > 0) {
            self_path[n] = '\0';
            snprintf(obj_path, sizeof(obj_path), "%s/xdp_filter_kern.o",
                     dirname(self_path));
        } else {
            snprintf(obj_path, sizeof(obj_path), "./xdp_filter_kern.o");
        }
    }
    printf("Loading BPF: %s\n", obj_path);
    if (load_bpf_program(obj_path) < 0) return 1;

    // Step 3: Attach XDP to interface
    if (attach_xdp() < 0) return 1;

    // Step 4: Traffic distribution
    if (num_queues == 1) {
        // Single queue: use flow steering (backward-compatible)
        setup_flow_steering();
    } else {
        // Multi-queue: ensure NIC has enough channels, then setup RSS
        ensure_nic_queues();
        setup_rss();
    }

    // Step 5: Create AF_XDP sockets + register in XSKMAP
    for (int i = 0; i < num_queues; i++) {
        if (setup_af_xdp_for_queue(&queues[i]) < 0) return 1;
        if (register_xsk_in_map(&queues[i]) < 0) return 1;
    }

    // Step 6: Control SHM for each queue
    for (int i = 0; i < num_queues; i++) {
        if (setup_shared_control_for_queue(&queues[i]) < 0) return 1;
    }

    // Step 7: Unix socket for Python readers
    if (setup_unix_socket(unix_path) < 0) return 1;

    // Step 8: Start RX threads
    int ncpus = sysconf(_SC_NPROCESSORS_ONLN);
    for (int i = 0; i < num_queues; i++) {
        if (pthread_create(&queues[i].rx_thread, NULL,
                           rx_thread_fn, &queues[i]) != 0) {
            perror("pthread_create"); return 1;
        }
        queues[i].thread_started = 1;

        // Pin each RX thread to a separate CPU
        int cpu;
        if (target_cpu >= 0) {
            cpu = target_cpu + i;
        } else {
            cpu = ncpus - 1 - i;
            if (cpu < 0) cpu = i;
        }
        pin_thread_to_cpu(queues[i].rx_thread, cpu % ncpus);
        printf("[Q%d] RX thread pinned to CPU %d\n", i, cpu % ncpus);
    }

    // Step 9: Accept Python reader connections
    printf("Accepting Python readers (%d queues available)...\n", num_queues);

    while (!stop_requested) {
        struct pollfd pfd = { .fd = unix_sock, .events = POLLIN };
        int ret = poll(&pfd, 1, 1000);
        if (ret <= 0) continue;

        int cfd = accept(unix_sock, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }

        // Handle in a new thread to avoid blocking the accept loop
        int *cfd_ptr = malloc(sizeof(int));
        if (!cfd_ptr) { close(cfd); continue; }
        *cfd_ptr = cfd;

        pthread_t t;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&t, &attr, handle_python_connection, cfd_ptr);
        pthread_attr_destroy(&attr);
    }

    printf("Shutting down...\n");
    return 0;
}
