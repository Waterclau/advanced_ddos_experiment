#!/bin/bash
# ============================================================================
# OCTOSKETCH DPDK INTEGRATION SETUP
# ============================================================================

set -e

OCTOSKETCH_DIR="/local/octosketch"
DPDK_DIR="/local/dpdk"

echo "=========================================="
echo "OctoSketch DPDK Integration Setup"
echo "=========================================="

# ============================================================================
# STEP 1: Clone/Update OctoSketch
# ============================================================================
if [ ! -d "$OCTOSKETCH_DIR" ]; then
    echo "[1/5] Cloning OctoSketch..."
    cd /local
    git clone https://github.com/Froot-NetSys/OctoSketch.git octosketch
else
    echo "[1/5] OctoSketch already cloned"
fi

cd $OCTOSKETCH_DIR

# ============================================================================
# STEP 2: Create Enhanced DPDK-ML Detector
# ============================================================================
echo "[2/5] Creating enhanced DPDK-ML detector..."

mkdir -p /local/octosketch/dpdk_ml_detector

cat > /local/octosketch/dpdk_ml_detector/octosketch_dpdk_ml.c << 'CCODE'
/*
 * ============================================================================
 * OctoSketch DPDK ML-Enhanced DDoS Detector
 * 
 * Features:
 * - DPDK packet capture (10M+ pps)
 * - Count-Min Sketch + OctoSketch hybrid
 * - ML feature extraction for XGBoost/LSTM
 * - Real-time detection with < 100ms latency
 * - Multi-threaded processing
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <math.h>
#include <pthread.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>

// ============================================================================
// CONFIGURATION
// ============================================================================
#define RX_RING_SIZE 4096
#define TX_RING_SIZE 512
#define NUM_MBUFS 8191
#define MBUF_CACHE_SIZE 250
#define BURST_SIZE 64
#define WINDOW_SIZE_MS 100  // 100ms windows for ultra-low latency

// OctoSketch parameters (8 sub-sketches for different attack types)
#define OCTOSKETCH_DEPTH 4
#define OCTOSKETCH_WIDTH 8192
#define NUM_OCTOSKETCH 8

// ML Feature vector size
#define ML_FEATURE_COUNT 50

// ============================================================================
// DATA STRUCTURES
// ============================================================================

// Per-flow sketch
typedef struct {
    uint64_t counters[OCTOSKETCH_DEPTH][OCTOSKETCH_WIDTH];
    uint64_t total_packets;
    uint64_t total_bytes;
} sketch_t;

// OctoSketch - 8 specialized sketches
typedef struct {
    sketch_t sketches[NUM_OCTOSKETCH];
    
    // Per-sketch specialization
    uint64_t tcp_syn_count;
    uint64_t tcp_ack_count;
    uint64_t tcp_rst_count;
    uint64_t udp_count;
    uint64_t icmp_count;
    uint64_t http_count;
    uint64_t dns_count;
    
    // Timing info
    uint64_t window_start_tsc;
    uint64_t window_packets;
} octosketch_t;

// ML Feature vector for classification
typedef struct {
    float features[ML_FEATURE_COUNT];
    time_t timestamp;
    int anomaly_flag;
} ml_features_t;

// Global stats
typedef struct {
    uint64_t total_rx;
    uint64_t total_dropped;
    uint64_t total_anomalies;
    double avg_pps;
    double peak_pps;
} global_stats_t;

// ============================================================================
// GLOBAL VARIABLES
// ============================================================================
static volatile int keep_running = 1;
static octosketch_t octosketch = {0};
static octosketch_t prev_octosketch = {0};
static global_stats_t stats = {0};

static pthread_mutex_t sketch_lock = PTHREAD_MUTEX_INITIALIZER;
static FILE *ml_feature_file = NULL;
static FILE *detection_log = NULL;

// ============================================================================
// HASH FUNCTIONS
// ============================================================================
static inline uint32_t hash_func(uint32_t key, uint32_t seed) {
    key ^= seed;
    key = ((key >> 16) ^ key) * 0x45d9f3b;
    key = ((key >> 16) ^ key) * 0x45d9f3b;
    key = (key >> 16) ^ key;
    return key;
}

// ============================================================================
// OCTOSKETCH UPDATE
// ============================================================================
static inline void update_octosketch(octosketch_t *os, 
                                      uint32_t src_ip, 
                                      uint32_t dst_ip,
                                      uint16_t pkt_len,
                                      uint8_t protocol,
                                      uint16_t src_port,
                                      uint16_t dst_port,
                                      uint8_t tcp_flags) {
    // Update all 8 sub-sketches with different hash functions
    for (int oct = 0; oct < NUM_OCTOSKETCH; oct++) {
        sketch_t *sk = &os->sketches[oct];
        
        // Choose hash input based on octosketch index
        uint32_t hash_input;
        switch(oct) {
            case 0: hash_input = src_ip; break;
            case 1: hash_input = dst_ip; break;
            case 2: hash_input = (src_ip ^ dst_ip); break;
            case 3: hash_input = (src_port << 16) | dst_port; break;
            case 4: hash_input = src_ip ^ (protocol << 24); break;
            case 5: hash_input = dst_ip ^ (protocol << 24); break;
            case 6: hash_input = src_ip ^ dst_ip ^ (src_port << 16); break;
            case 7: hash_input = (src_ip & 0xFFFF0000) | (dst_ip & 0x0000FFFF); break;
        }
        
        // Update Count-Min Sketch
        for (int d = 0; d < OCTOSKETCH_DEPTH; d++) {
            uint32_idx = hash_func(hash_input, d * 0x9e3779b9) % OCTOSKETCH_WIDTH;
            sk->counters[d][idx]++;
        }
        
        sk->total_packets++;
        sk->total_bytes += pkt_len;
    }
    
    // Protocol-specific counters
    if (protocol == IPPROTO_TCP) {
        if (tcp_flags & 0x02) os->tcp_syn_count++;
        if (tcp_flags & 0x10) os->tcp_ack_count++;
        if (tcp_flags & 0x04) os->tcp_rst_count++;
        
        // HTTP detection (port 80/443)
        if (dst_port == 80 || dst_port == 443) os->http_count++;
    } else if (protocol == IPPROTO_UDP) {
        os->udp_count++;
        
        // DNS detection (port 53)
        if (dst_port == 53 || src_port == 53) os->dns_count++;
    } else if (protocol == IPPROTO_ICMP) {
        os->icmp_count++;
    }
    
    os->window_packets++;
}

// ============================================================================
// ML FEATURE EXTRACTION
// ============================================================================
static void extract_ml_features(ml_features_t *feat) {
    int idx = 0;
    
    // Time-based features
    uint64_t delta_tsc = octosketch.window_start_tsc - prev_octosketch.window_start_tsc;
    double window_sec = (double)delta_tsc / rte_get_tsc_hz();
    
    // Basic statistics (features 0-9)
    feat->features[idx++] = octosketch.window_packets / window_sec;  // PPS
    feat->features[idx++] = octosketch.sketches[0].total_bytes / window_sec;  // BPS
    feat->features[idx++] = (float)octosketch.tcp_syn_count;
    feat->features[idx++] = (float)octosketch.tcp_ack_count;
    feat->features[idx++] = (float)octosketch.tcp_rst_count;
    feat->features[idx++] = (float)octosketch.udp_count;
    feat->features[idx++] = (float)octosketch.icmp_count;
    feat->features[idx++] = (float)octosketch.http_count;
    feat->features[idx++] = (float)octosketch.dns_count;
    feat->features[idx++] = octosketch.sketches[0].total_bytes / (octosketch.window_packets + 1.0);  // Avg pkt size
    
    // Protocol ratios (features 10-14)
    uint64_t total_tcp = octosketch.tcp_syn_count + octosketch.tcp_ack_count + octosketch.tcp_rst_count;
    feat->features[idx++] = (float)octosketch.tcp_syn_count / (octosketch.tcp_ack_count + 1.0);  // SYN/ACK ratio
    feat->features[idx++] = (float)octosketch.udp_count / (octosketch.window_packets + 1.0);  // UDP ratio
    feat->features[idx++] = (float)total_tcp / (octosketch.window_packets + 1.0);  // TCP ratio
    feat->features[idx++] = (float)octosketch.icmp_count / (octosketch.window_packets + 1.0);  // ICMP ratio
    feat->features[idx++] = (float)octosketch.tcp_rst_count / (total_tcp + 1.0);  // RST ratio
    
    // OctoSketch entropy features (features 15-22)
    for (int oct = 0; oct < NUM_OCTOSKETCH; oct++) {
        double entropy = 0.0;
        sketch_t *sk = &octosketch.sketches[oct];
        
        for (int d = 0; d < OCTOSKETCH_DEPTH; d++) {
            for (int w = 0; w < OCTOSKETCH_WIDTH; w++) {
                if (sk->counters[d][w] > 0) {
                    double prob = (double)sk->counters[d][w] / (sk->total_packets + 1.0);
                    entropy -= prob * log2(prob);
                }
            }
        }
        
        feat->features[idx++] = entropy / (OCTOSKETCH_DEPTH * OCTOSKETCH_WIDTH);  // Normalized entropy
    }
    
    // Heavy hitter detection (features 23-30) - top-K most frequent
    for (int oct = 0; oct < NUM_OCTOSKETCH; oct++) {
        sketch_t *sk = &octosketch.sketches[oct];
        uint64_t max_count = 0;
        
        for (int d = 0; d < OCTOSKETCH_DEPTH; d++) {
            for (int w = 0; w < OCTOSKETCH_WIDTH; w++) {
                if (sk->counters[d][w] > max_count) {
                    max_count = sk->counters[d][w];
                }
            }
        }
        
        feat->features[idx++] = (float)max_count / (sk->total_packets + 1.0);  // Top-1 ratio
    }
    
    // Temporal features (features 31-35) - trends
    feat->features[idx++] = (octosketch.window_packets - prev_octosketch.window_packets) / (prev_octosketch.window_packets + 1.0);  // Packet growth
    feat->features[idx++] = (octosketch.tcp_syn_count - prev_octosketch.tcp_syn_count) / (prev_octosketch.tcp_syn_count + 1.0);  // SYN growth
    feat->features[idx++] = (octosketch.udp_count - prev_octosketch.udp_count) / (prev_octosketch.udp_count + 1.0);  // UDP growth
    feat->features[idx++] = (octosketch.sketches[0].total_bytes - prev_octosketch.sketches[0].total_bytes) / (prev_octosketch.sketches[0].total_bytes + 1.0);  // Byte growth
    feat->features[idx++] = window_sec * 1000.0;  // Window duration in ms
    
    // Advanced statistical features (features 36-49)
    // Coefficient of variation for each octosketch
    for (int oct = 0; oct < NUM_OCTOSKETCH && idx < ML_FEATURE_COUNT; oct++) {
        sketch_t *sk = &octosketch.sketches[oct];
        double mean = (double)sk->total_packets / (OCTOSKETCH_DEPTH * OCTOSKETCH_WIDTH);
        double variance = 0.0;
        
        for (int d = 0; d < OCTOSKETCH_DEPTH; d++) {
            for (int w = 0; w < OCTOSKETCH_WIDTH; w++) {
                double diff = sk->counters[d][w] - mean;
                variance += diff * diff;
            }
        }
        
        double std_dev = sqrt(variance / (OCTOSKETCH_DEPTH * OCTOSKETCH_WIDTH));
        feat->features[idx++] = std_dev / (mean + 1.0);  // Coefficient of variation
    }
    
    // Pad remaining features if any
    while (idx < ML_FEATURE_COUNT) {
        feat->features[idx++] = 0.0;
    }
    
    feat->timestamp = time(NULL);
}

// ============================================================================
// SIMPLE RULE-BASED DETECTION (Fallback if ML not available)
// ============================================================================
static int detect_anomaly_rules(ml_features_t *feat) {
    // Rule 1: SYN Flood
    if (feat->features[10] > 5.0 && feat->features[2] > 10000) {
        return 1;  // SYN flood detected
    }
    
    // Rule 2: UDP Flood
    if (feat->features[11] > 0.8 && feat->features[5] > 20000) {
        return 2;  // UDP flood detected
    }
    
    // Rule 3: Volume attack
    if (feat->features[0] > 500000) {  // PPS > 500k
        return 3;  // Volume attack
    }
    
    // Rule 4: Low entropy (possible scan/flood)
    if (feat->features[15] < 2.0 && feat->features[0] > 50000) {
        return 4;  // Low entropy attack
    }
    
    return 0;  // Normal traffic
}

// ============================================================================
// WINDOW PROCESSING
// ============================================================================
static void process_window(void) {
    ml_features_t features = {0};
    
    // Extract ML features
    extract_ml_features(&features);
    
    // Rule-based detection (can be replaced with ML model)
    int anomaly = detect_anomaly_rules(&features);
    features.anomaly_flag = anomaly;
    
    // Log features for ML training
    if (ml_feature_file) {
        fwrite(&features, sizeof(ml_features_t), 1, ml_feature_file);
        fflush(ml_feature_file);
    }
    
    // Log detection
    if (detection_log) {
        fprintf(detection_log, "%ld,%.2f,%.2f,%d,%s\n",
                features.timestamp,
                features.features[0],  // PPS
                features.features[1],  // BPS
                anomaly,
                anomaly ? "ATTACK" : "NORMAL");
        fflush(detection_log);
    }
    
    // Update stats
    if (anomaly) {
        stats.total_anomalies++;
        printf("[ALERT] Anomaly detected! Type: %d, PPS: %.0f\n", 
               anomaly, features.features[0]);
    }
    
    // Save previous state
    pthread_mutex_lock(&sketch_lock);
    memcpy(&prev_octosketch, &octosketch, sizeof(octosketch_t));
    memset(&octosketch, 0, sizeof(octosketch_t));
    octosketch.window_start_tsc = rte_rdtsc();
    pthread_mutex_unlock(&sketch_lock);
}

// ============================================================================
// PACKET PROCESSING (Main DPDK loop)
// ============================================================================
static int lcore_main(__rte_unused void *arg) {
    uint16_t port = 0;
    struct rte_mbuf *bufs[BURST_SIZE];
    
    printf("Core %u processing packets...\n", rte_lcore_id());
    
    octosketch.window_start_tsc = rte_rdtsc();
    uint64_t last_window_tsc = octosketch.window_start_tsc;
    uint64_t window_tsc_interval = (rte_get_tsc_hz() * WINDOW_SIZE_MS) / 1000;
    
    while (keep_running) {
        // Receive burst of packets
        const uint16_t nb_rx = rte_eth_rx_burst(port, 0, bufs, BURST_SIZE);
        
        if (unlikely(nb_rx == 0))
            continue;
        
        stats.total_rx += nb_rx;
        
        // Process each packet
        for (uint16_t i = 0; i < nb_rx; i++) {
            struct rte_mbuf *m = bufs[i];
            struct rte_ether_hdr *eth_hdr = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
            
            // Only process IP packets
            if (eth_hdr->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
                struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(eth_hdr + 1);
                
                uint32_t src_ip = rte_be_to_cpu_32(ip_hdr->src_addr);
                uint32_t dst_ip = rte_be_to_cpu_32(ip_hdr->dst_addr);
                uint16_t pkt_len = rte_be_to_cpu_16(ip_hdr->total_length);
                uint8_t protocol = ip_hdr->next_proto_id;
                
                uint16_t src_port = 0, dst_port = 0;
                uint8_t tcp_flags = 0;
                
                // Extract L4 info
                if (protocol == IPPROTO_TCP) {
                    struct rte_tcp_hdr *tcp_hdr = (struct rte_tcp_hdr *)((uint8_t *)ip_hdr + (ip_hdr->version_ihl & 0x0F) * 4);
                    src_port = rte_be_to_cpu_16(tcp_hdr->src_port);
                    dst_port = rte_be_to_cpu_16(tcp_hdr->dst_port);
                    tcp_flags = tcp_hdr->tcp_flags;
                } else if (protocol == IPPROTO_UDP) {
                    struct rte_udp_hdr *udp_hdr = (struct rte_udp_hdr *)((uint8_t *)ip_hdr + (ip_hdr->version_ihl & 0x0F) * 4);
                    src_port = rte_be_to_cpu_16(udp_hdr->src_port);
                    dst_port = rte_be_to_cpu_16(udp_hdr->dst_port);
                }
                
                // Update OctoSketch
                pthread_mutex_lock(&sketch_lock);
                update_octosketch(&octosketch, src_ip, dst_ip, pkt_len, protocol, src_port, dst_port, tcp_flags);
                pthread_mutex_unlock(&sketch_lock);
            }
            
            rte_pktmbuf_free(m);
        }
        
        // Check if window expired
        uint64_t now_tsc = rte_rdtsc();
        if (now_tsc - last_window_tsc >= window_tsc_interval) {
            process_window();
            last_window_tsc = now_tsc;
        }
    }
    
    return 0;
}

// ============================================================================
// SIGNAL HANDLER
// ============================================================================
static void signal_handler(int signum) {
    if (signum == SIGINT || signum == SIGTERM) {
        printf("\nSignal %d received, stopping...\n", signum);
        keep_running = 0;
    }
}

// ============================================================================
// MAIN
// ============================================================================
int main(int argc, char *argv[]) {
    int ret;
    uint16_t port = 0;
    
    // Initialize DPDK EAL
    ret = rte_eal_init(argc, argv);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
    
    argc -= ret;
    argv += ret;
    
    // Check port availability
    uint16_t nb_ports = rte_eth_dev_count_avail();
    if (nb_ports < 1)
        rte_exit(EXIT_FAILURE, "No Ethernet ports available\n");
    
    printf("Found %u port(s)\n", nb_ports);
    
    // Port configuration
    struct rte_eth_conf port_conf = {
        .rxmode = {
            .max_lro_pkt_size = RTE_ETHER_MAX_LEN,
        },
    };
    
    // Configure port
    struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS,
        MBUF_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    
    if (mbuf_pool == NULL)
        rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");
    
    ret = rte_eth_dev_configure(port, 1, 0, &port_conf);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "Cannot configure device\n");
    
    // Setup RX queue
    ret = rte_eth_rx_queue_setup(port, 0, RX_RING_SIZE,
            rte_eth_dev_socket_id(port), NULL, mbuf_pool);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "Cannot setup RX queue\n");
    
    // Start device
    ret = rte_eth_dev_start(port);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "Cannot start device\n");
    
    // Enable promiscuous mode
    ret = rte_eth_promiscuous_enable(port);
    if (ret != 0)
        printf("Warning: Cannot enable promiscuous mode\n");
    
    // Open log files
    ml_feature_file = fopen("/local/logs/ml_features.bin", "wb");
    detection_log = fopen("/local/logs/detection_dpdk.log", "w");
    
    if (detection_log) {
        fprintf(detection_log, "timestamp,pps,bps,anomaly_type,status\n");
    }
    
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    printf("\n========================================\n");
    printf("OctoSketch DPDK ML Detector Started\n");
    printf("Window Size: %d ms\n", WINDOW_SIZE_MS);
    printf("OctoSketches: %d x %d x %d\n", NUM_OCTOSKETCH, OCTOSKETCH_DEPTH, OCTOSKETCH_WIDTH);
    printf("Press Ctrl+C to stop\n");
    printf("========================================\n\n");
    
    // Launch processing on lcore
    rte_eal_mp_remote_launch(lcore_main, NULL, CALL_MAIN);
    
    // Wait for lcores
    rte_eal_mp_wait_lcore();
    
    // Cleanup
    if (ml_feature_file) fclose(ml_feature_file);
    if (detection_log) fclose(detection_log);
    
    // Stop port
    ret = rte_eth_dev_stop(port);
    if (ret != 0)
        printf("rte_eth_dev_stop: err=%d, port=%u\n", ret, port);
    
    rte_eth_dev_close(port);
    rte_eal_cleanup();
    
    printf("\nFinal Statistics:\n");
    printf("  Total RX: %lu\n", stats.total_rx);
    printf("  Anomalies: %lu\n", stats.total_anomalies);
    
    return 0;
}
CCODE

echo "✓ OctoSketch DPDK-ML detector created"

# ============================================================================
# STEP 3: Create Makefile
# ============================================================================
echo "[3/5] Creating Makefile..."

cat > /local/octosketch/dpdk_ml_detector/Makefile << 'MAKEFILE'
# SPDX-License-Identifier: BSD-3-Clause
APP = octosketch_dpdk_ml

SRCS-y := octosketch_dpdk_ml.c

PKGCONF ?= pkg-config

PC_FILE := $(shell $(PKGCONF) --path libdpdk 2>/dev/null)
CFLAGS += -O3 -march=native $(shell $(PKGCONF) --cflags libdpdk)
LDFLAGS_SHARED = $(shell $(PKGCONF) --libs libdpdk)
LDFLAGS_STATIC = $(shell $(PKGCONF) --static --libs libdpdk)

CFLAGS += -pthread -lm
LDFLAGS += -pthread -lm

ifeq ($(MAKECMDGOALS),static)
LDFLAGS = $(LDFLAGS_STATIC)
else
LDFLAGS = $(LDFLAGS_SHARED)
endif

build/$(APP): $(SRCS-y) Makefile $(PC_FILE) | build
	$(CC) $(CFLAGS) $(SRCS-y) -o $@ $(LDFLAGS)

build:
	@mkdir -p $@

.PHONY: clean
clean:
	rm -rf build
MAKEFILE

echo "✓ Makefile created"

# ============================================================================
# STEP 4: Compile
# ============================================================================
echo "[4/5] Compiling OctoSketch DPDK detector..."

cd /local/octosketch/dpdk_ml_detector
source /etc/profile.d/dpdk.sh

make clean
make

if [ -f build/octosketch_dpdk_ml ]; then
    echo "✓ Compilation successful!"
    ls -lh build/octosketch_dpdk_ml
else
    echo "✗ Compilation failed"
    exit 1
fi

# ============================================================================
# STEP 5: Create run script
# ============================================================================
echo "[5/5] Creating run script..."

cat > /local/octosketch/dpdk_ml_detector/run_detector.sh << 'RUNSH'
#!/bin/bash
# Run OctoSketch DPDK ML Detector

cd /local/octosketch/dpdk_ml_detector

# Ensure logs directory exists
mkdir -p /local/logs

# Run with DPDK parameters
sudo ./build/octosketch_dpdk_ml \
    -l 0-3 \
    -n 4 \
    --proc-type=primary \
    -- \
    -p 0x1

# After detector stops, show summary
echo ""
echo "Detection Summary:"
if [ -f /local/logs/detection_dpdk.log ]; then
    echo "Total windows: $(wc -l < /local/logs/detection_dpdk.log)"
    echo "Anomalies: $(grep "ATTACK" /local/logs/detection_dpdk.log | wc -l)"
fi
RUNSH

chmod +x /local/octosketch/dpdk_ml_detector/run_detector.sh

echo "✓ Run script created: /local/octosketch/dpdk_ml_detector/run_detector.sh"

echo ""
echo "=========================================="
echo "OctoSketch DPDK Setup Complete!"
echo "=========================================="
echo ""
echo "To run the detector:"
echo "  1. Bind interface to DPDK (if not done):"
echo "     sudo /local/dpdk/usertools/dpdk-devbind.py --bind=uio_pci_generic <PCI_ADDR>"
echo ""
echo "  2. Run detector:"
echo "     cd /local/octosketch/dpdk_ml_detector"
echo "     sudo ./run_detector.sh"
echo ""
echo "Logs will be in /local/logs/"
