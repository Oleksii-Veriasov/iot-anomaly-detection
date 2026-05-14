# src/run_system.py
import sys
import os
import time
import threading
import argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from realtime_sniffer import RealtimeSniffer
from logger import get_logger

logger = get_logger()

def on_alert(alert):
    """Callback для нових сповіщень"""
    if alert['attack_type'] == "NORMAL":
        logger.log_normal(alert)
        print(f"✅ [NORMAL] conf: {alert['confidence']:.2f} | latency: {alert['latency_ms']:.1f}ms")
    else:
        logger.log_alert(alert)
        print(f"\n🚨 [ALERT] {alert['attack_type']} | conf: {alert['confidence']:.2f} | "
              f"latency: {alert['latency_ms']:.1f}ms | {alert['src_ip']} → {alert['dst_ip']}")

def run_realtime(interface):
    from realtime_sniffer import RealtimeSniffer
    
    logger.log_info(f"Starting real-time capture on interface: {interface}")
    
    sniffer = RealtimeSniffer(interface=interface, callback=on_alert)
    sniff_thread = threading.Thread(target=sniffer.start_sniffing, daemon=True)
    sniff_thread.start()
    
    try:
        while True:
            time.sleep(30)
            stats = sniffer.detector.get_performance_stats()
            if stats['total'] > 0:
                logger.log_performance(stats)
                print(f"\n📊 Stats: IF={stats['if_percent']}%, AE={stats['ae_percent']}%, RF={stats['rf_percent']}% | "
                      f"Latency: {stats['avg_latency_ms']}ms | Total: {stats['total']}")
    except KeyboardInterrupt:
        logger.log_shutdown()
        sniffer.stop_sniffing()
        
def run_simulation():
    from simulate_traffic import TrafficSimulator
    from hybrid_detector import HybridDetector
    
    logger.log_info("Starting simulation mode")
    
    detector = HybridDetector(models_path='models')
    simulator = TrafficSimulator(callback=on_alert, detector=detector)
    
    try:
        simulator.start()
    except KeyboardInterrupt:
        logger.log_shutdown()
        simulator.stop()

def main():
    parser = argparse.ArgumentParser(description='IoT Anomaly Detection System')
    parser.add_argument('--mode', type=str, choices=['realtime', 'simulate'], 
                        default='simulate', help='Mode: realtime (needs root) or simulate')
    parser.add_argument('--interface', type=str, default='wlp4s0', 
                        help='Network interface for realtime mode (default: wlp4s0)')
    args = parser.parse_args()
    
    print("=" * 60)
    print("🚀 HYBRID ANOMALY DETECTION SYSTEM")
    print("   Isolation Forest + Random Forest")
    print("=" * 60)
    print()
    
    if args.mode == 'realtime':
        print("⚠️  Real-time mode requires root privileges!")
        print(f"   Interface: {args.interface}")
        print("   Run: sudo python run_system.py --mode realtime\n")
        run_realtime(args.interface)
    else:
        print("🔬 Running in SIMULATION mode (no root needed)")
        print("   Use --mode realtime for live capture\n")
        run_simulation()

if __name__ == "__main__":
    main()