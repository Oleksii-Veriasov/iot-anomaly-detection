# src/realtime_sniffer.py
from scapy.all import sniff, IP, TCP, UDP, ICMP
import threading
import time
import sqlite3
import json
import os
from datetime import datetime
from feature_extractor import FeatureExtractor
from hybrid_detector import HybridDetector

class RealtimeSniffer:
    """Real-time sniffer з гібридним детектором"""
    
    def __init__(self, interface=None, callback=None):
        self.interface = interface
        self.callback = callback
        self.sniffing = False
        self.extractor = FeatureExtractor(window_size=10)
        self.detector = HybridDetector()
        self.stop_flag = False
        
        # ВИПРАВЛЕНО: єдиний шлях до БД (відносно кореня проекту)
        self.db_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'alerts.db')
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self.init_database()
    
    def init_database(self):
        """Ініціалізує базу даних"""
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        cursor = self.conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                attack_type TEXT,
                confidence REAL,
                features TEXT,
                stage TEXT,
                latency_ms REAL,
                src_ip TEXT,
                dst_ip TEXT,
                is_viewed INTEGER DEFAULT 0
            )
        ''')
        
        self.conn.commit()
        print(f"✅ Database initialized: {self.db_path}")
    
    def packet_handler(self, packet):
        """Обробка одного пакету з фільтрацією"""
        if IP not in packet:
            return
        
        # ========== ДОДАТИ ФІЛЬТРАЦІЮ ПОРТІВ ==========
        dst_port = None
        if TCP in packet:
            dst_port = packet[TCP].dport
        elif UDP in packet:
            dst_port = packet[UDP].dport
        
        # Ігноруємо стандартні веб-порти (вони часто мають багато з'єднань)
        if dst_port in [80, 443, 8080, 8443]:
            # Додаткове логування для відладки
            # print(f"⏭️ Ignoring web port traffic: {packet[IP].src} → {packet[IP].dst}:{dst_port}")
            return
        
        # Виділяємо ознаки
        features = self.extractor.process_packet(packet)
        
        if features is not None:
            # Отримуємо IP адреси для перевірки білого списку
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            # Детекція з передачею IP
            is_attack, confidence, stage, latency = self.detector.detect(features, src_ip, dst_ip)
            
            # Якщо це довірений IP - не створюємо сповіщення
            if stage == 'trusted_ip':
                print(f"🔒 Trusted IP: {src_ip} → {dst_ip} (ignored)")
                return
            
            if is_attack == 1:
                alert = {
                    'timestamp': datetime.now().isoformat(),
                    'attack_type': self._get_attack_type(features, confidence, stage),
                    'confidence': confidence,
                    'features': features.tolist(),
                    'stage': stage,
                    'latency_ms': round(latency, 2),
                    'src_ip': src_ip,
                    'dst_ip': dst_ip
                }
                
                self.save_alert(alert)
                
                if self.callback:
                    self.callback(alert)
                
                print(f"🚨 [{stage.upper()}] {alert['attack_type']} | "
                    f"conf={confidence:.2f} | {latency:.1f}ms | "
                    f"{src_ip} → {dst_ip}")

    
    def _get_attack_type(self, features, confidence, stage):
        """Визначає тип атаки"""
        x1, x2, x3, x4, x5 = features
        
        if stage == 'if_anomaly':
            if x1 > 5:  # log scale: x1>5 означає >148 пакетів
                return "DDoS Attack"
            elif x4 > 10:
                return "Port Scanning"
            return "Suspicious Traffic"
        
        elif stage == 'ae_anomaly':
            if confidence > 0.9:
                return "Zero-day Attack"
            return "Anomaly Detected"
        
        else:  # rf_anomaly
            if confidence > 0.98:
                return "Critical Attack"
            elif x1 > 4 and x2 > 5:
                return "Flood Attack"
            return "Malicious Activity"
    
    def save_alert(self, alert):
        """Зберігає сповіщення в БД"""
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
                INSERT INTO alerts (timestamp, attack_type, confidence, features, stage, latency_ms, src_ip, dst_ip, is_viewed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert['timestamp'],
                alert['attack_type'],
                alert['confidence'],
                json.dumps(alert['features']),
                alert['stage'],
                alert['latency_ms'],
                alert['src_ip'],
                alert['dst_ip'],
                0
            ))
            self.conn.commit()
        except Exception as e:
            print(f"Error saving alert: {e}")
    
    def start_sniffing(self):
        """Запуск захоплення трафіку"""
        self.sniffing = True
        print("=" * 60)
        print("🔍 Starting Real-Time Packet Capture")
        print("=" * 60)
        print(f"   Interface: {self.interface or 'default'}")
        print("   Press Ctrl+C to stop\n")
        
        try:
            sniff(
                iface=self.interface,
                prn=self.packet_handler,
                store=False,
                stop_filter=lambda x: not self.sniffing
            )
        except PermissionError:
            print("❌ Permission denied! Run with sudo:")
            print("   sudo .venv/bin/python web/realtime_web.py")
        except Exception as e:
            print(f"Error in sniffing: {e}")
    
    def stop_sniffing(self):
        """Зупинка захоплення"""
        self.sniffing = False
        print("\n🛑 Packet capture stopped")
        if hasattr(self, 'conn') and self.conn:
            self.conn.close()
        stats = self.detector.get_performance_stats()
        print(f"\n📊 Performance: {stats}")
    
    def get_alerts(self, limit=100):
        """Отримує сповіщення з БД"""
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            
            alerts = []
            for row in rows:
                alerts.append({
                    'id': row[0],
                    'timestamp': row[1],
                    'attack_type': row[2],
                    'confidence': row[3],
                    'features': json.loads(row[4]),
                    'stage': row[5],
                    'latency_ms': row[6],
                    'src_ip': row[7],
                    'dst_ip': row[8],
                    'is_viewed': row[9]
                })
            return alerts
        except Exception as e:
            print(f"Error getting alerts: {e}")
            return []