# web/app.py (повна версія з автоматичним моніторингом)
import sys
import os
import threading
import time
import sqlite3
import json
from datetime import datetime
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../src'))

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from hybrid_detector import HybridDetector
from simulate_traffic import TrafficSimulator
from realtime_sniffer import RealtimeSniffer
from logger import get_logger

# Імпортуємо конфігурацію
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from config import TRUSTED_DESTINATIONS, TRUSTED_SOURCES, TRUSTED_RANGES

logger = get_logger()
logger.log_startup()

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Глобальні змінні
simulator = None
sniffer = None
detector = None
current_mode = None
monitor_thread = None
monitor_running = False

# ====================================================
# АВТОМАТИЧНИЙ МОНІТОРИНГ НОВИХ IP
# ====================================================

class IPMonitor:
    """Автоматичний моніторинг нових IP для додавання в білий список"""
    
    def __init__(self, db_path='database/alerts.db', check_interval=300):
        self.db_path = os.path.join(os.path.dirname(__file__), '..', db_path)
        self.check_interval = check_interval  # 5 хвилин за замовчуванням
        self.running = False
        self.known_ips = set()
        self.load_known_ips()
    
    def load_known_ips(self):
        """Завантажує вже відомі IP з конфігу"""
        self.known_ips = set(TRUSTED_DESTINATIONS)
        # Додаємо діапазони як префікси
        for cidr in TRUSTED_RANGES:
            if '/' in cidr:
                prefix = cidr.split('/')[0]
                self.known_ips.add(prefix)
    
    def is_ip_trusted(self, ip):
        """Перевіряє чи IP вже в білому списку"""
        if ip in self.known_ips:
            return True
        # Перевірка за префіксом
        for trusted in self.known_ips:
            if '.' in trusted and '/' not in trusted:
                prefix = '.'.join(trusted.split('.')[:2])
                if ip.startswith(prefix):
                    return True
        return False
    
    def get_new_ips(self):
        """Отримує нові IP з БД за останній час"""
        if not os.path.exists(self.db_path):
            return []
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Отримуємо IP за останню годину
        cursor.execute("""
            SELECT src_ip, COUNT(*) as cnt 
            FROM alerts 
            WHERE datetime(timestamp) > datetime('now', '-1 hour')
            GROUP BY src_ip
            ORDER BY cnt DESC
            LIMIT 20
        """)
        
        rows = cursor.fetchall()
        conn.close()
        
        new_ips = []
        for ip, count in rows:
            if ip and not self.is_ip_trusted(ip):
                new_ips.append({'ip': ip, 'count': count})
        
        return new_ips
    
    def auto_add_to_config(self, new_ips):
        """Автоматично додає нові IP в config.py"""
        if not new_ips:
            return False
        
        config_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config.py')
        
        if not os.path.exists(config_path):
            logger.log_error("config.py not found")
            return False
        
        with open(config_path, 'r') as f:
            content = f.read()
        
        added = []
        for item in new_ips:
            ip = item['ip']
            count = item['count']
            if ip not in content:
                # Шукаємо секцію LEGITIMATE_IPS
                if 'LEGITIMATE_IPS = [' in content:
                    insert_line = f"    '{ip}',     # Auto-added ({count} alerts in last hour)\n"
                    
                    # Знаходимо місце вставки
                    lines = content.split('\n')
                    new_lines = []
                    inserted = False
                    
                    for line in lines:
                        new_lines.append(line)
                        if 'LEGITIMATE_IPS = [' in line and not inserted:
                            new_lines.append(insert_line.rstrip())
                            inserted = True
                    
                    content = '\n'.join(new_lines)
                    added.append(ip)
                    logger.log_info(f"Auto-added to trusted list: {ip} ({count} alerts)")
        
        if added:
            with open(config_path, 'w') as f:
                f.write(content)
            
            # Оновлюємо known_ips
            self.known_ips.update(added)
            
            # Відправляємо повідомлення через WebSocket
            socketio.emit('config_updated', {'new_ips': added}, namespace='/')
        
        return len(added) > 0
    
    def run(self):
        """Запуск моніторингу в циклі"""
        self.running = True
        logger.log_info(f"IP Monitor started (check every {self.check_interval}s)")
        
        while self.running:
            try:
                time.sleep(self.check_interval)
                
                if current_mode == 'realtime':  # Тільки в реальному режимі
                    new_ips = self.get_new_ips()
                    
                    if new_ips:
                        logger.log_info(f"Found {len(new_ips)} new IPs, auto-adding to trusted list...")
                        self.auto_add_to_config(new_ips)
                        
                        # Відправляємо сповіщення в веб
                        socketio.emit('new_ips_found', {'ips': new_ips}, namespace='/')
            
            except Exception as e:
                logger.log_error(f"Monitor error: {e}")
    
    def stop(self):
        self.running = False

def start_monitor():
    """Запускає фоновий моніторинг"""
    global monitor_thread, monitor_running
    
    if monitor_running:
        return
    
    monitor = IPMonitor()
    monitor_thread = threading.Thread(target=monitor.run, daemon=True)
    monitor_thread.start()
    monitor_running = True
    logger.log_info("Background IP monitor started")

# ====================================================
# БАЗА ДАНИХ
# ====================================================

def get_db_connection():
    db_path = os.path.join(os.path.dirname(__file__), '../database/alerts.db')
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    return sqlite3.connect(db_path)

def init_database():
    conn = get_db_connection()
    cursor = conn.cursor()
    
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
    
    conn.commit()
    conn.close()
    logger.log_info("Database initialized")

def save_alert(alert):
    conn = get_db_connection()
    cursor = conn.cursor()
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
    alert_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return alert_id

def get_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM alerts WHERE is_viewed=0")
    unviewed_alerts = cursor.fetchone()[0]
    
    cursor.execute("SELECT AVG(confidence) FROM alerts")
    avg_confidence = cursor.fetchone()[0] or 0
    
    cursor.execute("""
        SELECT COUNT(*) FROM alerts 
        WHERE datetime(timestamp) > datetime('now', '-1 hour')
    """)
    last_hour = cursor.fetchone()[0]
    
    cursor.execute("""
        SELECT attack_type, COUNT(*) FROM alerts 
        GROUP BY attack_type 
        ORDER BY COUNT(*) DESC LIMIT 5
    """)
    top_attacks = cursor.fetchall()
    
    conn.close()
    
    return {
        'total_alerts': total_alerts,
        'unviewed_alerts': unviewed_alerts,
        'avg_confidence': round(avg_confidence, 3),
        'last_hour': last_hour,
        'top_attacks': [{'type': a[0], 'count': a[1]} for a in top_attacks]
    }

# ====================================================
# CALLBACK ДЛЯ СПОВІЩЕНЬ
# ====================================================

def alert_callback(alert):
    logger.log_alert(alert)
    print(f"📥 Alert: {alert['attack_type']} | conf={alert['confidence']:.2f}")
    
    alert_id = save_alert(alert)
    alert['id'] = alert_id
    
    socketio.emit('new_alert', alert, namespace='/')
    socketio.emit('stats_update', get_stats(), namespace='/')

# ====================================================
# API МАРШРУТИ
# ====================================================

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/alerts')
def get_alerts():
    limit = request.args.get('limit', 100, type=int)
    
    conn = get_db_connection()
    cursor = conn.cursor()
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
    
    conn.close()
    return jsonify(alerts)

@app.route('/api/mark_viewed/<int:alert_id>', methods=['POST'])
def mark_viewed(alert_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE alerts SET is_viewed=1 WHERE id=?", (alert_id,))
    conn.commit()
    conn.close()
    
    socketio.emit('stats_update', get_stats(), namespace='/')
    return jsonify({'success': True})

@app.route('/api/stats')
def stats():
    return jsonify(get_stats())

@app.route('/api/start_simulation', methods=['POST'])
def start_simulation():
    global simulator, current_mode, detector
    
    stop_current()
    
    try:
        logger.log_info("Starting SIMULATION mode...")
        
        detector = HybridDetector(models_path='models')
        simulator = TrafficSimulator(callback=alert_callback, detector=detector)
        simulator_thread = threading.Thread(target=simulator.start, daemon=True)
        simulator_thread.start()
        
        current_mode = 'simulation'
        return jsonify({'status': 'started', 'message': 'Simulation started', 'mode': 'simulation'})
    except Exception as e:
        logger.log_error("Failed to start simulation", str(e))
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/api/start_realtime', methods=['POST'])
def start_realtime():
    global sniffer, current_mode, detector, monitor_running
    
    stop_current()
    
    try:
        logger.log_info("Starting REAL-TIME mode...")
        
        interface = request.json.get('interface', 'wlp4s0') if request.json else 'wlp4s0'
        
        detector = HybridDetector(models_path='models')
        sniffer = RealtimeSniffer(interface=interface, callback=alert_callback)
        sniffer_thread = threading.Thread(target=sniffer.start_sniffing, daemon=True)
        sniffer_thread.start()
        
        # ЗАПУСКАЄМО АВТОМАТИЧНИЙ МОНІТОР
        if not monitor_running:
            start_monitor()
        
        current_mode = 'realtime'
        return jsonify({'status': 'started', 'message': f'Real-time started on {interface}', 'mode': 'realtime'})
    except Exception as e:
        logger.log_error("Failed to start real-time", str(e))
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/api/stop', methods=['POST'])
def stop_current():
    global simulator, sniffer, current_mode
    
    if simulator:
        simulator.stop()
        simulator = None
    
    if sniffer:
        sniffer.stop_sniffing()
        sniffer = None
    
    current_mode = None
    return jsonify({'status': 'stopped', 'message': 'Stopped'})

@app.route('/api/clear', methods=['POST'])
def clear_alerts():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()
    
    logger.log_info("All alerts cleared")
    socketio.emit('stats_update', get_stats(), namespace='/')
    return jsonify({'success': True})

@app.route('/api/interfaces', methods=['GET'])
def get_interfaces():
    import netifaces
    interfaces = []
    for iface in netifaces.interfaces():
        addrs = netifaces.ifaddresses(iface)
        if netifaces.AF_INET in addrs:
            ip = addrs[netifaces.AF_INET][0]['addr']
            if ip != '127.0.0.1':
                interfaces.append({'name': iface, 'ip': ip})
    return jsonify(interfaces)

@socketio.on('connect')
def handle_connect():
    logger.log_info("WebSocket client connected")
    emit('connected', {'data': 'Connected to server'})
    emit('stats_update', get_stats())

@socketio.on('disconnect')
def handle_disconnect():
    logger.log_info("WebSocket client disconnected")

if __name__ == '__main__':
    init_database()
    
    print("=" * 60)
    print("🌐 IoT Anomaly Detection System")
    print("=" * 60)
    print("\n   URL: http://localhost:5000")
    print("   Press Ctrl+C to stop\n")
    print("   Features:")
    print("     - Real-time detection")
    print("     - Auto-learning (adds new IPs to trusted list)")
    print("     - WebSocket updates\n")
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=True, use_reloader=False)