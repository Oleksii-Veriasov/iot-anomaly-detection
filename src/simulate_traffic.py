# src/simulate_traffic.py
import random
import time
import numpy as np
from datetime import datetime

class TrafficSimulator:
    """
    Симулятор IoT трафіку для тестування без прав root
    """
    
    def __init__(self, callback=None, detector=None):
        self.callback = callback
        self.detector = detector
        self.running = False
        
        # Шаблони для різних типів атак (реалістичні значення)
        self.attack_patterns = {
            'DDoS Attack': {'x1': (800, 2000), 'x2': (100000, 500000), 'x3': (0.001, 0.01), 'x4': (20, 50), 'x5': (0.5, 1.5)},
            'UDP Flood': {'x1': (600, 1500), 'x2': (80000, 300000), 'x3': (0.0005, 0.008), 'x4': (15, 40), 'x5': (0.3, 1.0)},
            'SYN Flood': {'x1': (500, 1200), 'x2': (50000, 200000), 'x3': (0.0008, 0.005), 'x4': (10, 30), 'x5': (0.2, 0.8)},
            'HTTP Attack': {'x1': (300, 800), 'x2': (30000, 100000), 'x3': (0.005, 0.02), 'x4': (5, 15), 'x5': (1.0, 3.0)},
            'Port Scanning': {'x1': (100, 400), 'x2': (5000, 30000), 'x3': (0.01, 0.05), 'x4': (30, 100), 'x5': (2.0, 5.0)},
            'Data Exfiltration': {'x1': (200, 600), 'x2': (50000, 200000), 'x3': (0.05, 0.2), 'x4': (3, 8), 'x5': (3.0, 10.0)},
            'Flood Attack': {'x1': (700, 1800), 'x2': (90000, 400000), 'x3': (0.0003, 0.007), 'x4': (12, 35), 'x5': (0.4, 1.2)},
        }
        
        # Шаблон для нормального трафіку
        self.normal_pattern = {'x1': (2, 15), 'x2': (50, 800), 'x3': (0.5, 2.0), 'x4': (1, 3), 'x5': (1, 4)}
    
    def _generate_features(self, pattern):
        """Генерує ознаки за шаблоном"""
        return np.array([
            random.uniform(*pattern['x1']),
            random.uniform(*pattern['x2']),
            random.uniform(*pattern['x3']),
            random.uniform(*pattern['x4']),
            random.uniform(*pattern['x5']),
        ], dtype=np.float32)
    
    def start(self):
        """Запускає симуляцію трафіку"""
        self.running = True
        print("=" * 60)
        print("🔍 Starting TRAFFIC SIMULATION mode")
        print("=" * 60)
        print("   Generating realistic IoT traffic with attacks\n")
        
        attack_count = 0
        normal_count = 0
        
        while self.running:
            # 30% атак, 70% нормального трафіку
            if random.random() < 0.3:
                # Генерація атаки - вибираємо випадковий тип
                attack_type = random.choice(list(self.attack_patterns.keys()))
                features = self._generate_features(self.attack_patterns[attack_type])
                is_attack = 1
                attack_count += 1
            else:
                # Нормальний трафік
                attack_type = "NORMAL"
                features = self._generate_features(self.normal_pattern)
                is_attack = 0
                normal_count += 1
            
            # Використовуємо детектор для отримання реального confidence та stage
            confidence = 0.5
            stage = "simulated"
            latency = random.uniform(2, 6)
            detected_attack = is_attack
            
            if self.detector:
                detected_attack, confidence, stage, latency = self.detector.detect(features)
                # Якщо детектор виявив атаку, але ми згенерували нормальний трафік
                if detected_attack == 1 and is_attack == 0:
                    attack_type = "Suspicious Activity"
                # Якщо детектор не виявив атаку, але ми згенерували атаку
                elif detected_attack == 0 and is_attack == 1:
                    attack_type = "Missed Attack"
                else:
                    attack_type = attack_type if is_attack == 1 else "NORMAL"
            
            alert = {
                'timestamp': datetime.now().isoformat(),
                'attack_type': attack_type,
                'confidence': round(confidence, 2),
                'features': features.tolist(),
                'stage': stage,
                'latency_ms': round(latency, 2),
                'src_ip': f"192.168.1.{random.randint(1, 254)}",
                'dst_ip': f"10.0.0.{random.randint(1, 254)}"
            }
            
            if self.callback:
                self.callback(alert)
            
            total = normal_count + attack_count
            if total % 20 == 0 and total > 0:
                print(f"\r📊 Simulated: {normal_count} normal, {attack_count} attacks ({attack_count/total*100:.1f}%) | Total: {total}", end="")
            
            time.sleep(random.uniform(0.05, 0.15))
        
        print(f"\n\n✅ Simulation stopped. Total: {normal_count} normal, {attack_count} attacks")
    
    def stop(self):
        """Зупиняє симуляцію"""
        self.running = False