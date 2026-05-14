# src/hybrid_detector.py (оновлена версія з config)
import numpy as np
import joblib
import os
import time
from tensorflow.keras.models import load_model

# Імпортуємо конфігурацію
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from config import (
    TRUSTED_DESTINATIONS, TRUSTED_SOURCES, TRUSTED_RANGES,
    AE_THRESHOLD_MULTIPLIER, MIN_CONFIDENCE_FOR_ALERT
)

class HybridDetector:
    def __init__(self, models_path='models'):
        self.models_path = models_path
        self.if_model = None
        self.ae_model = None
        self.rf_model = None
        self.scaler = None
        self.thresholds = None
        self.use_ae = True
        
        # Використовуємо конфігурацію
        self.trusted_destinations = TRUSTED_DESTINATIONS
        self.trusted_sources = TRUSTED_SOURCES
        self.trusted_ranges = TRUSTED_RANGES
        self.ae_threshold_multiplier = AE_THRESHOLD_MULTIPLIER
        
        self.load_models()
        
        self.stats = {
            'if_fast': 0, 'ae_deep': 0, 'rf_total': 0,
            'total_calls': 0, 'total_latency_ms': 0
        }
    
    def load_models(self):
        """Завантажує всі моделі"""
        print("📂 Loading hybrid models...")
        
        self.if_model = joblib.load(os.path.join(self.models_path, 'isolation_forest.pkl'))
        self.rf_model = joblib.load(os.path.join(self.models_path, 'random_forest.pkl'))
        self.scaler = joblib.load(os.path.join(self.models_path, 'scaler.pkl'))
        self.thresholds = joblib.load(os.path.join(self.models_path, 'thresholds.pkl'))
        
        ae_path = os.path.join(self.models_path, 'autoencoder.keras')
        if os.path.exists(ae_path):
            try:
                self.ae_model = load_model(ae_path)
                self.use_ae = True
                print("   ✅ IF + AE + RF models loaded")
            except Exception as e:
                print(f"   ⚠️ AE load failed: {e}")
                self.use_ae = False
        else:
            self.use_ae = False
            print("   ✅ IF + RF models loaded")
    
    def is_ip_in_range(self, ip, cidr):
        """Перевіряє чи IP входить у діапазон CIDR"""
        if '/' not in cidr:
            return ip == cidr
        
        network, mask = cidr.split('/')
        mask = int(mask)
        
        # Спрощена перевірка для IPv4
        if '.' in ip:
            ip_parts = [int(x) for x in ip.split('.')]
            net_parts = [int(x) for x in network.split('.')]
            
            # Обчислюємо маску
            mask_bits = (0xFFFFFFFF << (32 - mask)) & 0xFFFFFFFF
            ip_int = (ip_parts[0] << 24) + (ip_parts[1] << 16) + (ip_parts[2] << 8) + ip_parts[3]
            net_int = (net_parts[0] << 24) + (net_parts[1] << 16) + (net_parts[2] << 8) + net_parts[3]
            
            return (ip_int & mask_bits) == (net_int & mask_bits)
        
        return False
    
    def is_trusted_ip(self, src_ip, dst_ip):
        """Перевіряє чи IP у білому списку"""
        if src_ip is None or dst_ip is None:
            return False
        
        # Перевірка source IP
        for trusted in self.trusted_sources:
            if src_ip == trusted or self.is_ip_in_range(src_ip, trusted):
                return True
        
        # Перевірка destination IP
        for trusted in self.trusted_destinations:
            if dst_ip == trusted or self.is_ip_in_range(dst_ip, trusted):
                return True
        
        # Перевірка діапазонів
        for cidr in self.trusted_ranges:
            if self.is_ip_in_range(src_ip, cidr) or self.is_ip_in_range(dst_ip, cidr):
                return True
        
        return False
    
    def detect(self, features, src_ip=None, dst_ip=None):
        start_time = time.time()
        
        # Перевірка білого списку
        if src_ip and dst_ip and self.is_trusted_ip(src_ip, dst_ip):
            latency = (time.time() - start_time) * 1000
            return (0, 0.05, 'trusted_ip', latency)
        
        if features is None or len(features) != 5:
            return (0, 0.0, 'invalid', 0)
        
        if isinstance(features, list):
            features = np.array(features, dtype=np.float32)
        
        if features.ndim == 1:
            features = features.reshape(1, -1)
        
        features_scaled = self.scaler.transform(features)
        
        # Isolation Forest
        if_score = self.if_model.decision_function(features_scaled)[0]
        
        if if_score < self.thresholds['if_threshold']:
            latency = (time.time() - start_time) * 1000
            self._update_stats('if_fast', latency)
            return (1, 0.95, 'if_anomaly', latency)
        
        if if_score > 0.1:
            latency = (time.time() - start_time) * 1000
            self._update_stats('if_fast', latency)
            return (0, 0.15, 'if_normal', latency)
        
        # Autoencoder
        if self.use_ae and self.ae_model:
            try:
                recon = self.ae_model.predict(features_scaled, verbose=0)
                mse = np.mean(np.square(features_scaled - recon))
                
                threshold = self.thresholds['ae_threshold'] * self.ae_threshold_multiplier
                
                if mse > threshold:
                    confidence = min(0.99, mse / (threshold * 2))
                    latency = (time.time() - start_time) * 1000
                    self._update_stats('ae_deep', latency)
                    return (1, round(confidence, 2), 'ae_anomaly', latency)
                else:
                    latency = (time.time() - start_time) * 1000
                    self._update_stats('ae_deep', latency)
                    return (0, 0.15, 'ae_normal', latency)
            except Exception as e:
                print(f"AE error: {e}")
        
        # Random Forest
        rf_pred = self.rf_model.predict(features_scaled)[0]
        rf_proba = self.rf_model.predict_proba(features_scaled)[0]
        confidence = float(rf_proba[1]) if rf_pred == 1 else float(rf_proba[0])
        
        latency = (time.time() - start_time) * 1000
        self._update_stats('rf_total', latency)
        
        if rf_pred == 1:
            return (1, round(confidence, 2), 'rf_anomaly', latency)
        else:
            return (0, round(1.0 - confidence, 2), 'rf_normal', latency)
    
    def _update_stats(self, key, latency):
        self.stats[key] = self.stats.get(key, 0) + 1
        self.stats['total_calls'] += 1
        self.stats['total_latency_ms'] += latency
    
    def get_performance_stats(self):
        total = self.stats['total_calls']
        if total == 0:
            return {'total': 0, 'if_percent': 0, 'ae_percent': 0, 'rf_percent': 0, 'avg_latency_ms': 0}
        
        return {
            'total': total,
            'if_percent': round(self.stats.get('if_fast', 0) / total * 100, 1),
            'ae_percent': round(self.stats.get('ae_deep', 0) / total * 100, 1),
            'rf_percent': round(self.stats.get('rf_total', 0) / total * 100, 1),
            'avg_latency_ms': round(self.stats['total_latency_ms'] / total, 2)
        }