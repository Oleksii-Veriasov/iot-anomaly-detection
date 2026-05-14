# src/feature_extractor.py
import numpy as np
import time

class FeatureExtractor:
    """
    Виділяє 5 ознак з мережевого трафіку в реальному часі:
    x1_packet_count, x2_data_volume, x3_mean_iat, x4_conn_count, x5_session_dur
    """
    
    def __init__(self, window_size=10):
        self.window_size = window_size  # часове вікно в секундах
        self.packet_buffer = []
        self.window_start = time.time()
        self.last_features = None
    
    def process_packet(self, packet):
        """
        Обробляє один пакет і повертає вектор ознак
        якщо накопичено достатньо даних за часове вікно
        """
        # Отримуємо довжину пакету
        packet_length = len(packet) if hasattr(packet, '__len__') else 0
        
        # Поточний час
        current_time = time.time()
        
        # Додаємо пакет до буферу
        self.packet_buffer.append({
            'time': current_time,
            'length': packet_length
        })
        
        # Якщо вікно закінчилося
        if current_time - self.window_start >= self.window_size:
            features = self._extract_features()
            # Очищаємо буфер
            self.packet_buffer = []
            self.window_start = current_time
            self.last_features = features
            return features
        
        return None
    
    def _extract_features(self):
        """
        Виділяє 5 ознак з накопичених пакетів
        Відповідно до специфікації з вашого звіту
        """
        if not self.packet_buffer:
            return None
        
        # x1: кількість пакетів
        x1 = len(self.packet_buffer)
        
        # x2: загальний обсяг даних (байти)
        x2 = sum(p['length'] for p in self.packet_buffer)
        
        # x3: середній інтервал між пакетами (IAT)
        if len(self.packet_buffer) > 1:
            times = [p['time'] for p in self.packet_buffer]
            iats = np.diff(times)
            x3 = np.mean(iats) if len(iats) > 0 else 0.001
        else:
            x3 = 0.001
        
        # x4: кількість унікальних з'єднань (спрощено - кількість пакетів)
        x4 = min(x1, 20)  # обмежуємо до 20
        
        # x5: тривалість сесії
        x5 = self.packet_buffer[-1]['time'] - self.packet_buffer[0]['time']
        if x5 < 0.001:
            x5 = 0.001
        
        # Обмежуємо значення, щоб уникнути викидів
        x1 = min(x1, 5000)
        x2 = min(x2, 1000000)
        x3 = min(x3, 10.0)
        x4 = min(x4, 50)
        x5 = min(x5, 60.0)
        
        # Логарифмічне перетворення для великих значень
        x1 = np.log1p(x1)
        x2 = np.log1p(x2)
        
        return np.array([x1, x2, x3, x4, x5], dtype=np.float32)
    
    def get_last_features(self):
        """Повертає останні виділені ознаки"""
        return self.last_features