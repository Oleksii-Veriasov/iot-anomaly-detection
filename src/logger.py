# src/logger.py
import os
import logging
from datetime import datetime
from logging.handlers import RotatingFileHandler

class SystemLogger:
    """
    Система логування для запису всіх подій
    """
    
    def __init__(self, log_dir='logs'):
        self.log_dir = log_dir
        self.setup_logging()
    
    def setup_logging(self):
        """Налаштовує логування"""
        # Створюємо папку для логів
        os.makedirs(self.log_dir, exist_ok=True)
        
        # Налаштовуємо основні логи
        log_file = os.path.join(self.log_dir, f'system_{datetime.now().strftime("%Y%m%d")}.log')
        
        # Конфігурація логера
        self.logger = logging.getLogger('IoTSystem')
        self.logger.setLevel(logging.DEBUG)
        
        # Форматування логів
        formatter = logging.Formatter(
            '%(asctime)s | %(levelname)-8s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # Файловий обробник з ротацією (максимум 10 MB, зберігаємо 5 файлів)
        file_handler = RotatingFileHandler(
            log_file, maxBytes=10*1024*1024, backupCount=5
        )
        file_handler.setFormatter(formatter)
        file_handler.setLevel(logging.DEBUG)
        
        # Консольний обробник (тільки INFO і вище)
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        console_handler.setLevel(logging.INFO)
        
        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)
        
        self.logger.info("=" * 60)
        self.logger.info("SYSTEM LOGGER INITIALIZED")
        self.logger.info("=" * 60)
    
    def log_startup(self):
        """Логує запуск системи"""
        self.logger.info("🚀 System started")
        self.logger.info(f"   Log directory: {os.path.abspath(self.log_dir)}")
    
    def log_shutdown(self):
        """Логує зупинку системи"""
        self.logger.info("🛑 System shutdown")
    
    def log_alert(self, alert):
        """Логує виявлену атаку"""
        self.logger.warning(
            f"🚨 ALERT | {alert['attack_type']} | "
            f"conf={alert['confidence']:.2f} | "
            f"latency={alert['latency_ms']:.1f}ms | "
            f"stage={alert['stage']} | "
            f"{alert['src_ip']} → {alert['dst_ip']}"
        )
    
    def log_normal(self, alert):
        """Логує нормальний трафік (тільки для DEBUG)"""
        self.logger.debug(
            f"✅ NORMAL | conf={alert['confidence']:.2f} | "
            f"latency={alert['latency_ms']:.1f}ms | "
            f"{alert['src_ip']} → {alert['dst_ip']}"
        )
    
    def log_model_load(self, model_name, status):
        """Логує завантаження моделей"""
        icon = "✅" if status == "loaded" else "❌"
        self.logger.info(f"{icon} Model {model_name}: {status}")
    
    def log_performance(self, stats):
        """Логує статистику продуктивності"""
        self.logger.info(
            f"📊 Performance | IF: {stats['if_percent']}% | "
            f"AE: {stats['ae_percent']}% | RF: {stats['rf_percent']}% | "
            f"Latency: {stats['avg_latency_ms']}ms | "
            f"Total: {stats['total']}"
        )
    
    def log_error(self, error_msg, error_details=None):
        """Логує помилки"""
        if error_details:
            self.logger.error(f"❌ {error_msg}: {error_details}")
        else:
            self.logger.error(f"❌ {error_msg}")
    
    def log_info(self, message):
        """Логує інформаційне повідомлення"""
        self.logger.info(message)

# Глобальний екземпляр логера
system_logger = None

def get_logger():
    """Повертає глобальний екземпляр логера"""
    global system_logger
    if system_logger is None:
        system_logger = SystemLogger()
    return system_logger