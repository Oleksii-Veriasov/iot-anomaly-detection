# src/__init__.py
"""
Hybrid Anomaly Detection System for IoT Devices
================================================

Modules:
    - train_hybrid_system: Training IF, AE, RF models
    - hybrid_detector: Real-time detection with IF+AE+RF
    - feature_extractor: Extract 5 features from network traffic
    - realtime_sniffer: Packet capture and processing

Author: Veriasov O.A.
Version: 2.0
"""

__version__ = "2.0.0"
__author__ = "Veriasov O.A."

from .hybrid_detector import HybridDetector
from .feature_extractor import FeatureExtractor

__all__ = ['HybridDetector', 'FeatureExtractor']