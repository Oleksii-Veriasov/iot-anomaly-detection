# src/test_autoencoder.py
import os
import numpy as np
import joblib
from tensorflow.keras.models import load_model

print("Testing Autoencoder loading...")

# Перевірка файлів
models_path = 'models'
print(f"\nFiles in {models_path}:")
for f in os.listdir(models_path):
    size = os.path.getsize(os.path.join(models_path, f)) / 1024
    print(f"  - {f} ({size:.1f} KB)")

# Завантаження моделей
scaler = joblib.load(f'{models_path}/scaler.pkl')
thresholds = joblib.load(f'{models_path}/thresholds.pkl')
autoencoder = load_model(f'{models_path}/autoencoder.keras')

print(f"\n✅ Autoencoder loaded successfully!")
print(f"   Input shape: {autoencoder.input_shape}")
print(f"   Output shape: {autoencoder.output_shape}")
print(f"   AE threshold: {thresholds['ae_threshold']:.6f}")

# Тест
sample = scaler.transform([[10, 500, 1.0, 2, 3]])
recon = autoencoder.predict(sample, verbose=0)
mse = np.mean(np.square(sample - recon))
print(f"\nTest sample MSE: {mse:.6f}")
print(f"Is anomaly? {mse > thresholds['ae_threshold']}")