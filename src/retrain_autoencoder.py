# src/retrain_autoencoder.py
import numpy as np
import pandas as pd
import joblib
import os
from sklearn.preprocessing import StandardScaler
from tensorflow.keras.models import Sequential, load_model
from tensorflow.keras.layers import Dense, Dropout, Input
from tensorflow.keras.callbacks import EarlyStopping
from collect_training_data import collect_normal_data_from_db, collect_new_normal_data_from_csv

print("=" * 60)
print("RETRAINING AUTOENCODER WITH NEW DATA")
print("=" * 60)

# ====================================================
# 1. ЗАВАНТАЖЕННЯ ОРИГІНАЛЬНИХ ДАНИХ
# ====================================================
df_original = pd.read_csv("data/ciciot2023_features_final.csv")

feature_cols = ['x1_packet_count', 'x2_data_volume', 'x3_mean_iat', 'x4_conn_count', 'x5_session_dur']
X_original = df_original[feature_cols].values
y_original = df_original['label'].values

# Беремо тільки нормальний трафік
X_normal_original = X_original[y_original == 0]
print(f"✅ Original normal samples: {len(X_normal_original)}")

# ====================================================
# 2. ЗБІР НОВИХ ДАНИХ
# ====================================================
# З бази даних (довірені IP)
X_new_from_db = collect_normal_data_from_db(days=7)

# З додаткового CSV (якщо є)
X_new_from_csv = collect_new_normal_data_from_csv()

# Об'єднуємо нові дані
X_new_samples = []
if X_new_from_db is not None:
    X_new_samples.append(X_new_from_db)
if X_new_from_csv is not None:
    X_new_samples.append(X_new_from_csv)

# ====================================================
# 3. ОБ'ЄДНАННЯ ДАНИХ
# ====================================================
if X_new_samples:
    X_new_combined = np.vstack(X_new_samples)
    print(f"✅ New normal samples: {len(X_new_combined)}")
    
    # Об'єднуємо з оригінальними даними
    X_train_total = np.vstack([X_normal_original, X_new_combined])
    print(f"✅ Total training samples: {len(X_train_total)}")
else:
    print("⚠️ No new data found, using original data only")
    X_train_total = X_normal_original

# ====================================================
# 4. НОРМАЛІЗАЦІЯ
# ====================================================
# Використовуємо існуючий scaler або створюємо новий
scaler_path = 'models/scaler.pkl'

if os.path.exists(scaler_path):
    scaler = joblib.load(scaler_path)
    print("✅ Loaded existing scaler")
    X_train_scaled = scaler.transform(X_train_total)
else:
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_total)
    print("✅ Created new scaler")

# ====================================================
# 5. ПОБУДОВА НОВОГО AUTOENCODER
# ====================================================
input_dim = X_train_scaled.shape[1]

# Завантажуємо стару модель якщо є
old_model_path = 'models/autoencoder.keras'
if os.path.exists(old_model_path):
    print("✅ Loading existing Autoencoder for retraining...")
    autoencoder = load_model(old_model_path)
else:
    print("✅ Creating new Autoencoder...")
    autoencoder = Sequential([
        Input(shape=(input_dim,)),
        Dense(32, activation='relu'),
        Dropout(0.2),
        Dense(16, activation='relu'),
        Dropout(0.2),
        Dense(8, activation='relu', name='bottleneck'),
        Dense(16, activation='relu'),
        Dense(32, activation='relu'),
        Dense(input_dim, activation='linear')
    ])
    autoencoder.compile(optimizer='adam', loss='mse')

# ====================================================
# 6. НАВЧАННЯ (fine-tuning)
# ====================================================
early_stop = EarlyStopping(monitor='loss', patience=10, restore_best_weights=True)

print("\n🔄 Retraining Autoencoder...")
history = autoencoder.fit(
    X_train_scaled, X_train_scaled,
    epochs=50,
    batch_size=64,
    callbacks=[early_stop],
    verbose=1
)

# ====================================================
# 7. ПЕРЕРАХУНОК ПОРОГУ
# ====================================================
reconstructions = autoencoder.predict(X_train_scaled, verbose=0)
mse_train = np.mean(np.square(X_train_scaled - reconstructions), axis=1)
ae_threshold = np.percentile(mse_train, 95)

print(f"\n📊 New AE threshold: {ae_threshold:.6f}")

# ====================================================
# 8. ЗБЕРЕЖЕННЯ ОНОВЛЕНИХ МОДЕЛЕЙ
# ====================================================
os.makedirs('models', exist_ok=True)

# Зберігаємо новий Autoencoder
autoencoder.save('models/autoencoder.keras')
print("✅ Autoencoder saved to models/autoencoder.keras")

# Оновлюємо поріг в thresholds.pkl
thresholds_path = 'models/thresholds.pkl'
if os.path.exists(thresholds_path):
    thresholds = joblib.load(thresholds_path)
    thresholds['ae_threshold'] = ae_threshold
    joblib.dump(thresholds, thresholds_path)
    print("✅ Thresholds updated")

# Зберігаємо scaler
joblib.dump(scaler, 'models/scaler.pkl')
print("✅ Scaler saved")

print("\n" + "=" * 60)
print("✅ RETRAINING COMPLETED SUCCESSFULLY!")
print("=" * 60)
print(f"\n📊 New Autoencoder is ready!")
print(f"   Training samples: {len(X_train_total)}")
print(f"   AE threshold: {ae_threshold:.6f}")