# src/train_hybrid_system.py (оновлена версія для Autoencoder)
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import f1_score, confusion_matrix
import tensorflow as tf
from tensorflow.keras.models import Sequential, save_model, load_model
from tensorflow.keras.layers import Dense, Dropout, Input
from tensorflow.keras.callbacks import EarlyStopping
import joblib
import os

# Вимкнення warnings та GPU warnings
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'
tf.get_logger().setLevel('ERROR')

print("=" * 70)
print("TRAINING HYBRID SYSTEM: IF + AE + RF")
print("=" * 70)

# ====================================================
# 1. LOAD DATA
# ====================================================
df = pd.read_csv("data/ciciot2023_features_final.csv")

feature_cols = ['x1_packet_count', 'x2_data_volume', 'x3_mean_iat', 'x4_conn_count', 'x5_session_dur']
X = df[feature_cols].values
y = df['label'].values

print(f"\n📊 Dataset: {len(X)} samples")
print(f"   Normal: {np.sum(y==0)}, Attack: {np.sum(y==1)}")

# ====================================================
# 2. BALANCE DATASET
# ====================================================
n_normal = np.sum(y == 0)
np.random.seed(42)
attack_indices = np.random.choice(np.where(y == 1)[0], size=n_normal, replace=False)

X_balanced = np.vstack([X[y == 0], X[attack_indices]])
y_balanced = np.hstack([y[y == 0], y[attack_indices]])

print(f"\n📊 Balanced: {len(X_balanced)} samples (50/50)")

# ====================================================
# 3. TRAIN/TEST SPLIT
# ====================================================
X_train, X_test, y_train, y_test = train_test_split(
    X_balanced, y_balanced, test_size=0.3, random_state=42, stratify=y_balanced
)

# Нормалізація
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# ====================================================
# 4. TRAIN ISOLATION FOREST
# ====================================================
print("\n" + "=" * 70)
print("🔍 [1/3] Training Isolation Forest")
print("=" * 70)

X_train_normal = X_train_scaled[y_train == 0]

if_model = IsolationForest(
    contamination='auto',
    random_state=42,
    n_estimators=100
)
if_model.fit(X_train_normal)

# Поріг IF
if_scores_train = if_model.decision_function(X_train_scaled)
if_threshold = np.percentile(if_scores_train[y_train == 0], 5)
print(f"   IF threshold: {if_threshold:.4f}")

# ====================================================
# 5. TRAIN AUTOENCODER (оновлена версія)
# ====================================================
print("\n" + "=" * 70)
print("🧠 [2/3] Training Autoencoder (on NORMAL data)")
print("=" * 70)

X_train_normal_only = X_train_scaled[y_train == 0]
print(f"   Training on {len(X_train_normal_only)} normal samples")

# Архітектура Autoencoder
input_dim = X_train_normal_only.shape[1]

# Використовуємо Input(shape) замість input_dim
autoencoder = Sequential([
    Input(shape=(input_dim,)),  # Це вирішує проблему з попередженням
    Dense(32, activation='relu'),
    Dropout(0.2),
    Dense(16, activation='relu'),
    Dropout(0.2),
    Dense(8, activation='relu', name='bottleneck'),
    Dense(16, activation='relu'),
    Dense(32, activation='relu'),
    Dense(input_dim, activation='linear')
])

# Компіляція з явними метриками
autoencoder.compile(
    optimizer='adam',
    loss='mse',
    metrics=['mae']  # додаємо метрику для відстеження
)

early_stop = EarlyStopping(
    monitor='loss',
    patience=10,
    restore_best_weights=True,
    verbose=0
)

# Навчання
print("   Training Autoencoder...")
history = autoencoder.fit(
    X_train_normal_only, X_train_normal_only,
    epochs=50,
    batch_size=64,
    callbacks=[early_stop],
    verbose=0
)

print(f"   Training completed. Final loss: {history.history['loss'][-1]:.6f}")

# Розрахунок порогу
reconstructions_normal = autoencoder.predict(X_train_normal_only, verbose=0)
mse_normal = np.mean(np.square(X_train_normal_only - reconstructions_normal), axis=1)
ae_threshold = np.percentile(mse_normal, 95)

print(f"   AE threshold (95th percentile): {ae_threshold:.6f}")

# Якщо поріг занадто високий, використовуємо медіану
if ae_threshold > 0.1:
    ae_threshold = np.percentile(mse_normal, 90)  # зменшуємо до 90-го перцентиля
    print(f"   WARNING: Threshold was too high, adjusted to 90th percentile: {ae_threshold:.6f}")

# ====================================================
# 6. TRAIN RANDOM FOREST
# ====================================================
print("\n" + "=" * 70)
print("🌲 [3/3] Training Random Forest")
print("=" * 70)

rf_model = RandomForestClassifier(
    n_estimators=100,
    max_depth=15,
    random_state=42,
    class_weight='balanced',
    n_jobs=-1
)
rf_model.fit(X_train_scaled, y_train)

# Важливість ознак
importance = pd.DataFrame({
    'feature': feature_cols,
    'importance': rf_model.feature_importances_
}).sort_values('importance', ascending=False)

print("\n   Feature importance:")
for _, row in importance.iterrows():
    print(f"      {row['feature']}: {row['importance']:.4f}")

# ====================================================
# 7. EVALUATION
# ====================================================
print("\n" + "=" * 70)
print("📊 EVALUATION ON TEST SET")
print("=" * 70)

# IF alone
if_scores_test = if_model.decision_function(X_test_scaled)
y_pred_if = (if_scores_test < if_threshold).astype(int)

# AE alone
reconstructions_test = autoencoder.predict(X_test_scaled, verbose=0)
mse_test = np.mean(np.square(X_test_scaled - reconstructions_test), axis=1)
y_pred_ae = (mse_test > ae_threshold).astype(int)

# RF alone
y_pred_rf = rf_model.predict(X_test_scaled)

def print_metrics(y_true, y_pred, name):
    f1 = f1_score(y_true, y_pred)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    acc = (tn + tp) / (tn + fp + fn + tp)
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0
    print(f"\n{name}:")
    print(f"   Accuracy:  {acc:.4f}")
    print(f"   Precision: {prec:.4f}")
    print(f"   Recall:    {rec:.4f}")
    print(f"   F1-Score:  {f1:.4f}")
    return f1

print("\n" + "-" * 50)
print("INDIVIDUAL MODELS")
print("-" * 50)
f1_if = print_metrics(y_test, y_pred_if, "Isolation Forest")
f1_ae = print_metrics(y_test, y_pred_ae, "Autoencoder")
f1_rf = print_metrics(y_test, y_pred_rf, "Random Forest")

# ====================================================
# 8. SAVE MODELS (новий формат)
# ====================================================
print("\n" + "=" * 70)
print("💾 SAVING MODELS")
print("=" * 70)

os.makedirs('models', exist_ok=True)

# Save models
joblib.dump(if_model, 'models/isolation_forest.pkl')
joblib.dump(rf_model, 'models/random_forest.pkl')
joblib.dump(scaler, 'models/scaler.pkl')
autoencoder.save('models/autoencoder.keras')

# ЗБЕРІГАЄМО AUTOENCODER В НОВОМУ ФОРМАТІ .keras
autoencoder.save('models/autoencoder.keras')  # Новий формат!
print("   Autoencoder saved as 'autoencoder.keras' (new format)")

# Save thresholds
thresholds = {
    'if_threshold': if_threshold,
    'ae_threshold': ae_threshold
}
joblib.dump(thresholds, 'models/thresholds.pkl')

print("\n✅ Models saved to 'models/' directory:")
print("   - isolation_forest.pkl")
print("   - random_forest.pkl")
print("   - autoencoder.keras (new format)")
print("   - scaler.pkl")
print("   - thresholds.pkl")

print("\n" + "=" * 70)
print("✅ TRAINING COMPLETED SUCCESSFULLY!")
print("=" * 70)