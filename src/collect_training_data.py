# src/collect_training_data.py
import sqlite3
import json
import numpy as np
import pandas as pd
from datetime import datetime
import os

def collect_normal_data_from_db(db_path='database/alerts.db', days=7):
    """
    Збирає дані з БД, які були позначені як довірені (trusted_ip)
    і використовує їх для донавчання моделі
    """
    if not os.path.exists(db_path):
        print(f"❌ Database not found: {db_path}")
        return None
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Збираємо алерти, які були ігноровані (trusted IP) за останні N днів
    cursor.execute("""
        SELECT features, src_ip, dst_ip, timestamp 
        FROM alerts 
        WHERE stage = 'trusted_ip' 
        AND datetime(timestamp) > datetime('now', '-' || ? || ' days')
        ORDER BY timestamp DESC
        LIMIT 1000
    """, (days,))
    
    rows = cursor.fetchall()
    conn.close()
    
    if not rows:
        print(f"❌ No trusted IP data found in last {days} days")
        return None
    
    features_list = []
    for row in rows:
        features = json.loads(row[0])
        features_list.append(features)
    
    print(f"✅ Collected {len(features_list)} trusted IP samples")
    return np.array(features_list)

def collect_new_normal_data_from_csv(csv_path='data/extra_normal_traffic.csv'):
    """
    Завантажує додаткові нормальні дані з CSV файлу
    (якщо ви експортували їх окремо)
    """
    if not os.path.exists(csv_path):
        print(f"⚠️ Extra data file not found: {csv_path}")
        return None
    
    df = pd.read_csv(csv_path)
    feature_cols = ['x1_packet_count', 'x2_data_volume', 'x3_mean_iat', 'x4_conn_count', 'x5_session_dur']
    
    if all(col in df.columns for col in feature_cols):
        print(f"✅ Collected {len(df)} extra normal samples")
        return df[feature_cols].values
    
    return None