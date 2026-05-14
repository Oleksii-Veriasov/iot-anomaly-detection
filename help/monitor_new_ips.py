# monitor_new_ips.py (розширена версія)
import sqlite3
from collections import Counter
import time
import os

def auto_add_trusted_ips(minutes=60, threshold=5):
    """
    Автоматично додає IP в білий список, якщо вони викликають багато тривог
    """
    conn = sqlite3.connect('database/alerts.db')
    cursor = conn.cursor()
    
    cursor.execute("""
        SELECT src_ip, COUNT(*) as cnt 
        FROM alerts 
        WHERE datetime(timestamp) > datetime('now', '-' || ? || ' minutes')
        GROUP BY src_ip
        HAVING cnt > ?
        ORDER BY cnt DESC
    """, (minutes, threshold))
    
    rows = cursor.fetchall()
    
    if rows:
        print(f"\n📝 Auto-adding {len(rows)} IPs to trusted list:")
        
        # Читаємо поточний config
        config_path = 'config.py'
        with open(config_path, 'r') as f:
            content = f.read()
        
        # Додаємо нові IP
        new_ips = []
        for ip, count in rows:
            if ip not in content:
                new_ips.append(f"    '{ip}',     # Auto-added ({count} alerts)")
                print(f"   ✅ Added: {ip} ({count} alerts)")
        
        if new_ips:
            # Додаємо в секцію LEGITIMATE_IPS
            insert_point = content.find('LEGITIMATE_IPS = [')
            if insert_point != -1:
                end_bracket = content.find(']', insert_point)
                content = content[:end_bracket] + '\n' + '\n'.join(new_ips) + content[end_bracket:]
                
                with open(config_path, 'w') as f:
                    f.write(content)
                print("\n✅ Config updated! Restart the web server to apply changes.")
    
    conn.close()

if __name__ == "__main__":
    auto_add_trusted_ips(minutes=60, threshold=5)