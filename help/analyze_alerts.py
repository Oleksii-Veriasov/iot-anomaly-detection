# analyze_alerts.py
import sqlite3
import json
from collections import Counter

# Підключення до бази
conn = sqlite3.connect('database/alerts.db')
cursor = conn.cursor()

# Отримуємо всі алерти за останній час
cursor.execute("""
    SELECT src_ip, dst_ip, attack_type, confidence, timestamp 
    FROM alerts 
    ORDER BY timestamp DESC 
    LIMIT 200
""")

rows = cursor.fetchall()

print("=" * 80)
print("📊 ANALYSIS OF RECENT ALERTS")
print("=" * 80)

src_ips = Counter()
dst_ips = Counter()
attack_types = Counter()

for src, dst, attack, conf, ts in rows:
    src_ips[src] += 1
    dst_ips[dst] += 1
    attack_types[attack] += 1

print("\n🔴 SOURCE IPs (джерела атак):")
for ip, count in src_ips.most_common(20):
    print(f"   {ip}: {count} times")

print("\n🎯 DESTINATION IPs (цілі атак):")
for ip, count in dst_ips.most_common(20):
    print(f"   {ip}: {count} times")

print("\n⚠️ ATTACK TYPES:")
for atype, count in attack_types.most_common():
    print(f"   {atype}: {count} times")

# Пропозиції для білого списку
print("\n" + "=" * 80)
print("💡 SUGGESTED IPs TO ADD TO TRUSTED LIST:")
print("=" * 80)

# Аналізуємо часті IP
for ip, count in src_ips.most_common(30):
    # Перевіряємо чи це схоже на легітимний сервіс
    if ip.startswith('142.') or ip.startswith('172.') or ip.startswith('74.'):
        print(f"   Consider adding: {ip} (Google/Microsoft range, {count} alerts)")
    elif ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('172.16.'):
        print(f"   Local IP: {ip} (your network, {count} alerts)")
    else:
        print(f"   ⚠️ Unknown: {ip} ({count} alerts) - needs investigation")

conn.close()