# src/auto_retrain.py
import schedule
import time
import subprocess
import os

def auto_retrain():
    """Автоматичне донавчання моделі"""
    print(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] Starting auto-retraining...")
    
    try:
        result = subprocess.run(
            ["python", "src/retrain_autoencoder.py"],
            capture_output=True,
            text=True,
            cwd=os.path.dirname(os.path.dirname(__file__))
        )
        
        if result.returncode == 0:
            print("✅ Auto-retraining completed successfully")
        else:
            print(f"❌ Auto-retraining failed: {result.stderr}")
    
    except Exception as e:
        print(f"❌ Error: {e}")

# Налаштовуємо розклад
schedule.every().day.at("03:00").do(auto_retrain)  # Кожен день о 3:00
# або
# schedule.every(7).days.do(auto_retrain)  # Кожні 7 днів

if __name__ == "__main__":
    print("🔄 Auto-retraining scheduler started")
    print("   Models will be retrained daily at 3:00 AM")
    print("   Press Ctrl+C to stop\n")
    
    while True:
        schedule.run_pending()
        time.sleep(60)