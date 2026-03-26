# test_anomaly.py
import time
from pii_shield.anomaly import AnomalyDetector

# We will use a smaller threshold for the test: 5 hits in 2 seconds
detector = AnomalyDetector(time_window_seconds=2, threshold=5)

print("--- Normal Traffic Simulation ---")
# Simulating 3 logs coming in normally (1 hit each)
for i in range(3):
    is_alert = detector.record(hit_count=1)
    print(f"Log {i+1}: PII found. Alert triggered? {is_alert}")
    time.sleep(0.5) 

print("\n--- Data Exfiltration Simulation (Spike) ---")
# Suddenly, an attacker dumps a table, sending a log with 10 credit cards in it
print("Attacker dumps a massive payload with 10 PII items...")
is_alert = detector.record(hit_count=10)
print(f"Alert triggered? {is_alert}")
if is_alert:
    print("🚨 ANOMALY DETECTED: PII spike exceeds threshold! 🚨")

print("\n--- Cooldown Simulation ---")
print("Waiting for the 2-second window to pass...")
time.sleep(2.1)

# Window cleared, back to normal
is_alert = detector.record(hit_count=1)
print(f"Log after cooldown: PII found. Alert triggered? {is_alert}")
