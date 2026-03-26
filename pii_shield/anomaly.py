import time
from collections import deque
import logging

class AnomalyDetector:
    """
    Tracks PII hits over a sliding time window.
    If the density spikes (e.g., active data exfiltration), it flags an anomaly.
    """
    def __init__(self, time_window_seconds: int = 10, threshold: int = 30):
        # We look at the last 10 seconds of logs
        self.time_window = time_window_seconds
        # If we see more than 30 pieces of PII in that window, fire an alert
        self.threshold = threshold
        
        # A double-ended queue to store the exact timestamps of when PII was seen
        self.hit_timestamps = deque()

    def record(self, hit_count: int) -> bool:
        """
        Called by the interceptor every time a log line is processed.
        Returns True if an anomaly is currently happening, False otherwise.
        """
        if hit_count <= 0:
            return False

        current_time = time.time()
        
        # Add a timestamp for each individual piece of PII found in this line
        for _ in range(hit_count):
            self.hit_timestamps.append(current_time)

        # SLIDING WINDOW LOGIC:
        # Remove timestamps that are older than our time window (e.g., older than 10 seconds ago)
        while self.hit_timestamps and current_time - self.hit_timestamps[0] > self.time_window:
            self.hit_timestamps.popleft()

        # Check if the current volume exceeds our safety threshold
        if len(self.hit_timestamps) > self.threshold:
            # We are under attack or experiencing a massive data leak!
            return True
            
        return False
