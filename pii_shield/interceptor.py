import logging
import json
import os
from datetime import datetime, timezone


class PIIHandler(logging.Handler):
    """
    A custom logging Handler that intercepts every log line before it is
    written anywhere. It passes the line through all PII detectors, writes
    the MASKED version to masked.log, and writes an audit record to audit.log.

    How to use it (Person B will do this in their Flask app):
        import logging
        from pii_shield import PIIHandler
        logging.getLogger().addHandler(PIIHandler())
    """

    def __init__(self, masked_log_path="pii_shield/masked.log",
                       audit_log_path="pii_shield/audit.log"):
        # Always call the parent class __init__ first.
        # logging.Handler has its own setup it needs to do.
        super().__init__()

        self.masked_log_path = masked_log_path
        self.audit_log_path  = audit_log_path

        # We import here (inside the class) instead of the top of the file.
        # Why? Because when Python first imports this file, spaCy might not
        # be loaded yet. Importing here means the engines only load when the
        # first log line arrives, which is safer.
        from pii_shield.regex_engine   import RegexEngine
        from pii_shield.ner_engine     import NEREngine
        from pii_shield.entropy_engine import EntropyEngine
        from pii_shield.vault          import Vault
        from pii_shield.anomaly        import AnomalyDetector

        self.regex_engine   = RegexEngine()
        self.ner_engine     = NEREngine()
        self.entropy_engine = EntropyEngine()
        self.vault          = Vault()
        self.anomaly        = AnomalyDetector()

        # Ensure the log files exist (create them if they don't)
        for path in [masked_log_path, audit_log_path]:
            os.makedirs(os.path.dirname(path), exist_ok=True)

    def emit(self, record):
        """
        emit() is the ONE method Python calls on every Handler when a log
        line needs to be written. We override it here to intercept the line.

        'record' is a LogRecord object — it contains the original message,
        the timestamp, the log level (INFO/WARNING/ERROR), and more.
        """

        # Get the raw text message the app tried to log
        original_message = self.format(record)

        # --- Run all three detectors on this one line ---
        # Each detector returns a list of 'hits' — things it found
        regex_hits   = self.regex_engine.scan(original_message)
        ner_hits     = self.ner_engine.scan(original_message)
        entropy_hits = self.entropy_engine.scan(original_message)

        # Combine all hits into one flat list
        all_hits = regex_hits + ner_hits + entropy_hits

        # --- Mask the message ---
        # We pass the original message and all hits to the vault.
        # The vault replaces each hit with a token like [EMAIL::tok_f3a9]
        # and stores the original value encrypted in vault.db
        masked_message, tokens_created = self.vault.mask(original_message, all_hits)

        # --- Write the MASKED version to masked.log ---
        with open(self.masked_log_path, "a") as f:
            f.write(masked_message + "\n")

        # --- Write an AUDIT record for every hit found ---
        # This is the "auditability" requirement from the hackathon problem.
        # We record WHAT was found, WHERE, by WHICH engine, at WHAT time.
        if all_hits:
            audit_entry = {
                "timestamp"      : datetime.now(timezone.utc).isoformat(),
                "original_length": len(original_message),
                "hits_found"     : len(all_hits),
                "details"        : [
                    {
                        "pii_type"  : hit["type"],
                        "engine"    : hit["engine"],
                        "confidence": hit["confidence"],
                        "token"     : hit.get("token", "REDACTED"),
                        # We do NOT store the original value in the audit log.
                        # Only the vault stores that, and only under encryption.
                        # This is a deliberate privacy design decision.
                    }
                    for hit in all_hits
                ],
            }
            with open(self.audit_log_path, "a") as f:
                f.write(json.dumps(audit_entry) + "\n")

        # --- Tell the anomaly detector about this event ---
        # It keeps a sliding window count. If PII density spikes, it queues
        # an alert that the dashboard will display.
        self.anomaly.record(len(all_hits))

        # --- Push to the live event stream for the dashboard ---
        # Person B's dashboard reads from a shared queue via SSE.
        # We push both the raw (for the left column) and masked (for right).
        from pii_shield.api import _event_queue
        _event_queue.put({
            "type"    : "log_line",
            "raw"     : original_message,
            "masked"  : masked_message,
            "hit_count": len(all_hits),
            "hits"    : all_hits,
        })
