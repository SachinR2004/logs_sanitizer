from pii_shield.regex_engine import RegexEngine

engine = RegexEngine()

# A realistic clinic log line with multiple PII types mixed in
test_line = (
    "Patient Rahul registered: email=rahul.sharma@gmail.com "
    "phone=9876543210 aadhaar=2345 6789 0123 "
    "PAN=ABCDE1234F DOB=14/03/1992 IP=192.168.1.5"
)

print("INPUT LINE:")
print(test_line)
print()
print("DETECTIONS:")

hits = engine.scan(test_line)
for hit in hits:
    print(f"  [{hit['type']:15}]  '{hit['match']}'  "
          f"(pos {hit['start']}-{hit['end']}, confidence={hit['confidence']})")

print(f"\nTotal PII items found: {len(hits)}")
