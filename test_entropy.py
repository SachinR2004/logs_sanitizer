# test_entropy.py
from pii_shield.entropy_engine import EntropyEngine

# Initialize the engine (default threshold is 3.8, min_length is 12)
engine = EntropyEngine()

# A realistic log line mixing normal text, a weak password, and high-entropy secrets
test_line = (
    "User logan authenticated: password=yjknjcejbek12439@#! "
    "session_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ "
    "aws_access_key=djgjdbkj1683#^%^@$^ "
    "status=active"
)

print("INPUT LINE:")
print(test_line)
print("\nDETECTIONS:")

hits = engine.scan(test_line)
if not hits:
    print("  No high-entropy secrets found.")
else:
    for hit in hits:
        print(f"  [{hit['type']:20}]  '{hit['match'][:30]}...'  "
              f"(pos {hit['start']}-{hit['end']}, confidence={hit['confidence']})")

print(f"\nTotal high-entropy items found: {len(hits)}")
