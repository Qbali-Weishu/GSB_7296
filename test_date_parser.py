#!/usr/bin/env python3
import sys
sys.path.insert(0, '/Volumes/Data/PROJECT/GSB/26_4_28/7296')

from cert_checker import parse_cert_date

test_dates = [
    "Apr 28 08:54:31 2026 GMT",
    "Apr 28 08:54:31 2026",
    "2026-04-28 08:54:31+0000",
    "2026-04-28 08:54:31",
    "2026-04-28T08:54:31Z",
    "2026-04-28T08:54:31+00:00",
    "20260428085431Z",
    "20260428085431",
    "Mon, 28 Apr 2026 08:54:31 GMT",
    "Mon, 28 Apr 2026 08:54:31",
    "Jan  1 00:00:00 2026 GMT",
    "Dec 31 23:59:59 2025 UTC",
    "  Apr  5 12:34:56 2026 GMT  ",
]

print("Testing date parser with various formats:")
print("=" * 70)
print()

all_passed = True
for i, date_str in enumerate(test_dates, 1):
    result = parse_cert_date(date_str)
    if result:
        status = "✓ PASS"
    else:
        status = "✗ FAIL"
        all_passed = False
    
    print(f"[{i}] {status}")
    print(f"    Input:  '{date_str}'")
    if result:
        print(f"    Parsed: {result.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    else:
        print(f"    Parsed: None (failed)")
    print()

print("=" * 70)
if all_passed:
    print("✓ All date formats parsed successfully!")
else:
    print("✗ Some date formats failed to parse")

print()
print("Testing edge cases:")
print("-" * 70)

edge_cases = [
    None,
    "",
    "   ",
    "invalid_date_format",
    "2026/04/28",
]

for ec in edge_cases:
    result = parse_cert_date(ec)
    print(f"  Input:  {repr(ec)}")
    print(f"  Result: {result}")
    print()
