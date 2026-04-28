#!/usr/bin/env python3
import os
import sys
from datetime import datetime, timedelta, timezone

CERTS_DIR = "/Volumes/Data/PROJECT/GSB/26_4_28/7296/certs"

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("Error: cryptography library not installed.")
    print("Please install it with: pip install cryptography")
    sys.exit(1)

def generate_self_signed_cert(name, common_name, days_valid, start_days_ago=0):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Test"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Test"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(days=start_days_ago)
    not_after = not_before + timedelta(days=days_valid)
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        not_before
    ).not_valid_after(
        not_after
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(common_name)]),
        critical=False,
    ).sign(private_key, hashes.SHA256())
    
    key_file = os.path.join(CERTS_DIR, f"{name}.key")
    cert_file = os.path.join(CERTS_DIR, f"{name}.crt")
    
    with open(key_file, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    with open(cert_file, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    print(f"Generated certificate: {name}")
    print(f"  Key: {key_file}")
    print(f"  Cert: {cert_file}")
    print(f"  Common Name: {common_name}")
    print(f"  Not Before: {not_before.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"  Not After:  {not_after.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    
    days_remaining = (not_after - now).days
    if days_remaining < 0:
        print(f"  Status: EXPIRED (expired {abs(days_remaining)} days ago)")
    elif days_remaining <= 30:
        print(f"  Status: WARNING ({days_remaining} days remaining)")
    else:
        print(f"  Status: OK ({days_remaining} days remaining)")
    print()
    
    return key_file, cert_file

def main():
    os.makedirs(CERTS_DIR, exist_ok=True)
    
    print("=" * 60)
    print("Generating test certificates...")
    print("=" * 60)
    print()
    
    print("[1] Normal certificate (valid for 365 days)")
    print("-" * 60)
    generate_self_signed_cert(
        name="normal",
        common_name="normal.local",
        days_valid=365,
        start_days_ago=0
    )
    
    print("[2] Expiring soon certificate (valid for 15 days total, already 5 days old)")
    print("-" * 60)
    generate_self_signed_cert(
        name="expiring_soon",
        common_name="expiring-soon.local",
        days_valid=15,
        start_days_ago=5
    )
    
    print("[3] Expired certificate (was valid for 10 days, started 15 days ago)")
    print("-" * 60)
    generate_self_signed_cert(
        name="expired",
        common_name="expired.local",
        days_valid=10,
        start_days_ago=15
    )
    
    print("[4] Very soon expiry certificate (2 days remaining)")
    print("-" * 60)
    generate_self_signed_cert(
        name="very_soon",
        common_name="very-soon.local",
        days_valid=10,
        start_days_ago=8
    )
    
    print("=" * 60)
    print("All certificates generated successfully!")
    print("=" * 60)
    print()
    print("Certificate files:")
    for f in sorted(os.listdir(CERTS_DIR)):
        if f.endswith('.key') or f.endswith('.crt'):
            print(f"  - {f}")

if __name__ == "__main__":
    main()
