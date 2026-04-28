#!/usr/bin/env python3
import argparse
import io
import re
import socket
import ssl
import csv
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False

try:
    from dateutil import parser as date_parser
    DATEUTIL_AVAILABLE = True
except ImportError:
    DATEUTIL_AVAILABLE = False

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"

DATE_FORMATS = [
    "%b %d %H:%M:%S %Y %Z",
    "%b %d %H:%M:%S %Y",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y%m%d%H%M%SZ",
    "%Y%m%d%H%M%S",
    "%a, %d %b %Y %H:%M:%S %Z",
    "%a, %d %b %Y %H:%M:%S",
]


def parse_cert_date(date_str):
    if not date_str or not isinstance(date_str, str):
        return None
    
    date_str = date_str.strip()
    
    if DATEUTIL_AVAILABLE:
        try:
            parsed = date_parser.parse(date_str, fuzzy=True)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except (ValueError, TypeError):
            pass
    
    for fmt in DATE_FORMATS:
        try:
            parsed = datetime.strptime(date_str, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            continue
    
    parsed = try_parse_with_regex(date_str)
    if parsed:
        return parsed
    
    return None


def try_parse_with_regex(date_str):
    patterns = [
        r'(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s*(\w+)?',
        r'(\d{4})-(\d{2})-(\d{2})\s*[T\s]?(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{2}:?\d{2}|Z)?',
        r'(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})\s*Z?',
    ]
    
    month_map = {
        'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6,
        'jul': 7, 'aug': 8, 'sep': 9, 'oct': 10, 'nov': 11, 'dec': 12
    }
    
    for pattern in patterns:
        match = re.search(pattern, date_str, re.IGNORECASE)
        if match:
            try:
                groups = match.groups()
                
                if groups[0].lower() in month_map:
                    month = month_map[groups[0].lower()]
                    day = int(groups[1])
                    hour = int(groups[2])
                    minute = int(groups[3])
                    second = int(groups[4])
                    year = int(groups[5])
                    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
                
                elif len(groups) >= 6 and groups[0].isdigit():
                    year = int(groups[0])
                    month = int(groups[1])
                    day = int(groups[2])
                    hour = int(groups[3]) if len(groups) > 3 else 0
                    minute = int(groups[4]) if len(groups) > 4 else 0
                    second = int(groups[5]) if len(groups) > 5 else 0
                    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
                    
            except (ValueError, IndexError):
                continue
    
    return None


def get_ssl_cert_info(host, port=443, timeout=5):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    return cert
                
                cert_binary = ssock.getpeercert(binary_form=True)
                if cert_binary and CRYPTOGRAPHY_AVAILABLE:
                    cert = x509.load_der_x509_certificate(cert_binary, default_backend())
                    not_before = cert.not_valid_before_utc
                    not_after = cert.not_valid_after_utc
                    
                    return {
                        'notBefore': not_before.strftime("%b %d %H:%M:%S %Y GMT"),
                        'notAfter': not_after.strftime("%b %d %H:%M:%S %Y GMT"),
                        'subject': [(('commonName', cert.subject.rfc4514_string()),)],
                    }
                
                return {"error": "Could not retrieve certificate information"}
    except ssl.SSLError as e:
        return {"error": f"SSL Error: {str(e)}"}
    except socket.timeout:
        return {"error": "Connection timeout"}
    except ConnectionRefusedError:
        return {"error": "Connection refused"}
    except Exception as e:
        return {"error": str(e)}


def calculate_days_remaining(not_after_str):
    try:
        not_after = parse_cert_date(not_after_str)
        now = datetime.now(timezone.utc)
        remaining = (not_after - now).days
        return remaining
    except Exception as e:
        return None


def format_table(data, warning_days):
    if not data:
        return "No data to display."
    
    headers = ["Domain", "Status", "Not Before", "Not After", "Days Remaining"]
    col_widths = [max(len(h), max(len(str(row[i])) for row in data)) for i, h in enumerate(headers)]
    
    header_line = " | ".join(f"{h:<{col_widths[i]}}" for i, h in enumerate(headers))
    separator = "-+-".join("-" * w for w in col_widths)
    
    lines = [header_line, separator]
    
    for row in data:
        colored_row = []
        days_str = str(row[4])
        try:
            days = int(days_str)
            if days < 0:
                colored_row.append(f"{RED}{row[0]:<{col_widths[0]}}{RESET}")
                colored_row.append(f"{RED}{row[1]:<{col_widths[1]}}{RESET}")
                colored_row.append(f"{RED}{row[2]:<{col_widths[2]}}{RESET}")
                colored_row.append(f"{RED}{row[3]:<{col_widths[3]}}{RESET}")
                colored_row.append(f"{RED}{days_str:<{col_widths[4]}}{RESET}")
            elif days <= warning_days:
                colored_row.append(f"{YELLOW}{row[0]:<{col_widths[0]}}{RESET}")
                colored_row.append(f"{YELLOW}{row[1]:<{col_widths[1]}}{RESET}")
                colored_row.append(f"{YELLOW}{row[2]:<{col_widths[2]}}{RESET}")
                colored_row.append(f"{YELLOW}{row[3]:<{col_widths[3]}}{RESET}")
                colored_row.append(f"{YELLOW}{days_str:<{col_widths[4]}}{RESET}")
            else:
                colored_row.append(f"{GREEN}{row[0]:<{col_widths[0]}}{RESET}")
                colored_row.append(f"{GREEN}{row[1]:<{col_widths[1]}}{RESET}")
                colored_row.append(f"{GREEN}{row[2]:<{col_widths[2]}}{RESET}")
                colored_row.append(f"{GREEN}{row[3]:<{col_widths[3]}}{RESET}")
                colored_row.append(f"{GREEN}{days_str:<{col_widths[4]}}{RESET}")
        except ValueError:
            colored_row.append(f"{row[0]:<{col_widths[0]}}")
            colored_row.append(f"{row[1]:<{col_widths[1]}}")
            colored_row.append(f"{row[2]:<{col_widths[2]}}")
            colored_row.append(f"{row[3]:<{col_widths[3]}}")
            colored_row.append(f"{days_str:<{col_widths[4]}}")
        
        lines.append(" | ".join(colored_row))
    
    return "\n".join(lines)


def format_csv(data):
    if not data:
        return ""
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Domain", "Status", "Not Before", "Not After", "Days Remaining"])
    for row in data:
        writer.writerow(row)
    return output.getvalue()


def format_json(data):
    result = []
    for row in data:
        result.append({
            "domain": row[0],
            "status": row[1],
            "not_before": row[2],
            "not_after": row[3],
            "days_remaining": row[4]
        })
    return json.dumps(result, indent=2, ensure_ascii=False)


def read_domains_from_file(file_path):
    domains = []
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                parts = line.split(':')
                if len(parts) == 2:
                    try:
                        port = int(parts[1])
                        domains.append((parts[0], port))
                    except ValueError:
                        domains.append((parts[0], 443))
                else:
                    domains.append((line, 443))
    return domains


def main():
    parser = argparse.ArgumentParser(
        description="SSL Certificate Expiry Checker - Monitor SSL certificate expiration dates for multiple domains"
    )
    parser.add_argument('-f', '--file', required=True, help='Path to the domain list file')
    parser.add_argument('-w', '--warning', type=int, default=30, help='Days before expiration to show warning (default: 30)')
    parser.add_argument('-o', '--output', choices=['table', 'csv', 'json'], default='table', help='Output format (default: table)')
    parser.add_argument('--no-color', action='store_true', help='Disable color output')
    parser.add_argument('--timeout', type=int, default=5, help='Connection timeout in seconds (default: 5)')
    
    args = parser.parse_args()
    
    if args.no_color:
        global RED, GREEN, YELLOW, RESET
        RED = GREEN = YELLOW = RESET = ""
    
    domain_file = Path(args.file)
    if not domain_file.exists():
        print(f"Error: File not found: {args.file}", file=sys.stderr)
        sys.exit(1)
    
    try:
        domains = read_domains_from_file(domain_file)
    except Exception as e:
        print(f"Error reading domain file: {e}", file=sys.stderr)
        sys.exit(1)
    
    if not domains:
        print("No domains found in the file.", file=sys.stderr)
        sys.exit(0)
    
    results = []
    
    for domain, port in domains:
        cert_info = get_ssl_cert_info(domain, port, timeout=args.timeout)
        
        if "error" in cert_info:
            results.append([
                f"{domain}:{port}",
                "ERROR",
                "-",
                "-",
                cert_info["error"]
            ])
            continue
        
        try:
            not_before = cert_info.get('notBefore', 'Unknown')
            not_after = cert_info.get('notAfter', 'Unknown')
            
            days_remaining = calculate_days_remaining(not_after)
            
            if days_remaining is None:
                status = "UNKNOWN"
                days_str = "N/A"
            elif days_remaining < 0:
                status = "EXPIRED"
                days_str = str(days_remaining)
            elif days_remaining <= args.warning:
                status = "WARNING"
                days_str = str(days_remaining)
            else:
                status = "OK"
                days_str = str(days_remaining)
            
            results.append([
                f"{domain}:{port}",
                status,
                not_before,
                not_after,
                days_str
            ])
            
        except Exception as e:
            results.append([
                f"{domain}:{port}",
                "ERROR",
                "-",
                "-",
                str(e)
            ])
    
    if args.output == 'table':
        print(format_table(results, args.warning))
    elif args.output == 'csv':
        print(format_csv(results))
    elif args.output == 'json':
        print(format_json(results))
    
    has_expired = any(row[1] == "EXPIRED" for row in results)
    has_warning = any(row[1] == "WARNING" for row in results)
    has_error = any(row[1] == "ERROR" for row in results)
    
    if has_expired:
        sys.exit(2)
    elif has_warning:
        sys.exit(1)
    elif has_error:
        sys.exit(3)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
