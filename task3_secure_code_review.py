#!/usr/bin/env python3
"""
Task 3: Secure Coding Review Tool
==================================
Performs a static security analysis on Python source files.
Detects common vulnerabilities, explains each finding, and
suggests remediation steps.

Usage:
    python task3_secure_code_review.py target.py
    python task3_secure_code_review.py target.py --output report.txt
    python task3_secure_code_review.py target.py --severity high

Vulnerability categories detected:
    - SQL Injection
    - Command Injection (os.system, subprocess with shell=True)
    - Hardcoded credentials / secrets
    - Weak cryptography (MD5, SHA1, DES)
    - Insecure deserialization (pickle, yaml.load)
    - Debug mode left enabled
    - Use of eval() / exec()
    - Weak random number generation
    - Path traversal
    - Insecure HTTP (non-HTTPS)
    - Missing input validation patterns
"""

import re
import sys
import os
import argparse
from dataclasses import dataclass, field
from datetime import datetime
from typing import List


# ── Data model ────────────────────────────────────────────────────────────────
@dataclass
class Vulnerability:
    line_number: int
    line_content: str
    category:    str
    severity:    str          # HIGH / MEDIUM / LOW
    description: str
    remediation: str
    cwe:         str          # CWE reference


@dataclass
class ReviewReport:
    filename:        str
    total_lines:     int
    scan_time:       str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)

    @property
    def high_count(self):   return sum(1 for v in self.vulnerabilities if v.severity == "HIGH")
    @property
    def medium_count(self): return sum(1 for v in self.vulnerabilities if v.severity == "MEDIUM")
    @property
    def low_count(self):    return sum(1 for v in self.vulnerabilities if v.severity == "LOW")


# ── Security rules ─────────────────────────────────────────────────────────────
# Each rule: (regex_pattern, category, severity, description, remediation, cwe)
RULES = [
    # SQL Injection
    (
        r'(execute|cursor\.execute)\s*\(\s*["\'].*(%s|%d|\+|format\(|f")',
        "SQL Injection",
        "HIGH",
        "String formatting used directly in SQL query — attacker can inject arbitrary SQL.",
        "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
        "CWE-89"
    ),
    (
        r'SELECT.*\+.*|INSERT.*\+.*|UPDATE.*\+.*|DELETE.*\+.*',
        "SQL Injection",
        "HIGH",
        "SQL query built with string concatenation.",
        "Use an ORM (SQLAlchemy) or parameterized queries instead of string concatenation.",
        "CWE-89"
    ),

    # Command Injection
    (
        r'os\.system\s*\(',
        "Command Injection",
        "HIGH",
        "os.system() executes shell commands. If user input reaches this, it enables command injection.",
        "Use subprocess.run() with a list argument and shell=False: subprocess.run(['ls', '-la'], check=True)",
        "CWE-78"
    ),
    (
        r'subprocess\.(call|run|Popen).*shell\s*=\s*True',
        "Command Injection",
        "HIGH",
        "subprocess called with shell=True passes the command to the shell, enabling injection.",
        "Pass a list instead: subprocess.run(['cmd', 'arg1', 'arg2'], shell=False)",
        "CWE-78"
    ),
    (
        r'os\.popen\s*\(',
        "Command Injection",
        "MEDIUM",
        "os.popen() is a legacy function that invokes the shell.",
        "Replace with subprocess.run() with shell=False.",
        "CWE-78"
    ),

    # Hardcoded Credentials
    (
        r'password\s*=\s*["\'][^"\']{3,}["\']',
        "Hardcoded Credentials",
        "HIGH",
        "Hardcoded password found in source code. Anyone with repository access can read it.",
        "Use environment variables: password = os.environ.get('DB_PASSWORD') or a secrets manager.",
        "CWE-798"
    ),
    (
        r'(secret|api_key|token|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']',
        "Hardcoded Credentials",
        "HIGH",
        "Hardcoded secret/API key found.",
        "Store secrets in environment variables or a vault (e.g. HashiCorp Vault, AWS Secrets Manager).",
        "CWE-798"
    ),

    # Weak Cryptography
    (
        r'hashlib\.md5\s*\(',
        "Weak Cryptography",
        "HIGH",
        "MD5 is cryptographically broken. Collision attacks are practical.",
        "Use hashlib.sha256() or hashlib.sha3_256() for hashing. For passwords, use bcrypt or argon2.",
        "CWE-327"
    ),
    (
        r'hashlib\.sha1\s*\(',
        "Weak Cryptography",
        "MEDIUM",
        "SHA-1 is deprecated and vulnerable to collision attacks (SHAttered attack).",
        "Upgrade to SHA-256: hashlib.sha256(data).hexdigest()",
        "CWE-327"
    ),
    (
        r'Crypto\.Cipher\.DES\b|from Crypto.Cipher import DES',
        "Weak Cryptography",
        "HIGH",
        "DES uses a 56-bit key, which can be brute-forced in hours with modern hardware.",
        "Use AES-256-GCM: from Crypto.Cipher import AES",
        "CWE-327"
    ),

    # Insecure Deserialization
    (
        r'pickle\.loads?\s*\(',
        "Insecure Deserialization",
        "HIGH",
        "pickle.load() can execute arbitrary Python code when deserializing untrusted data.",
        "Never deserialize untrusted data with pickle. Use JSON, MessagePack, or Protocol Buffers.",
        "CWE-502"
    ),
    (
        r'yaml\.load\s*\([^)]*\)',
        "Insecure Deserialization",
        "HIGH",
        "yaml.load() without Loader=yaml.SafeLoader can execute arbitrary Python code.",
        "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)",
        "CWE-502"
    ),

    # Dangerous Functions
    (
        r'\beval\s*\(',
        "Code Injection via eval()",
        "HIGH",
        "eval() executes arbitrary Python code. Never use with user-supplied input.",
        "Find an alternative: use ast.literal_eval() for safe evaluation of literals, or JSON parsing.",
        "CWE-95"
    ),
    (
        r'\bexec\s*\(',
        "Code Injection via exec()",
        "HIGH",
        "exec() executes arbitrary Python code dynamically.",
        "Avoid exec() entirely. Refactor to use proper function calls or data-driven logic.",
        "CWE-95"
    ),

    # Debug Mode
    (
        r'debug\s*=\s*True',
        "Debug Mode Enabled",
        "MEDIUM",
        "Debug mode exposes stack traces, environment variables, and an interactive debugger to users.",
        "Set debug=False in production. Use environment variables: debug=os.environ.get('DEBUG','False')=='True'",
        "CWE-94"
    ),

    # Weak Randomness
    (
        r'random\.random\(\)|random\.randint\(',
        "Weak Random Number Generation",
        "MEDIUM",
        "The random module is not cryptographically secure. Predictable for security-sensitive operations.",
        "Use secrets module for tokens/passwords: secrets.token_hex(32) or secrets.randbelow(n)",
        "CWE-338"
    ),

    # Path Traversal
    (
        r'open\s*\(\s*(request\.|input\(|sys\.argv)',
        "Path Traversal",
        "HIGH",
        "Opening files with user-supplied paths may allow reading arbitrary files (../../etc/passwd).",
        "Validate and sanitize paths: use os.path.basename() and verify path is within allowed directory.",
        "CWE-22"
    ),

    # Insecure HTTP
    (
        r'http://(?!localhost|127\.0\.0\.1)',
        "Insecure HTTP (Non-HTTPS)",
        "MEDIUM",
        "Plain HTTP transmits data in cleartext. Credentials and sensitive data can be intercepted.",
        "Use HTTPS for all external communication. Enforce SSL verification in requests library.",
        "CWE-319"
    ),

    # SSL Verification Disabled
    (
        r'verify\s*=\s*False',
        "SSL Verification Disabled",
        "HIGH",
        "Disabling SSL certificate verification allows man-in-the-middle attacks.",
        "Remove verify=False. If using self-signed certs, provide the CA bundle: verify='/path/to/ca.crt'",
        "CWE-295"
    ),

    # assert for security checks
    (
        r'assert\s+.*(?:auth|permission|admin|login|token)',
        "Assert Used for Security Check",
        "MEDIUM",
        "assert statements are removed when Python runs with -O (optimize) flag, disabling the check.",
        "Replace with proper if/raise: if not is_authenticated: raise PermissionError('Access denied')",
        "CWE-617"
    ),
]


# ── Scanner ────────────────────────────────────────────────────────────────────
def scan_file(filepath: str) -> ReviewReport:
    """
    Reads a Python file line-by-line and checks each line against all
    security rules. Returns a ReviewReport with all findings.
    """
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.readlines()

    report = ReviewReport(
        filename    = os.path.basename(filepath),
        total_lines = len(lines),
        scan_time   = datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )

    seen = set()  # avoid duplicate findings on same line for same category

    for line_num, line in enumerate(lines, start=1):
        stripped = line.strip()

        # Skip pure comments
        if stripped.startswith('#'):
            continue

        for pattern, category, severity, description, remediation, cwe in RULES:
            if re.search(pattern, line, re.IGNORECASE):
                key = (line_num, category)
                if key in seen:
                    continue
                seen.add(key)

                report.vulnerabilities.append(Vulnerability(
                    line_number  = line_num,
                    line_content = stripped[:120],   # truncate very long lines
                    category     = category,
                    severity     = severity,
                    description  = description,
                    remediation  = remediation,
                    cwe          = cwe,
                ))

    return report


# ── Printer ────────────────────────────────────────────────────────────────────
SEVERITY_ICON = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}

def print_report(report: ReviewReport, severity_filter: str = None):
    """Print a formatted, human-readable security report to the terminal."""

    SEP  = "─" * 72
    SEP2 = "═" * 72

    print(SEP2)
    print(f"  Secure Code Review Report")
    print(f"  File     : {report.filename}")
    print(f"  Lines    : {report.total_lines}")
    print(f"  Scanned  : {report.scan_time}")
    print(SEP2)

    vulns = report.vulnerabilities
    if severity_filter:
        vulns = [v for v in vulns if v.severity == severity_filter.upper()]

    if not vulns:
        print("\n  ✅  No vulnerabilities found matching your filter.\n")
        return

    # Group by severity
    for sev in ("HIGH", "MEDIUM", "LOW"):
        group = [v for v in vulns if v.severity == sev]
        if not group:
            continue

        icon = SEVERITY_ICON[sev]
        print(f"\n  {icon} {sev} SEVERITY  ({len(group)} finding{'s' if len(group)>1 else ''})")
        print(SEP)

        for v in group:
            print(f"\n  Line {v.line_number:>4}  [{v.cwe}]  {v.category}")
            print(f"  Code      : {v.line_content}")
            print(f"  Problem   : {v.description}")
            print(f"  Fix       : {v.remediation}")

    # Summary
    print("\n" + SEP2)
    print(f"  SUMMARY")
    print(f"  Total findings : {len(vulns)}")
    print(f"  🔴 High        : {report.high_count}")
    print(f"  🟡 Medium      : {report.medium_count}")
    print(f"  🟢 Low         : {report.low_count}")
    print(SEP2)

    # Risk rating
    if report.high_count >= 3:
        print("\n  ⛔  RISK LEVEL: CRITICAL — Fix HIGH findings before deploying.\n")
    elif report.high_count >= 1:
        print("\n  🚨  RISK LEVEL: HIGH — At least one critical vulnerability found.\n")
    elif report.medium_count >= 2:
        print("\n  ⚠️   RISK LEVEL: MEDIUM — Review medium findings before production.\n")
    else:
        print("\n  ✅  RISK LEVEL: LOW — Minor issues only.\n")


def save_report(report: ReviewReport, output_path: str):
    """Save the report to a text file."""
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        print_report(report)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(buf.getvalue())
    print(f"  Report saved to: {output_path}")


# ── Demo: create a vulnerable test file ───────────────────────────────────────
DEMO_CODE = '''# demo_vulnerable.py  —  intentionally insecure code for testing
import os, pickle, hashlib, random, subprocess

DB_PASSWORD = "admin123"          # hardcoded credential
SECRET_KEY  = "mysecretkey9999"   # hardcoded secret

def get_user(username):
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    cursor.execute(query)          # SQL injection

def run_command(user_input):
    os.system("ls " + user_input) # command injection

def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()  # weak hash

def load_session(data):
    return pickle.loads(data)      # insecure deserialization

def generate_token():
    return random.randint(0, 999999)  # weak random

app.run(debug=True)                # debug mode in production

response = requests.get("http://api.example.com/data")  # plain HTTP
requests.get("https://api.example.com", verify=False)   # SSL disabled

result = eval(user_input)          # code injection
'''

def create_demo():
    path = "demo_vulnerable.py"
    with open(path, 'w') as f:
        f.write(DEMO_CODE)
    print(f"  Demo file created: {path}")
    return path


# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Secure Code Review Tool — static security analysis for Python"
    )
    parser.add_argument("file", nargs="?",
                        help="Python file to scan (omit to scan built-in demo)")
    parser.add_argument("--output",   type=str,
                        help="Save report to this text file")
    parser.add_argument("--severity", choices=["high", "medium", "low"],
                        help="Show only findings of this severity level")
    parser.add_argument("--demo",     action="store_true",
                        help="Create and scan a demo vulnerable file")
    args = parser.parse_args()

    target = args.file

    if args.demo or not target:
        print("\n  No file specified — creating and scanning demo_vulnerable.py\n")
        target = create_demo()

    if not os.path.isfile(target):
        print(f"  ERROR: File not found: {target}")
        sys.exit(1)

    print(f"\n  Scanning: {target} ...\n")
    report = scan_file(target)
    print_report(report, severity_filter=args.severity)

    if args.output:
        save_report(report, args.output)
