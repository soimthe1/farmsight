"""
Release check: would publishing this repository leak anything private?

Scans every file git would commit (tracked + untracked-but-not-ignored) for:
  - private paths that must never be committed (brand.local, config/local, docs/local, .env, data)
  - files that are tracked although .gitignore now ignores them
  - e-mail addresses (except example.com/org/net and noreply addresses)
  - IPv4 addresses (except loopback 127.0.0.0/8, 0.0.0.0 and the RFC 5737 documentation ranges)
  - secrets by their shape: private-key blocks, GitHub / AWS / Slack / Google / OpenAI-style tokens, JSON web
    tokens, and connection strings with a real password (user:password@host; placeholders are fine)
  - your own forbidden words: config/local/release-words.txt, one regex per line, case-
    insensitive (git-ignored, so this script itself carries no organisation detail)
PNG files are checked through their text chunks (tEXt/zTXt/iTXt: author, software, comments);
other binaries (PDF, JPEG) as raw bytes. Text drawn into pixels cannot be read: screenshots are
masked by scripts/screenshots.mjs and still need one look by a person.

Exit 0 = ready, 1 = not ready.
Usage: python scripts/release_check.py [--files PATH ...]
"""
from __future__ import annotations

import argparse
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORDS_FILE = ROOT / "config" / "local" / "release-words.txt"

PRIVATE_PATHS = re.compile(
    r"(^|/)(branding/brand\.local|config/local|docs/local|data)(/|$)"
    r"|(^|/)\.env(\.[^/]*)?$"
)
ALLOWED_ENV = re.compile(r"(^|/)\.env(\.[a-z]+)?\.example$")
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
EMAIL_OK = re.compile(rb"@(example\.(com|org|net)|users\.noreply\.github\.com|anthropic\.com)$|^noreply@", re.I)
IPV4 = re.compile(rb"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
IP_OK = ("0.0.0.0", "255.255.255.255")
IP_OK_PREFIXES = ("127.", "192.0.2.", "198.51.100.", "203.0.113.")  # loopback + RFC 5737 documentation
# Secrets recognised by their shape, wherever they appear (also in lock files and requirements).
SECRETS = [
    ("private key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("GitHub token", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("AWS access key", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("API secret key", re.compile(rb"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}")),
    ("JSON web token", re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
]
# scheme://user:password@host - flagged unless the password is clearly a placeholder.
CONN_PASSWORD = re.compile(rb"[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@'\"<>]+:([^\s@'\"/]{3,})@[A-Za-z0-9.\[-]")
PLACEHOLDER = re.compile(rb"^(?:<.*>|\$\{?.*|\{.*\}|%.*|\*+|x+|\.+|password|pass|passwd|secret|change[-_]?me|pwd|user|"
                         rb"your[-_]?password|example|redacted)$", re.I)
PNG_SIGNATURE = bytes([0x89]) + b"PNG\r\n\x1a\n"
NUL = bytes([0])
# Generated files where version strings look like IPs and authors' e-mails appear.
SKIP_CONTENT = re.compile(r"(^|/)(package-lock\.json|requirements\.txt)$")
SELF = "scripts/release_check.py"


def git(*args: str) -> list[str]:
    out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line]


def candidate_files() -> list[str]:
    return sorted(set(git("ls-files", "--cached", "--others", "--exclude-standard")))


def load_words() -> list[re.Pattern]:
    if not WORDS_FILE.is_file():
        return []
    words = []
    for line in WORDS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            words.append(re.compile(line.encode("utf-8"), re.I))
    return words


def is_ok_ip(ip: bytes) -> bool:
    text = ip.decode()
    if any(int(part) > 255 for part in text.split(".")):
        return True  # not an address (a version or a list of numbers)
    return text in IP_OK or text.startswith(IP_OK_PREFIXES)


def png_text(data: bytes) -> bytes:
    """Text stored in a PNG's metadata chunks; the compressed pixel data is skipped."""
    out, pos = [], len(PNG_SIGNATURE)
    while pos + 8 <= len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        if kind == b"tEXt":
            out.append(body.replace(NUL, b": "))
        elif kind == b"zTXt":
            key, _, rest = body.partition(NUL)
            out.append(key + b": " + zlib.decompress(rest[1:]))
        elif kind == b"iTXt":
            key, _, rest = body.partition(NUL)
            compressed, rest = rest[0], rest[2:]
            _lang, _, rest = rest.partition(NUL)
            _translated, _, text = rest.partition(NUL)
            out.append(key + b": " + (zlib.decompress(text) if compressed else text))
        pos += 12 + length
    return b"\n".join(out)


def scan(paths: list[str], words: list[re.Pattern]) -> list[str]:
    problems = []
    for rel in paths:
        if PRIVATE_PATHS.search(rel) and not ALLOWED_ENV.search(rel):
            problems.append(f"{rel}: private path, must not be committed")
            continue
        path = ROOT / rel
        if not path.is_file() or rel == SELF:
            continue
        data = path.read_bytes()
        if data.startswith(PNG_SIGNATURE):
            data = png_text(data)
        for number, line in enumerate(data.split(b"\n"), 1):
            where = f"{rel}:{number}"
            for pattern in words:
                if pattern.search(line):
                    problems.append(f"{where}: forbidden word /{pattern.pattern.decode()}/")
            for name, pattern in SECRETS:
                if pattern.search(line):
                    problems.append(f"{where}: looks like a {name}")
            for match in CONN_PASSWORD.finditer(line):
                if not PLACEHOLDER.match(match.group(1)):
                    problems.append(f"{where}: connection string with a password")
            if SKIP_CONTENT.search(rel):
                continue
            for email in EMAIL.findall(line):
                if not EMAIL_OK.search(email):
                    problems.append(f"{where}: e-mail address {email.decode(errors='replace')}")
            for match in IPV4.finditer(line):
                if not is_ok_ip(match.group(0)):
                    problems.append(f"{where}: IP address {match.group(0).decode()}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="Would publishing this repository leak anything private?")
    parser.add_argument("--files", nargs="*", help="check these paths instead of the working tree")
    args = parser.parse_args()

    words = load_words()
    paths = args.files if args.files is not None else candidate_files()
    problems = scan(paths, words)
    tracked_but_ignored = git("ls-files", "--cached", "--ignored", "--exclude-standard")
    problems += [f"{p}: tracked although .gitignore ignores it (git rm --cached)" for p in tracked_but_ignored]

    if not words:
        print(f"note: {WORDS_FILE.relative_to(ROOT)} not found - only generic checks ran")
    for problem in problems:
        print(problem)
    print(f"{len(paths)} files checked, {len(words)} forbidden-word patterns.")
    if problems:
        print(f"NOT READY: {len(problems)} problem(s).")
        return 1
    print("Ready.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
