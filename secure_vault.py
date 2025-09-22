"""
Secure File Vault (single-file Python implementation)

Features
- User register / login with password hashing (PBKDF2-HMAC-SHA256 + salt)
- Optional 2FA using TOTP (pyotp) with QR code image
- End-to-end file encryption using AES-GCM (cryptography.hazmat.primitives.ciphers.aead.AESGCM)
- File integrity via AES-GCM and SHA-256 fingerprint stored in DB
- Files stored encrypted in ./vault_files/
- SQLite database (vault.db) to store users and file metadata

Dependencies
- cryptography
- pyotp
- qrcode
- pillow

Install: pip install cryptography pyotp qrcode pillow

Usage (CLI)
1. python secure_vault.py register <username>
2. python secure_vault.py login <username>
   - Once logged in you get an interactive prompt: upload, download, list, delete, logout

Notes on security
- Passwords are not stored; only PBKDF2-derived verifier (salt + key) is stored.
- Each file uses a random salt and nonce; key is derived using the user's password + per-file salt.
- AES-GCM provides confidentiality + integrity; we also store a SHA-256 fingerprint of plaintext for quick verification.
- 2FA is TOTP-based (RFC6238). If enabled, the user receives a QR code file to scan with an authenticator app.

This is an educational, minimal project. For production use, review threat model, secrets handling, key rotation, and hardened storage.

"""

import os
import sys
import sqlite3
import getpass
import base64
import hashlib
import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import secrets

# Optional 2FA libs
try:
    import pyotp
    import qrcode
    HAS_2FA = True
except Exception:
    HAS_2FA = False

DB_PATH = 'vault.db'
VAULT_DIR = Path('vault_files')
VAULT_DIR.mkdir(exist_ok=True)

# ----------------- Database helpers -----------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
                 username TEXT PRIMARY KEY,
                 salt BLOB,
                 pw_hash BLOB,
                 totp_secret TEXT,
                 twofa_enabled INTEGER DEFAULT 0
                 )''')
    c.execute('''CREATE TABLE IF NOT EXISTS files (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 owner TEXT,
                 filename TEXT,
                 stored_path TEXT,
                 file_salt BLOB,
                 nonce BLOB,
                 sha256 TEXT,
                 FOREIGN KEY(owner) REFERENCES users(username)
                 )''')
    conn.commit()
    conn.close()

# ----------------- Crypto helpers -------------------
def derive_key(password: bytes, salt: bytes, iterations: int = 200_000, length: int = 32) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=iterations,
        backend=default_backend()
    )
    return kdf.derive(password)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

# ----------------- User management ------------------
def register(username: str):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT username FROM users WHERE username=?', (username,))
    if c.fetchone():
        print('User already exists')
        conn.close()
        return
    password = getpass.getpass('Choose a password: ').encode()
    password2 = getpass.getpass('Repeat password: ').encode()
    if password != password2:
        print('Passwords do not match')
        conn.close()
        return
    salt = secrets.token_bytes(16)
    # store a password verifier: pbkdf2(password, salt)
    pw_hash = derive_key(password, salt)
    totp_secret = None
    twofa_enabled = 0
    if HAS_2FA:
        ans = input('Enable 2FA (TOTP) now? [y/N]: ').strip().lower()
        if ans == 'y':
            totp_secret = pyotp.random_base32()
            twofa_enabled = 1
            uri = pyotp.totp.TOTP(totp_secret).provisioning_uri(name=username, issuer_name='SecureFileVault')
            qr = qrcode.make(uri)
            qr_path = f'qr_{username}.png'
            qr.save(qr_path)
            print(f'2FA QR code saved to {qr_path}. Scan it with Google Authenticator / Authy.')
            print('If you cannot scan, use this secret in your app:', totp_secret)
    c.execute('INSERT INTO users (username, salt, pw_hash, totp_secret, twofa_enabled) VALUES (?, ?, ?, ?, ?)',
              (username, salt, pw_hash, totp_secret, twofa_enabled))
    conn.commit()
    conn.close()
    print('Registration successful')

def verify_password(username: str, password: bytes) -> bool:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT salt, pw_hash FROM users WHERE username=?', (username,))
    row = c.fetchone()
    conn.close()
    if not row:
        return False
    salt, pw_hash = row
    try:
        # derive and compare
        derived = derive_key(password, salt)
        return secrets.compare_digest(derived, pw_hash)
    except Exception:
        return False

def get_user_2fa(username: str):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT totp_secret, twofa_enabled FROM users WHERE username=?', (username,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None, 0
    return row[0], row[1]

# ----------------- File operations ------------------

def upload_file(username: str, password: bytes, src_path: str, stored_name: str = None):
    if not os.path.exists(src_path):
        print('Source file does not exist')
        return
    with open(src_path, 'rb') as f:
        plaintext = f.read()
    file_salt = secrets.token_bytes(16)
    key = derive_key(password, file_salt)
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)  # 96-bit recommended for GCM
    ct = aesgcm.encrypt(nonce, plaintext, None)
    if not stored_name:
        stored_name = os.path.basename(src_path) + '.enc'
    stored_path = VAULT_DIR / f'{username}__{stored_name}'
    with open(stored_path, 'wb') as f:
        f.write(ct)
    sha = sha256_hex(plaintext)
    # store metadata in DB
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('INSERT INTO files (owner, filename, stored_path, file_salt, nonce, sha256) VALUES (?, ?, ?, ?, ?, ?)',
              (username, stored_name, str(stored_path), file_salt, nonce, sha))
    conn.commit()
    conn.close()
    print('File uploaded and encrypted successfully')


def list_files(username: str):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT id, filename, stored_path, sha256 FROM files WHERE owner=?', (username,))
    rows = c.fetchall()
    conn.close()
    if not rows:
        print('No files')
        return
    print('Files:')
    for r in rows:
        print(f'ID: {r[0]}  Name: {r[1]}  Path: {r[2]}  SHA256: {r[3]}')


def download_file(username: str, password: bytes, file_id: int, out_path: str = None):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT filename, stored_path, file_salt, nonce, sha256 FROM files WHERE id=? AND owner=?', (file_id, username))
    row = c.fetchone()
    conn.close()
    if not row:
        print('File not found')
        return
    filename, stored_path, file_salt, nonce, sha = row
    stored_path = Path(stored_path)
    if not stored_path.exists():
        print('Stored file missing on disk')
        return
    ct = stored_path.read_bytes()
    key = derive_key(password, file_salt)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ct, None)
    except Exception as e:
        print('Decryption failed: wrong password or corrupted file')
        return
    if sha != sha256_hex(plaintext):
        print('Warning: SHA mismatch — file integrity suspicious')
    if not out_path:
        out_path = f'download_{filename.replace(".enc","")}'
    with open(out_path, 'wb') as f:
        f.write(plaintext)
    print('File decrypted and written to', out_path)


def delete_file(username: str, file_id: int):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT stored_path FROM files WHERE id=? AND owner=?', (file_id, username))
    row = c.fetchone()
    if not row:
        print('File not found')
        conn.close()
        return
    stored_path = Path(row[0])
    if stored_path.exists():
        stored_path.unlink()
    c.execute('DELETE FROM files WHERE id=? AND owner=?', (file_id, username))
    conn.commit()
    conn.close()
    print('File removed')

# ----------------- Interactive shell after login -----------------

def interactive_shell(username: str, password: bytes):
    print(f'Welcome, {username}! Type help for commands.')
    while True:
        cmd = input('> ').strip().split()
        if not cmd:
            continue
        if cmd[0] in ('exit', 'logout', 'quit'):
            print('Goodbye')
            break
        elif cmd[0] == 'help':
            print('Commands: upload <src> [stored_name], download <file_id> [out_path], list, delete <file_id>, logout')
        elif cmd[0] == 'upload':
            if len(cmd) < 2:
                print('usage: upload <src> [stored_name]')
                continue
            src = cmd[1]
            stored = cmd[2] if len(cmd) > 2 else None
            upload_file(username, password, src, stored)
        elif cmd[0] == 'list':
            list_files(username)
        elif cmd[0] == 'download':
            if len(cmd) < 2:
                print('usage: download <file_id> [out_path]')
                continue
            fid = int(cmd[1])
            out = cmd[2] if len(cmd) > 2 else None
            download_file(username, password, fid, out)
        elif cmd[0] == 'delete':
            if len(cmd) < 2:
                print('usage: delete <file_id>')
                continue
            fid = int(cmd[1])
            delete_file(username, fid)
        else:
            print('Unknown command')

# ----------------- CLI entrypoint -----------------

def login(username: str):
    password = getpass.getpass('Password: ').encode()
    if not verify_password(username, password):
        print('Invalid username or password')
        return
    totp_secret, twofa = get_user_2fa(username)
    if twofa and HAS_2FA:
        code = input('2FA code: ').strip()
        if not pyotp.TOTP(totp_secret).verify(code):
            print('Invalid 2FA code')
            return
    print('Login successful')
    interactive_shell(username, password)


# ----------------- Argument parsing -----------------

def main():
    init_db()
    parser = argparse.ArgumentParser(description='Secure File Vault - CLI')
    sub = parser.add_subparsers(dest='cmd')
    sub.required = True
    sub.add_parser('init', help='Initialize DB and folders')
    reg = sub.add_parser('register', help='Register new user')
    reg.add_argument('username')
    lg = sub.add_parser('login', help='Login')
    lg.add_argument('username')

    args = parser.parse_args()
    if args.cmd == 'init':
        init_db()
        VAULT_DIR.mkdir(exist_ok=True)
        print('Initialized')
    elif args.cmd == 'register':
        register(args.username)
    elif args.cmd == 'login':
        login(args.username)

if __name__ == '__main__':
    main()
