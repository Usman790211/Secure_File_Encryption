"""
Secure File Encryption and Decryption System
=============================================
Uses AES-256-GCM symmetric encryption with PBKDF2 key derivation.

Author: InfoSec Project
Date: 2026
"""

import os
import sys
import struct
import hashlib
import getpass
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidTag
except ImportError:
    print("Error: Missing dependency. Run: pip install cryptography")
    sys.exit(1)


# ─────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────
SALT_SIZE       = 32        # bytes – random salt for PBKDF2
NONCE_SIZE      = 12        # bytes – GCM nonce (96-bit)
KEY_SIZE        = 32        # bytes – AES-256
ITERATIONS      = 600_000   # PBKDF2 iterations (NIST recommended ≥ 600 000)
MAGIC_HEADER    = b"SFEDS\x01"   # 6-byte magic to identify our files
ENCRYPTED_EXT   = ".enc"


# ─────────────────────────────────────────────
# Core crypto helpers
# ─────────────────────────────────────────────

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path: str, password: str) -> str:
    """
    Encrypt a file and save it with .enc extension.

    Encrypted file layout:
      [MAGIC_HEADER (6 B)] [SALT (32 B)] [NONCE (12 B)] [CIPHERTEXT + GCM TAG]

    Returns the path of the encrypted file.
    """
    input_path = Path(input_path)
    if not input_path.exists():
        raise FileNotFoundError(f"File not found: {input_path}")

    # Read plaintext
    plaintext = input_path.read_bytes()

    # Generate random salt and nonce
    salt  = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    # Derive key and encrypt
    key        = derive_key(password, salt)
    aesgcm     = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)   # None = no AAD

    # Write output
    output_path = input_path.with_suffix(input_path.suffix + ENCRYPTED_EXT)
    with open(output_path, "wb") as f:
        f.write(MAGIC_HEADER)
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    return str(output_path)


def decrypt_file(input_path: str, password: str) -> str:
    """
    Decrypt a file previously encrypted by encrypt_file().

    Returns the path of the decrypted file.
    Raises ValueError on wrong password or corrupted data.
    """
    input_path = Path(input_path)
    if not input_path.exists():
        raise FileNotFoundError(f"File not found: {input_path}")

    with open(input_path, "rb") as f:
        raw = f.read()

    # Validate magic header
    header_len = len(MAGIC_HEADER)
    if raw[:header_len] != MAGIC_HEADER:
        raise ValueError("Not a valid encrypted file (bad header).")

    # Parse fields
    offset     = header_len
    salt       = raw[offset : offset + SALT_SIZE];   offset += SALT_SIZE
    nonce      = raw[offset : offset + NONCE_SIZE];  offset += NONCE_SIZE
    ciphertext = raw[offset:]

    # Derive key and decrypt
    key    = derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Incorrect password or file is corrupted.")

    # Determine output filename (strip .enc extension)
    if input_path.suffix == ENCRYPTED_EXT:
        output_path = input_path.with_suffix("")
    else:
        output_path = input_path.with_suffix(".decrypted" + input_path.suffix)

    # Avoid overwriting the original file
    if output_path.exists():
        output_path = output_path.with_stem(output_path.stem + "_decrypted")

    output_path.write_bytes(plaintext)
    return str(output_path)


# ─────────────────────────────────────────────
# CLI Interface
# ─────────────────────────────────────────────

def print_banner():
    banner = """
╔══════════════════════════════════════════════════╗
║   Secure File Encryption & Decryption System     ║
║   Algorithm: AES-256-GCM  |  KDF: PBKDF2-SHA256  ║
╚══════════════════════════════════════════════════╝
"""
    print(banner)


def get_password(confirm: bool = False) -> str:
    """Prompt for a password, with optional confirmation."""
    while True:
        pwd = getpass.getpass("Enter password: ")
        if not pwd:
            print("Password cannot be empty. Try again.")
            continue
        if confirm:
            pwd2 = getpass.getpass("Confirm password: ")
            if pwd != pwd2:
                print("Passwords do not match. Try again.")
                continue
        return pwd


def main():
    print_banner()

    print("Choose an action:")
    print("  [1] Encrypt a file")
    print("  [2] Decrypt a file")
    print("  [3] Exit")

    choice = input("\nEnter choice (1/2/3): ").strip()

    if choice == "3":
        print("Goodbye.")
        return

    if choice not in ("1", "2"):
        print("Invalid choice.")
        return

    file_path = input("Enter file path: ").strip().strip('"').strip("'")

    if choice == "1":
        # Encrypt
        password = get_password(confirm=True)
        try:
            print(f"\nEncrypting '{file_path}' …  (this may take a moment)")
            out = encrypt_file(file_path, password)
            print(f"\n✅  Success! Encrypted file saved as:\n    {out}")
            print("\nIMPORTANT: Keep your password safe. Without it, decryption is impossible.")
        except FileNotFoundError as e:
            print(f"\n❌  Error: {e}")
        except Exception as e:
            print(f"\n❌  Encryption failed: {e}")

    elif choice == "2":
        # Decrypt
        password = get_password(confirm=False)
        try:
            print(f"\nDecrypting '{file_path}' …")
            out = decrypt_file(file_path, password)
            print(f"\n✅  Success! Decrypted file saved as:\n    {out}")
        except FileNotFoundError as e:
            print(f"\n❌  Error: {e}")
        except ValueError as e:
            print(f"\n❌  {e}")
        except Exception as e:
            print(f"\n❌  Decryption failed: {e}")


if __name__ == "__main__":
    main()
