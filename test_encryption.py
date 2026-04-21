"""
test_encryption.py
------------------
Automated tests for the Secure File Encryption and Decryption System.
Run with:  python test_encryption.py
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from encrypt_decrypt import encrypt_file, decrypt_file, derive_key, SALT_SIZE

class TestEncryptionSystem(unittest.TestCase):

    def setUp(self):
        """Create a temporary directory for test files."""
        self.test_dir = tempfile.mkdtemp()

    def _write(self, filename: str, content: bytes) -> str:
        path = os.path.join(self.test_dir, filename)
        with open(path, "wb") as f:
            f.write(content)
        return path

    # ── Key Derivation ─────────────────────────────────────────────────
    def test_key_length(self):
        """Derived key must be exactly 32 bytes (AES-256)."""
        key = derive_key("test_password", os.urandom(SALT_SIZE))
        self.assertEqual(len(key), 32)

    def test_different_salts_produce_different_keys(self):
        """Same password + different salts → different keys."""
        k1 = derive_key("password", os.urandom(SALT_SIZE))
        k2 = derive_key("password", os.urandom(SALT_SIZE))
        self.assertNotEqual(k1, k2)

    def test_same_salt_produces_same_key(self):
        """Deterministic: same password + same salt → same key."""
        salt = os.urandom(SALT_SIZE)
        self.assertEqual(derive_key("pw", salt), derive_key("pw", salt))

    # ── Round-Trip ─────────────────────────────────────────────────────
    def test_encrypt_decrypt_text_file(self):
        """Encrypt then decrypt a text file → original content restored."""
        original = b"Hello, this is a secret message!"
        path = self._write("secret.txt", original)

        enc_path = encrypt_file(path, "strongP@ssw0rd")
        dec_path = decrypt_file(enc_path, "strongP@ssw0rd")

        with open(dec_path, "rb") as f:
            recovered = f.read()
        self.assertEqual(recovered, original)

    def test_encrypt_decrypt_binary_file(self):
        """Round-trip with arbitrary binary data."""
        original = os.urandom(4096)
        path = self._write("data.bin", original)

        enc_path = encrypt_file(path, "binary_test_pass")
        dec_path = decrypt_file(enc_path, "binary_test_pass")

        with open(dec_path, "rb") as f:
            recovered = f.read()
        self.assertEqual(recovered, original)

    def test_empty_file(self):
        """Empty file should encrypt and decrypt without errors."""
        path = self._write("empty.txt", b"")
        enc_path = encrypt_file(path, "pw")
        dec_path = decrypt_file(enc_path, "pw")
        with open(dec_path, "rb") as f:
            self.assertEqual(f.read(), b"")

    # ── Security ───────────────────────────────────────────────────────
    def test_wrong_password_raises_error(self):
        """Decryption with wrong password must raise ValueError."""
        path = self._write("msg.txt", b"confidential data")
        enc_path = encrypt_file(path, "correct_password")
        with self.assertRaises(ValueError):
            decrypt_file(enc_path, "wrong_password")

    def test_tampered_ciphertext_raises_error(self):
        """Modifying encrypted bytes must cause decryption to fail (GCM integrity)."""
        path = self._write("msg2.txt", b"sensitive info")
        enc_path = encrypt_file(path, "testpass")

        with open(enc_path, "r+b") as f:
            f.seek(-5, 2)           # 5 bytes from end
            f.write(b"\x00\x00\x00\x00\x00")   # flip bytes

        with self.assertRaises(ValueError):
            decrypt_file(enc_path, "testpass")

    def test_unique_nonces_per_encryption(self):
        """Each encryption of the same file produces a different ciphertext (random nonce)."""
        path = self._write("nonce_test.txt", b"same content")
        enc1 = encrypt_file(path, "pw")
        # Rename so second call uses a fresh name
        import shutil
        path2 = self._write("nonce_test2.txt", b"same content")
        enc2 = encrypt_file(path2, "pw")

        with open(enc1, "rb") as f1, open(enc2, "rb") as f2:
            self.assertNotEqual(f1.read(), f2.read())

    def test_invalid_file_header(self):
        """File with bad magic header must raise ValueError."""
        path = self._write("bad.enc", b"this is not a valid encrypted file at all")
        with self.assertRaises(ValueError):
            decrypt_file(path, "anypassword")

    # ── File Handling ──────────────────────────────────────────────────
    def test_missing_file_raises_error(self):
        """Encrypting a non-existent file must raise FileNotFoundError."""
        with self.assertRaises(FileNotFoundError):
            encrypt_file("/nonexistent/path/file.txt", "pw")

    def test_encrypted_file_has_enc_extension(self):
        """Encrypted output file name should end with .enc."""
        path = self._write("doc.txt", b"content")
        enc_path = encrypt_file(path, "pw")
        self.assertTrue(enc_path.endswith(".enc"))


if __name__ == "__main__":
    print("=" * 55)
    print("  Secure File Encryption System – Test Suite")
    print("=" * 55)
    unittest.main(verbosity=2)
