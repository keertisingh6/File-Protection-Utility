import hashlib
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from cryptography.fernet import InvalidToken

from file_protection import decrypt_file, encrypt_file


def make_sample_png() -> bytes:
    """Create a valid 1x1 RGB PNG without requiring an image dependency."""
    def chunk(chunk_type: bytes, data: bytes) -> bytes:
        payload = chunk_type + data
        checksum = zlib.crc32(payload) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + payload + struct.pack(">I", checksum)

    signature = b"\x89PNG\r\n\x1a\n"
    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    image_data = zlib.compress(b"\x00\xff\x00\x00")
    return (
        signature
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", image_data)
        + chunk(b"IEND", b"")
    )


class FileProtectionTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_directory.name)
        self.password = "test-password-for-unit-tests"

    def tearDown(self):
        self.temp_directory.cleanup()

    def assert_round_trip(self, filename: str, content: bytes) -> None:
        original = self.root / filename
        encrypted = self.root / f"{filename}.enc"
        restored = self.root / f"{filename}.restored"
        original.write_bytes(content)

        encrypt_file(original, encrypted, self.password)
        self.assertTrue(encrypted.exists())
        decrypt_file(encrypted, restored, self.password)

        original_hash = hashlib.sha256(original.read_bytes()).hexdigest()
        restored_hash = hashlib.sha256(restored.read_bytes()).hexdigest()
        self.assertEqual(original_hash, restored_hash)
        self.assertEqual(original.read_bytes(), restored.read_bytes())

    def test_text_file_round_trip_and_hash(self):
        self.assert_round_trip(
            "sample.txt",
            b"File Protection Utility sample text.\nSecond line.\n",
        )

    def test_valid_png_image_round_trip_and_hash(self):
        self.assert_round_trip("sample.png", make_sample_png())

    def test_wrong_password_does_not_create_output(self):
        original = self.root / "private.txt"
        encrypted = self.root / "private.txt.enc"
        restored = self.root / "must_not_be_created.txt"
        original.write_text("private test content", encoding="utf-8")
        encrypt_file(original, encrypted, self.password)

        with self.assertRaises(InvalidToken):
            decrypt_file(encrypted, restored, "wrong-password")

        self.assertFalse(restored.exists())

    def test_existing_output_is_not_overwritten(self):
        original = self.root / "original.txt"
        encrypted = self.root / "original.txt.enc"
        output = self.root / "already_exists.txt"
        original.write_text("sample", encoding="utf-8")
        encrypt_file(original, encrypted, self.password)
        output.write_text("keep this content", encoding="utf-8")

        with self.assertRaises(FileExistsError):
            decrypt_file(encrypted, output, self.password)

        self.assertEqual(output.read_text(encoding="utf-8"), "keep this content")

    def test_each_encryption_uses_a_new_salt(self):
        original = self.root / "same.txt"
        first_encrypted = self.root / "first.enc"
        second_encrypted = self.root / "second.enc"
        original.write_text("same plaintext", encoding="utf-8")

        encrypt_file(original, first_encrypted, self.password)
        encrypt_file(original, second_encrypted, self.password)

        self.assertNotEqual(
            first_encrypted.read_bytes()[:16],
            second_encrypted.read_bytes()[:16],
        )


if __name__ == "__main__":
    unittest.main()
