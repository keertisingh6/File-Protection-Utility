import hashlib
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import InvalidToken

from file_protection import decrypt_file, encrypt_file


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

    def test_image_file_round_trip_and_hash(self):
        # Small PNG byte sample; image decoding is not needed for file encryption.
        png_bytes = bytes.fromhex(
            "89504e470d0a1a0a0000000d494844520000000100000001"
            "08060000001f15c4890000000b49444154789c636000020000"
            "050001a5f645400000000049454e44ae426082"
        )
        self.assert_round_trip("sample.png", png_bytes)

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
