"""Password-based file encryption and decryption using Fernet."""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import sys
import tempfile
from getpass import getpass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
PBKDF2_ITERATIONS = 600_000
KEY_LENGTH = 32


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from a password and salt."""
    if not password:
        raise ValueError("Password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file, reading it in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_atomically(destination: Path, data: bytes) -> None:
    """Write data only after processing succeeds; never leave partial output."""
    destination = destination.resolve()
    if destination.exists():
        raise FileExistsError(f"Output already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    created_destination = False

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            delete=False,
        ) as temp:
            temp_path = Path(temp.name)
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())

        # Exclusive creation prevents overwriting an existing output file.
        with destination.open("xb") as output:
            created_destination = True
            with temp_path.open("rb") as source:
                while chunk := source.read(1024 * 1024):
                    output.write(chunk)
    except Exception:
        # Remove only a destination file that this operation successfully created.
        if created_destination:
            try:
                destination.unlink()
            except OSError:
                pass
        raise
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass


def encrypt_file(source: Path, destination: Path, password: str) -> None:
    """Encrypt a file; format is 16-byte salt followed by Fernet token."""
    if not source.is_file():
        raise FileNotFoundError(f"Input file not found: {source}")
    if source.resolve() == destination.resolve():
        raise ValueError("Input and output paths must be different.")
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    plaintext = source.read_bytes()
    token = Fernet(key).encrypt(plaintext)
    _write_atomically(destination, salt + token)


def decrypt_file(source: Path, destination: Path, password: str) -> None:
    """Decrypt a file. Invalid passwords never create the destination."""
    if not source.is_file():
        raise FileNotFoundError(f"Input file not found: {source}")
    if source.resolve() == destination.resolve():
        raise ValueError("Input and output paths must be different.")
    encrypted = source.read_bytes()
    if len(encrypted) <= SALT_SIZE:
        raise ValueError("Encrypted file is too short or has an invalid format.")
    salt, token = encrypted[:SALT_SIZE], encrypted[SALT_SIZE:]
    key = derive_key(password, salt)
    # Authentication/decryption completes before the destination is written.
    plaintext = Fernet(key).decrypt(token)
    _write_atomically(destination, plaintext)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Encrypt and decrypt files using password-derived Fernet keys."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("encrypt", "decrypt"):
        command = commands.add_parser(name, help=f"{name.capitalize()} a file")
        command.add_argument("input", type=Path, help="Input file path")
        command.add_argument("output", type=Path, help="Output file path")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    password = getpass("Enter password: ")
    if args.command == "encrypt":
        confirm = getpass("Confirm password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1
        try:
            encrypt_file(args.input, args.output, password)
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"File encrypted successfully: {args.output}")
        return 0

    try:
        decrypt_file(args.input, args.output, password)
    except InvalidToken:
        print(
            "Decryption failed: wrong password or file authentication failed. "
            "No output was created.",
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"File decrypted successfully: {args.output}")
    print(f"SHA-256: {sha256_file(args.output)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
