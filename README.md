# File Protection Utility

A command-line utility that encrypts and decrypts files using a password. It uses the
`cryptography` library's Fernet authenticated-encryption implementation; it does not
implement a custom encryption algorithm.

## Features

- Derives a 32-byte Fernet key from a password using PBKDF2-HMAC-SHA256.
- Uses a fresh random 16-byte salt and 600,000 PBKDF2 iterations for each encryption.
- Stores the salt at the beginning of the encrypted file.
- Supports arbitrary file types, including text files and images.
- Rejects an incorrect password or modified ciphertext without creating a decrypted output.
- Refuses to overwrite an existing output file.
- Includes SHA-256 checks and automated tests.

## Requirements

- Python 3.10 or newer
- pip

## Installation

```bash
git clone https://github.com/keertisingh6/File-Protection-Utility.git
cd File-Protection-Utility
python -m venv .venv
```

Activate the environment:

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

**macOS/Linux**
```bash
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

Encrypt a file:

```bash
python file_protection.py encrypt sample.txt sample.txt.enc
```

The utility prompts for a password and confirmation. The encrypted file contains:

```
[16-byte random salt][Fernet token]
```

Decrypt it:

```bash
python file_protection.py decrypt sample.txt.enc sample-restored.txt
```

Enter the same password used during encryption. On success, the program prints the
SHA-256 digest of the restored file. A wrong password or tampered encrypted file
produces an authentication error and no restored output.

The output path must not already exist. Choose a new filename for each operation.

## How it works

1. Generate a random 16-byte salt with the operating system's secure random source.
2. Derive a 32-byte key using PBKDF2HMAC with SHA-256 and 600,000 iterations.
3. URL-safe Base64 encode the derived key to the format Fernet expects.
4. Encrypt the file bytes with Fernet and prepend the salt to the resulting token.
5. For decryption, read the salt, derive the same key from the entered password, and
   authenticate/decrypt the Fernet token.
6. Only after successful authentication is the decrypted data written to the output.
   Fernet raises `InvalidToken` for an incorrect key or invalid token.

Fernet provides authenticated encryption: it detects modifications to the ciphertext.
The password and derived key are never hard-coded or saved by this program.

## Tests and SHA-256 verification

Run the automated test suite:

```bash
python -m unittest discover -s tests -v
```

The tests create temporary sample files locally (a text file and a minimal PNG image),
encrypt and decrypt them, and compare the original and restored bytes and SHA-256
digests. They also verify that a wrong password does not create an output file and
that existing files are not overwritten.

To manually compare hashes on Windows PowerShell:

```powershell
Get-FileHash .\sample.txt -Algorithm SHA256
Get-FileHash .\sample-restored.txt -Algorithm SHA256
```

The two SHA-256 values should be identical. Repeat with an image file, for example
`sample.png` and `sample-restored.png`.

The automated tests use fixed sample text and a generated 1x1 PNG. Their expected
original/restored SHA-256 comparisons are:

| Test file | Original SHA-256 | Restored SHA-256 |
|---|---|---|
| `sample.txt` | `f97775adf141845356b39c6337c63020d7e2c751ff410a60f39026f9e2eb5eb8` | `f97775adf141845356b39c6337c63020d7e2c751ff410a60f39026f9e2eb5eb8` |
| `sample.png` | `b1ff9c8ea3a780bad09b346c423d2d0e46815926879b18e841d928376a946640` | `b1ff9c8ea3a780bad09b346c423d2d0e46815926879b18e841d928376a946640` |

The test suite calculates both digests after decryption and asserts that the hashes
and file bytes match.

No private or personal files are included in this repository. Use your own test files
locally; do not commit sensitive originals or decrypted copies.

## Limitations

- A lost password cannot be recovered; without it, the file cannot be decrypted.
- Anyone who obtains both the encrypted file and the password can decrypt it.
- The salt is not secret and is stored with the encrypted data.
- This is a small educational utility, not a full disk-encryption or enterprise key-management system.

## License

MIT
