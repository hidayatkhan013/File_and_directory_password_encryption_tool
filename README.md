# 🔐 FolderVault

**FolderVault** is a simple Windows desktop tool that encrypts and decrypts whole folders with a password. It uses AES-256-GCM with scrypt key derivation.

Developed by Hidayat Ur Rehman.

## Features
- Encrypt or decrypt a folder and all its sub-folders in one click
- AES-256-GCM, streamed in 1 MB chunks, so large files are fine
- scrypt key derivation with a unique random salt per file
- Tamper and truncation detection
- Safe writes: the original is deleted only after the encrypted file is written and synced
- Responsive GUI with progress bar, cancel button and a per-file error report
- Can still decrypt files from older versions (Fernet / PBKDF2 format)

## Download
Get the latest `FolderVault.exe` from the [Releases](../../releases) page, or from the **Actions** tab (build artifacts).

## Usage
1. Click **Browse** and choose a folder.
2. Enter a password (and confirm it when encrypting).
3. Click **Encrypt Directory** or **Decrypt Directory**.

Files become `name.ext.encrypted`; decrypting restores the original name.

> ⚠️ **There is no password recovery.** If you forget the password, your data cannot be restored. Back up important files before encrypting.

## Run from source
```bash
pip install -r requirements.txt
python File_and_directory_password_encryption_tool_code.py
```

## Build the EXE
```bash
pip install pyinstaller
pyinstaller --onefile --windowed --name FolderVault --version-file versionfile.txt File_and_directory_password_encryption_tool_code.py
```
GitHub Actions does this automatically on each push. Push a tag such as `v1.0.0` to publish a release.

## Tests
```bash
pip install pytest
python -m pytest
```

## File format (v2)
`"FDE2" | log2(N) | salt(16) | nonce_prefix(8) | [len(4) | AES-GCM chunk]...`

The last chunk is flagged in the authenticated data, so truncation is detected.

## Contributing
Contributions are welcome. Open an issue or pull request.

## License
See [LICENSE](LICENSE).
