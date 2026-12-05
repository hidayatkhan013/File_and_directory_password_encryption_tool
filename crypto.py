"""Pure encryption logic (no GUI) - streaming AES-256-GCM with scrypt KDF.

File format (v2):
    magic "FDE2" | log2(N) (1 byte) | salt (16) | nonce_prefix (8)
    then repeated chunks: ciphertext_len (4, big endian) | ciphertext+tag
    Chunk nonce = nonce_prefix + chunk_index (4 bytes). The AAD of each chunk is
    b"\\x01" for the final chunk and b"\\x00" otherwise, which detects truncation
    and reordering.

Legacy v1 files (Fernet: 16-byte salt + token, PBKDF2 100k) can still be decrypted.
"""
import base64
import os
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

EXT = ".encrypted"
MAGIC = b"FDE2"
CHUNK = 1024 * 1024
LOG2_N = 15  # scrypt N = 32768 (r=8, p=1)
SALT_LEN = 16
PREFIX_LEN = 8


class WrongPasswordError(Exception):
    pass


class CryptoError(Exception):
    pass


def _derive(password: str, salt: bytes, log2n: int = LOG2_N) -> bytes:
    return Scrypt(salt=salt, length=32, n=2 ** log2n, r=8, p=1).derive(password.encode())


def _nonce(prefix: bytes, index: int) -> bytes:
    return prefix + struct.pack(">I", index)


def encrypt_file(path: str, password: str) -> str:
    """Encrypt `path` -> `path.encrypted`; remove the original only after success."""
    out_path = path + EXT
    tmp_path = out_path + ".tmp"
    salt = os.urandom(SALT_LEN)
    prefix = os.urandom(PREFIX_LEN)
    aes = AESGCM(_derive(password, salt))
    try:
        with open(path, "rb") as src, open(tmp_path, "wb") as dst:
            dst.write(MAGIC + bytes([LOG2_N]) + salt + prefix)
            index = 0
            block = src.read(CHUNK)
            while True:
                nxt = src.read(CHUNK)
                final = not nxt
                ct = aes.encrypt(_nonce(prefix, index), block, b"\x01" if final else b"\x00")
                dst.write(struct.pack(">I", len(ct)) + ct)
                if final:
                    break
                block, index = nxt, index + 1
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp_path, out_path)
        os.remove(path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    return out_path


def _decrypt_legacy(data: bytes, password: str) -> bytes:
    salt, token = data[:16], data[16:]
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    try:
        return Fernet(key).decrypt(token)
    except InvalidToken:
        raise WrongPasswordError("Wrong password or corrupted file.")


def decrypt_file(path: str, password: str) -> str:
    """Decrypt `path` (must end with .encrypted); remove it only after success."""
    if not path.endswith(EXT):
        raise CryptoError("Not an .encrypted file.")
    out_path = path[: -len(EXT)]
    tmp_path = out_path + ".tmp"
    try:
        with open(path, "rb") as src:
            head = src.read(len(MAGIC))
            if head != MAGIC:  # legacy format
                data = head + src.read()
                plain = _decrypt_legacy(data, password)
                with open(tmp_path, "wb") as dst:
                    dst.write(plain)
            else:
                hdr = src.read(1 + SALT_LEN + PREFIX_LEN)
                if len(hdr) != 1 + SALT_LEN + PREFIX_LEN:
                    raise CryptoError("Corrupted file header.")
                log2n, salt, prefix = hdr[0], hdr[1:1 + SALT_LEN], hdr[1 + SALT_LEN:]
                if not 10 <= log2n <= 20:
                    raise CryptoError("Unsupported KDF parameters.")
                aes = AESGCM(_derive(password, salt, log2n))
                with open(tmp_path, "wb") as dst:
                    index = 0
                    while True:
                        raw_len = src.read(4)
                        if len(raw_len) != 4:
                            raise CryptoError("File truncated.")
                        (n,) = struct.unpack(">I", raw_len)
                        if n > CHUNK + 16:
                            raise CryptoError("Corrupted chunk size.")
                        ct = src.read(n)
                        if len(ct) != n:
                            raise CryptoError("File truncated.")
                        at_end = src.peek(1) == b""
                        try:
                            pt = aes.decrypt(_nonce(prefix, index), ct, b"\x01" if at_end else b"\x00")
                        except InvalidTag:
                            raise WrongPasswordError("Wrong password or corrupted file.")
                        dst.write(pt)
                        if at_end:
                            break
                        index += 1
                    dst.flush()
                    os.fsync(dst.fileno())
        os.replace(tmp_path, out_path)
        os.remove(path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    return out_path


def list_files(directory: str, decrypt: bool) -> List[str]:
    """Files to process. Encrypt skips already-encrypted files; decrypt takes only them."""
    result = []
    for root, _, files in os.walk(directory):
        for name in files:
            is_enc = name.endswith(EXT)
            if is_enc == decrypt:
                result.append(os.path.join(root, name))
    return result


def process(
    files: List[str],
    password: str,
    decrypt: bool,
    on_progress: Optional[Callable[[int, int], None]] = None,
    is_cancelled: Callable[[], bool] = lambda: False,
    on_file: Optional[Callable[[str, Optional[str]], None]] = None,
) -> Tuple[int, List[Tuple[str, str]]]:
    """Run over files in parallel. Returns (ok_count, [(path, error)])."""
    fn = decrypt_file if decrypt else encrypt_file
    errors: List[Tuple[str, str]] = []
    ok = done = 0
    total = len(files)

    wrong_password = threading.Event()

    def work(p):
        if is_cancelled():
            return p, "Cancelled"
        if wrong_password.is_set():
            return p, "Skipped (wrong password)"
        try:
            fn(p, password)
            return p, None
        except WrongPasswordError as e:
            wrong_password.set()
            return p, str(e)
        except Exception as e:  # noqa: BLE001
            return p, str(e) or e.__class__.__name__

    # Decrypt: try the first file alone; a wrong password stops everything at once.
    if decrypt and files:
        p, err = work(files[0])
        if on_file:
            on_file(p, err)
        if err is not None:
            if on_progress:
                on_progress(total, total)
            return 0, [(p, err)]
        ok, done = 1, 1
        if on_progress:
            on_progress(done, total)
        files = files[1:]

    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 2)) as ex:
        for p, err in ex.map(work, files):
            done += 1
            if on_file:
                on_file(p, err)
            if err is None:
                ok += 1
            else:
                errors.append((p, err))
            if on_progress:
                on_progress(done, total)
    return ok, errors
