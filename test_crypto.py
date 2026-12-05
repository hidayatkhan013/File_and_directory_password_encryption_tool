import base64
import os

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import crypto


def test_roundtrip_multi_chunk(tmp_path):
    p = tmp_path / "a.bin"
    data = os.urandom(crypto.CHUNK * 2 + 123)
    p.write_bytes(data)
    crypto.encrypt_file(str(p), "pw")
    assert not p.exists()
    crypto.decrypt_file(str(p) + ".encrypted", "pw")
    assert p.read_bytes() == data


def test_empty_file(tmp_path):
    p = tmp_path / "e.txt"
    p.write_bytes(b"")
    crypto.encrypt_file(str(p), "pw")
    crypto.decrypt_file(str(p) + ".encrypted", "pw")
    assert p.read_bytes() == b""


def test_wrong_password_keeps_file(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes(b"secret")
    crypto.encrypt_file(str(p), "pw")
    enc = str(p) + ".encrypted"
    with pytest.raises(crypto.WrongPasswordError):
        crypto.decrypt_file(enc, "bad")
    assert os.path.exists(enc) and not p.exists()


def test_truncation_detected(tmp_path):
    p = tmp_path / "a.bin"
    p.write_bytes(os.urandom(crypto.CHUNK + 10))
    enc = crypto.encrypt_file(str(p), "pw")
    raw = open(enc, "rb").read()
    open(enc, "wb").write(raw[: 4 + 1 + 16 + 8 + 4 + crypto.CHUNK + 16])  # drop last chunk
    with pytest.raises(Exception):
        crypto.decrypt_file(enc, "pw")


def test_legacy_fernet(tmp_path):
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
    tok = Fernet(base64.urlsafe_b64encode(kdf.derive(b"pw"))).encrypt(b"old data")
    enc = tmp_path / "o.txt.encrypted"
    enc.write_bytes(salt + tok)
    crypto.decrypt_file(str(enc), "pw")
    assert (tmp_path / "o.txt").read_bytes() == b"old data"


def test_wrong_password_stops_at_first_file(tmp_path):
    for i in range(5):
        (tmp_path / f"{i}.txt").write_bytes(b"x")
    crypto.process(crypto.list_files(str(tmp_path), False), "pw", False)
    ok, errs = crypto.process(crypto.list_files(str(tmp_path), True), "bad", True)
    assert ok == 0 and len(errs) == 1
    assert len(crypto.list_files(str(tmp_path), True)) == 5


def test_process_skips_encrypted(tmp_path):
    (tmp_path / "x.txt").write_bytes(b"1")
    (tmp_path / "y.txt").write_bytes(b"2")
    files = crypto.list_files(str(tmp_path), False)
    ok, errs = crypto.process(files, "pw", False)
    assert ok == 2 and not errs
    assert crypto.list_files(str(tmp_path), False) == []
    ok, errs = crypto.process(crypto.list_files(str(tmp_path), True), "pw", True)
    assert ok == 2 and not errs
