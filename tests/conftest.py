"""Shared fixtures: a real RSA key, signed bundles, and a fake Supabase client.

The fakes keep these tests offline. Nothing here needs Flask, Supabase or OpenAI.
"""

import io
import zipfile
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

DATA = b"hello world\n"


@pytest.fixture(scope="session")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.fixture
def make_zip(key, pem):
    def make(sig=None, files=("notes.txt", "notes.sig", "public_key.pem")):
        sig = key.sign(DATA, padding.PKCS1v15(), hashes.SHA256()) if sig is None else sig
        content = {"notes.txt": DATA, "notes.sig": sig, "public_key.pem": pem}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name in files:
                z.writestr(name, content[name])
        return buf.getvalue()
    return make


class Upload:
    """Stands in for Flask's FileStorage."""

    def __init__(self, name, data):
        self.filename, self._buf = name, io.BytesIO(data)

    def read(self):
        return self._buf.read()

    def seek(self, n):
        self._buf.seek(n)

    def save(self, path):
        with open(path, "wb") as f:
            f.write(self._buf.getvalue())


class FakeTable:
    def __init__(self, db, name):
        self.db, self.name, self.ops = db, name, []

    def __getattr__(self, op):
        def call(*args, **kwargs):
            self.ops.append((op, args))
            return self
        return call

    def execute(self):
        self.db.calls.append((self.name, self.ops))
        return SimpleNamespace(data=self.db.answer(self.name, [op for op, _ in self.ops], self.ops))


class FakeDB:
    """Answers like Supabase for the queries the upload flow makes."""

    def __init__(self, existing=False, insert_error=None):
        self.existing, self.insert_error, self.calls = existing, insert_error, []
        self.client = self

    def table(self, name):
        return FakeTable(self, name)

    def answer(self, table, ops, raw):
        if "insert" in ops:
            if self.insert_error:
                raise Exception(self.insert_error)
            return [{"id": raw[0][1][0]["id"]}]
        if "update" in ops:
            return [{"id": "existing-1"}]
        if raw[0][1] == ("*",):
            return [{"original_hash": "a", "signature": "b", "public_key_pem": "c"}]
        if ("eq", ("user_id", "u-1")) in raw:
            return [{"id": "existing-1"}] if self.existing else []
        return [{"id": "x"}]


class FakeAgent:
    def __init__(self, answer=None, error=None):
        self.answer, self.error, self.calls = answer, error, []

    def verify_file(self, file_id, user_id, file_path=None, basic_signature_valid=None):
        self.calls.append((file_id, user_id, basic_signature_valid))
        if self.error:
            raise self.error
        return self.answer


class FakeNotifier:
    def __init__(self):
        self.sent = []

    def send_insecure_file_alert(self, **kwargs):
        self.sent.append(kwargs)
        return True


@pytest.fixture
def services():
    from checkuvity_verify.services import Services

    s = Services()
    s.config = SimpleNamespace(default_user_id="u-1", email_recipients=[])
    s.supabase = FakeDB()
    s.agent = FakeAgent({"security_score": 40, "ai_powered": True, "verification_details": {"hash_matches": True},
                         "recommendations": ["Add the key to the trusted registry"]})
    s.notifier = FakeNotifier()
    return s
