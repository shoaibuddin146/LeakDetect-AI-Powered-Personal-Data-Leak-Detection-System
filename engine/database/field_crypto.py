"""Authenticated field encryption. Generate DATA_ENCRYPTION_KEY once and back it up securely."""
import os
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.types import TypeDecorator, Text

PREFIX = 'enc:v1:'

def cipher():
    key = os.environ.get('DATA_ENCRYPTION_KEY', '')
    if not key:
        raise RuntimeError('DATA_ENCRYPTION_KEY missing: generate with python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"')
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError) as exc:
        raise RuntimeError('Invalid DATA_ENCRYPTION_KEY') from exc

class EncryptedText(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return PREFIX + cipher().encrypt(str(value).encode()).decode()

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if not value.startswith(PREFIX):
            raise RuntimeError('Unencrypted legacy database value found. Run migrate_encryption.py on a backed-up database before starting.')
        try:
            return cipher().decrypt(value[len(PREFIX):].encode()).decode()
        except InvalidToken as exc:
            raise RuntimeError('Cannot decrypt database field; check DATA_ENCRYPTION_KEY') from exc
