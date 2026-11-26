"""Authenticated storage. Keys are random per cohort/activity and never in backups."""
import hashlib, hmac, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from evaluation_config import EvaluationError
MAGIC=b'EEEENC1\x00'

def derive(key, domain):
    if not isinstance(key, bytes) or len(key)!=32:raise EvaluationError('Clave de almacenamiento inválida.')
    return hmac.new(key,b'EEE-v2.0/'+domain.encode('ascii'),hashlib.sha256).digest()

def blind_index(key, label, value):
    return hmac.new(derive(key,'index/'+label),value.encode('utf-8'),hashlib.sha256).hexdigest()

def seal(key, data, context):
    nonce=os.urandom(12)
    return MAGIC+nonce+AESGCM(derive(key,'aes-gcm')).encrypt(nonce,data,MAGIC+context.encode('utf-8'))

def unseal(key, blob, context):
    try:
        blob=bytes(blob)
        if not blob.startswith(MAGIC) or len(blob)<len(MAGIC)+28:raise ValueError('header')
        off=len(MAGIC)
        return AESGCM(derive(key,'aes-gcm')).decrypt(blob[off:off+12],blob[off+12:],MAGIC+context.encode('utf-8'))
    except (InvalidTag,ValueError,TypeError):raise EvaluationError('Datos cifrados no verificables. Revise la clave privada y el respaldo.') from None
