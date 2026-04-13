from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime
import os
import hashlib
import secrets
import json
import stat

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
from cryptography.x509 import load_pem_x509_certificate

# Standard exception for this module
class CertificateExportError(Exception):
    """Base exception for certificate export operations."""
    pass


def _derive_fernet_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte Fernet key from a password and salt using PBKDF2HMAC.

    Args:
        password: The user password used for encryption.
        salt: The random salt bytes used in the derivation.

    Returns:
        A 32-byte string suitable for Fernet.

    Raises:
        CertificateExportError: If key derivation fails.
    """
    try:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,