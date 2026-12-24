import socket
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

public_key = None
with open("server/public.pem", "rb") as file:
    public_key = serialization.load_pem_public_key(file.read())



target_addr = ("127.0.0.1", 8000)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 0))

def asymm_encrypt(msg):
    return public_key.encrypt(
        msg,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA1(),
            label=None
        )
    )

def symm_encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Invalid key length")
    if len(nonce) != 12:
        raise ValueError("Invalid nonce length")

    aes = AESGCM(key)
    return aes.encrypt(nonce, data, None)


def symm_decrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Invalid key length")
    if len(nonce) != 12:
        raise ValueError("Invalid nonce length")

    aes = AESGCM(key)
    return aes.decrypt(nonce, data, None)


name = "aron"
name += (32-len(name)) * ' '
passkey = b"12345678901234567890123456789012"# os.urandom(32)
key = os.urandom(32)

def register(name, passkey, key):
    sock.sendto( b'\x00' + asymm_encrypt(b'\x00' + name.encode() + passkey + key), target_addr )
    data, addr = sock.recvfrom(2048)
    nonce = data[:12]
    data = data[12:]
    print(symm_decrypt(key, nonce, data))

def login(name, passkey, key):
    sock.sendto( b'\x00' + asymm_encrypt(b'\01' + name.encode() + passkey + key), target_addr)
    data, addr = sock.recvfrom(2048)
    nonce = data[:12]
    data = data[12:]
    print(symm_decrypt(key, nonce, data))

register(name, passkey, key)
login(name, passkey, key)