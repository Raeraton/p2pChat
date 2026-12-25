import socket
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

public_key = None
with open("server/public.pem", "rb") as file:
    public_key = serialization.load_pem_public_key(file.read())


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

def register(sock, target_addr, name, passkey, key):
    sock.sendto( b'\x00' + asymm_encrypt(b'\x00' + name.encode() + passkey + key), target_addr )
    data, addr = sock.recvfrom(2048)
    nonce = data[:12]
    data = data[12:]
    data = symm_decrypt(key, nonce, data)
    if data[0] != 0: raise Exception( "error " + data[1:].decode() )

def login(sock, target_addr, name, passkey, key):
    sock.sendto( b'\x00' + asymm_encrypt(b'\01' + name.encode() + passkey + key), target_addr)
    data, addr = sock.recvfrom(2048)
    nonce = data[:12]
    data = data[12:]    
    data = symm_decrypt(key, nonce, data)
    if data[0] != 0: raise Exception( "error " + data[1:].decode() )


def ping(sock, target_addr, key):
    nonce = os.urandom(12)
    sock.sendto( b'\x01' + nonce + symm_encrypt(key, nonce, b'\x00qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq'), target_addr )
    data, addr = sock.recvfrom(2048)
    nonce = data[0:12]
    data = data[12:]
    data = symm_decrypt(key, nonce, data)
    if data[0] != 0: raise Exception( "error " + data[1:].decode() )

def close_connection(sock, target_addr, key):
    nonce = os.urandom(12)
    sock.sendto( b'\x01' + nonce + symm_encrypt(key, nonce, b'\x01'), target_addr )
    data, addr = sock.recvfrom(2048)
    nonce = data[0:12]
    data = data[12:]
    data = symm_decrypt(key, nonce, data)
    if data[0] != 0: raise Exception( "error " + data[1:].decode() )

def get_online_users(sock, target_addr, key):
    nonce = os.urandom(12)
    sock.sendto( b'\x01' + nonce + symm_encrypt(key, nonce, b'\x02\x80'), target_addr )
    
    users = []
    while 1:
        try:
            data, addr = sock.recvfrom(2048)
            nonce = data[0:12]
            data = data[12:]
            data = symm_decrypt(key, nonce, data)

            if data[0] != 0: raise Exception( "error " + data[1:].decode() )
            data = data[1:]

            for i in range(len(data)//32):
                users.append(data[i*32:(i+1)*32].decode())

        except TimeoutError:
            break

    return users


target_addr = ("127.0.0.1", 8000)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 0))
sock.settimeout(5)


name = "aron123232"
name += (32-len(name)) * '\0'
passkey = b"12345678901234567890123456789012"# os.urandom(32)
key = os.urandom(32)

register(sock, target_addr, name, passkey, key)
login(sock, target_addr, name, passkey, key)
ping(sock, target_addr, key)
print(sock, target_addr, get_online_users(key))


#sdofubroihpofdbpidnihptdf