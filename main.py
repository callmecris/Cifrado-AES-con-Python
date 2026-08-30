import argparse
import getpass
import os
import sys

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 16
HEADER_LEN = SALT_LEN + NONCE_LEN + TAG_LEN


# Genera una clave AES de 256 bits a partir del password y un salt usando scrypt
def derive_key(password: str, salt: bytes) -> bytes:
    return scrypt(password.encode(), salt, key_len=32, N=2**14, r=8, p=1)


# Cifra un archivo en modo AES-GCM empaquetando salt, nonce, tag y ciphertext
def encrypt_file(src: str, dst: str, password: str):
    if not os.path.isfile(src):
        print(f"Error: no existe el archivo '{src}'", file=sys.stderr)
        sys.exit(1)

    with open(src, "rb") as f:
        data = f.read()

    salt = get_random_bytes(SALT_LEN)
    key = derive_key(password, salt)

    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)

    parent = os.path.dirname(dst)
    if parent:
        os.makedirs(parent, exist_ok=True)

    with open(dst, "wb") as f:
        f.write(salt + nonce + tag + ciphertext)

    print(f"Cifrado exitoso: {src} -> {dst}")


# Desempaqueta los metadatos, verifica la integridad y descifra el contenido
def decrypt_file(src: str, dst: str, password: str):
    if not os.path.isfile(src):
        print(f"Error: no existe el archivo '{src}'", file=sys.stderr)
        sys.exit(1)

    with open(src, "rb") as f:
        blob = f.read()

    if len(blob) < HEADER_LEN:
        print(f"Error: archivo cifrado corrupto o incompleto", file=sys.stderr)
        sys.exit(1)

    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN : SALT_LEN + NONCE_LEN]
    tag = blob[SALT_LEN + NONCE_LEN : HEADER_LEN]
    ciphertext = blob[HEADER_LEN:]

    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    try:
        data = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        print("Error: fallo de autenticación (contraseña incorrecta o archivo modificado)", file=sys.stderr)
        sys.exit(1)

    parent = os.path.dirname(dst)
    if parent:
        os.makedirs(parent, exist_ok=True)

    with open(dst, "wb") as f:
        f.write(data)

    print(f"Descifrado exitoso: {src} -> {dst}")


# Solicita el password de forma oculta por consola con opción de confirmación
def ask_password(confirm=False):
    pwd = getpass.getpass("Password: ")
    if not pwd:
        print("Error: el password no puede estar vacío", file=sys.stderr)
        sys.exit(1)

    if confirm:
        pwd2 = getpass.getpass("Confirm password: ")
        if pwd != pwd2:
            print("Error: los passwords no coinciden", file=sys.stderr)
            sys.exit(1)

    return pwd


def main():
    parser = argparse.ArgumentParser(description="Cifrado/descifrado de archivos con AES-256-GCM")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    enc = subparsers.add_parser("encrypt", help="Cifrar archivo")
    enc.add_argument("src", help="Archivo de origen")
    enc.add_argument("dst", help="Archivo de salida")
    enc.add_argument("-p", "--password", help="Password opcional")

    dec = subparsers.add_parser("decrypt", help="Descifrar archivo")
    dec.add_argument("src", help="Archivo cifrado")
    dec.add_argument("dst", help="Archivo de salida")
    dec.add_argument("-p", "--password", help="Password opcional")

    args = parser.parse_args()
    pwd = args.password or ask_password(confirm=(args.cmd == "encrypt"))

    if args.cmd == "encrypt":
        encrypt_file(args.src, args.dst, pwd)
    elif args.cmd == "decrypt":
        decrypt_file(args.src, args.dst, pwd)


if __name__ == "__main__":
    main()
