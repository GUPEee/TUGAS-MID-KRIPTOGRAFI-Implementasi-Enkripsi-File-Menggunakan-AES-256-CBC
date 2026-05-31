import os
import hashlib
import struct
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

BLOCK_SIZE  = AES.block_size          
KEY_SIZE    = 32                       
MAGIC_BYTES = b"AESENC\x00\x01"       
SUPPORTED   = {".txt", ".pdf", ".docx"}


# ── Utilitas ─────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
   
    return hashlib.pbkdf2_hmac(
        hash_name   = "sha256",
        password    = password.encode("utf-8"),
        salt        = salt,
        iterations  = 200_000,
        dklen       = KEY_SIZE,
    )


def get_file_size(path: str) -> str:
    size = os.path.getsize(path)
    return f"{size:,} bytes ({size/1024:.2f} KB)"


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
   
    ext = os.path.splitext(input_path)[1].lower()
    if ext not in SUPPORTED:
        raise ValueError(f"Ekstensi '{ext}' tidak didukung. Gunakan: {SUPPORTED}")

    salt = get_random_bytes(16)
    iv   = get_random_bytes(BLOCK_SIZE)
    key  = derive_key(password, salt)

    cipher    = AES.new(key, AES.MODE_CBC, iv)
    orig_name = os.path.basename(input_path).encode("utf-8")

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = cipher.encrypt(pad(plaintext, BLOCK_SIZE))

    with open(output_path, "wb") as f:
        f.write(MAGIC_BYTES)
        f.write(salt)
        f.write(iv)
        f.write(struct.pack("<I", len(orig_name)))
        f.write(orig_name)
        f.write(ciphertext)

    print("=" * 60)
    print("  ENKRIPSI BERHASIL")
    print("=" * 60)
    print(f"  File asli    : {input_path}  [{get_file_size(input_path)}]")
    print(f"  File enkripsi: {output_path} [{get_file_size(output_path)}]")
    print(f"  Algoritma    : AES-256-CBC")
    print(f"  Salt (hex)   : {salt.hex()}")
    print(f"  IV (hex)     : {iv.hex()}")
    print(f"  Key (hex)    : {key.hex()}")
    print("=" * 60)



def decrypt_file(input_path: str, output_dir: str, password: str) -> str:
    
    with open(input_path, "rb") as f:
        magic = f.read(8)
        if magic != MAGIC_BYTES:
            raise ValueError("File bukan enkripsi AES yang valid (magic bytes tidak cocok).")

        salt      = f.read(16)
        iv        = f.read(BLOCK_SIZE)
        name_len  = struct.unpack("<I", f.read(4))[0]
        orig_name = f.read(name_len).decode("utf-8")
        ciphertext = f.read()

    key    = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_CBC, iv)

    try:
        plaintext = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)
    except (ValueError, KeyError):
        raise ValueError("Dekripsi gagal! Password salah atau file rusak.")

    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "decrypted_" + orig_name)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print("=" * 60)
    print("  DEKRIPSI BERHASIL")
    print("=" * 60)
    print(f"  File enkripsi : {input_path}  [{get_file_size(input_path)}]")
    print(f"  File dekripsi : {output_path} [{get_file_size(output_path)}]")
    print(f"  Nama file asli: {orig_name}")
    print(f"  Key (hex)     : {key.hex()}")
    print("=" * 60)

    return output_path



def menu() -> None:
    print("\n" + "=" * 60)
    print("   APLIKASI ENKRIPSI FILE AES-256-CBC")
    print("   Didukung: .txt | .pdf | .docx")
    print("=" * 60)
    print("  [1] Enkripsi File")
    print("  [2] Dekripsi File")
    print("  [0] Keluar")
    print("=" * 60)

    while True:
        pilihan = input("\nPilih menu: ").strip()

        if pilihan == "1":
            src  = input("Path file yang akan dienkripsi : ").strip()
            dst  = input("Path file output (.enc)        : ").strip()
            if not dst.endswith(".enc"):
                dst += ".enc"
            pwd  = input("Masukkan password              : ")
            try:
                encrypt_file(src, dst, pwd)
            except Exception as e:
                print(f"\n[ERROR] {e}")

        elif pilihan == "2":
            src    = input("Path file .enc yang akan didekripsi : ").strip()
            outdir = input("Folder output (default: ./output)   : ").strip() or "./output"
            pwd    = input("Masukkan password                   : ")
            try:
                decrypt_file(src, outdir, pwd)
            except Exception as e:
                print(f"\n[ERROR] {e}")

        elif pilihan == "0":
            print("Keluar. Terima kasih!")
            break
        else:
            print("Pilihan tidak valid.")

# ── Entry Point ──────────────────────────────────────────
if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "--demo":
        demo()
    else:
        menu()
