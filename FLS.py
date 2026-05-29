from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto import Random
from Crypto.Util import Counter
from Crypto.PublicKey import RSA
from mysql import connector
import base64
import os

# ── DATABASE CONFIGURATION ───────────────────────────────────────────────────────────
# Fill in your own MySQL credentials before running.
DB_HOST     = "localhost"
DB_USER     = "root"
DB_PASSWORD = "your_password_here"   # <-- replace with your MySQL password
DB_NAME     = "sfl_db"


# ── CLASS 1: ERROR HANDLER ───────────────────────────────────────────────────────────
class ErrorHandler:
    """
    Base class providing reusable input validation methods.
    All user input flows through here before reaching business logic.
    """

    def safe_int_input(self, prompt, allow_negatives=False, allow_zero=True):
        """Keeps prompting until the user enters a valid integer."""
        while True:
            try:
                num = int(input(prompt))
                if not allow_negatives and num < 0:
                    print("Negative numbers not allowed!")
                    continue
                if not allow_zero and num == 0:
                    print("Zero not allowed!")
                    continue
                return num
            except ValueError:
                print("Invalid number!")

    def safe_choice(self, prompt, choices):
        """Keeps prompting until the user picks one of the allowed choices."""
        while True:
            val = input(prompt).strip().upper()
            if val in choices:
                return val
            print("Invalid option!")


# ── CLASS 2: DATABASE ────────────────────────────────────────────────────────────────
class Database(ErrorHandler):
    """
    Inherits from ErrorHandler.
    Manages all MySQL operations: connection, storing encrypted AES material,
    and retrieving it for decryption.
    The AES key and nonce are never stored in plaintext —
    they are RSA-encrypted before being written to the database.
    """

    def __init__(self):
        try:
            self.db = connector.connect(
                host=DB_HOST,
                user=DB_USER,
                password=DB_PASSWORD,
                database=DB_NAME
            )
            self.cursor = self.db.cursor(dictionary=True)
        except Exception as e:
            print(f"DB Connection Failed: {e}")
            self.db     = None
            self.cursor = None

    # ── INSERT ENCRYPTED MATERIAL ────────────────────────────────────────────────────
    def insert(self, path, key, nonce):
        """
        Stores the file path and RSA-encrypted AES key + nonce in the database.
        Returns the generated file_id used to retrieve them later.
        """
        self.cursor.execute("SELECT COUNT(*) AS c FROM enc_data")
        file_id = self.cursor.fetchone()['c'] + 1

        self.cursor.execute(
            "INSERT INTO enc_data (file_id, filePath, aes_key, nonce) VALUES (%s, %s, %s, %s)",
            (file_id, path, key, nonce)
        )
        self.db.commit()
        return file_id

    # ── RETRIEVE ENCRYPTED MATERIAL ──────────────────────────────────────────────────
    def retrieve(self, file_id):
        """
        Fetches the encrypted AES key and nonce from the database,
        loads the corresponding private key from the local keys/ directory,
        and uses RSA-OAEP to decrypt them.
        Returns (file_path, aes_key, nonce) or None if anything is missing.
        """
        self.cursor.execute(
            "SELECT * FROM enc_data WHERE file_id = %s", (file_id,)
        )
        data = self.cursor.fetchone()

        if not data:
            print("File ID not found.")
            return None

        # Load private key from local keys/ directory
        key_path = f"keys/{file_id}_private.pem"

        if not os.path.exists(key_path):
            print("Private key not found. Cannot decrypt without it.")
            return None

        with open(key_path, "rb") as f:
            private_key = RSA.import_key(f.read())

        # Decrypt AES key and nonce using RSA-OAEP
        cipher_rsa = PKCS1_OAEP.new(private_key)
        aes_key    = cipher_rsa.decrypt(base64.b64decode(data['aes_key']))
        nonce      = cipher_rsa.decrypt(base64.b64decode(data['nonce']))

        return data['filePath'], aes_key, nonce


# ── CLASS 3: FILES ───────────────────────────────────────────────────────────────────
class Files(Database):
    """
    Inherits from Database (which inherits from ErrorHandler).
    Handles the actual file encryption and decryption using AES-256-CTR.
    Processes files in 16-byte chunks for memory efficiency on large files.
    """

    def file_exists(self, path):
        """Returns True if the given file path exists on disk."""
        return os.path.exists(path.strip('"'))

    def enc_dec(self, path, key, nonce, mode):
        """
        Core AES-256-CTR encryption/decryption engine.
        Reads and writes the file in 16-byte chunks in-place.
        mode='E' → encrypt | mode='D' → decrypt
        """
        path    = path.strip('"')
        counter = Counter.new(128, initial_value=int.from_bytes(nonce, 'big'))
        cipher  = AES.new(key, AES.MODE_CTR, counter=counter)

        with open(path, "r+b") as f:
            while chunk := f.read(16):
                f.seek(-len(chunk), 1)
                if mode == 'E':
                    f.write(cipher.encrypt(chunk))
                else:
                    f.write(cipher.decrypt(chunk))

    # ── ENCRYPT ──────────────────────────────────────────────────────────────────────
    def encrypt(self):
        """
        Full encryption flow:
        1. Generate a random AES-256 key and 16-byte nonce
        2. Generate a unique RSA-2048 key pair for this file
        3. Encrypt the file in-place with AES-256-CTR
        4. Encrypt the AES key and nonce with RSA-OAEP (public key)
        5. Store the encrypted AES material in the database
        6. Save the private key locally in keys/
        Neither the DB nor the keys/ folder alone is sufficient to decrypt.
        """
        path = input("Enter file path: ")

        if not self.file_exists(path):
            print("File not found.")
            return

        # Generate AES-256 key and nonce
        aes_key = Random.get_random_bytes(32)
        nonce   = Random.get_random_bytes(16)

        # Generate unique RSA-2048 key pair for this file
        rsa         = RSA.generate(2048)
        private_key = rsa.export_key()
        public_key  = rsa.publickey().export_key()

        # Encrypt the file in-place
        self.enc_dec(path, aes_key, nonce, 'E')

        # Encrypt AES key and nonce with RSA-OAEP
        cipher_rsa = PKCS1_OAEP.new(RSA.import_key(public_key))
        enc_key    = base64.b64encode(cipher_rsa.encrypt(aes_key)).decode()
        enc_nonce  = base64.b64encode(cipher_rsa.encrypt(nonce)).decode()

        # Store encrypted material in DB
        file_id = self.insert(path, enc_key, enc_nonce)

        # Save both keys locally
        os.makedirs("keys", exist_ok=True)

        with open(f"keys/{file_id}_private.pem", "wb") as f:
            f.write(private_key)

        with open(f"keys/{file_id}_public.pem", "wb") as f:
            f.write(public_key)

        print(f"[+] File encrypted successfully. File ID: {file_id}")
        print(f"[!] Keep this File ID — you will need it to decrypt.")

    # ── DECRYPT ──────────────────────────────────────────────────────────────────────
    def decrypt(self):
        """
        Full decryption flow:
        1. Fetch encrypted AES material from DB using the File ID
        2. Load the private key from keys/
        3. Decrypt the AES key and nonce with RSA-OAEP
        4. Decrypt the file in-place with AES-256-CTR
        Fails if either the DB record or the private key is missing.
        """
        file_id = self.safe_int_input("Enter File ID: ", allow_negatives=False, allow_zero=False)

        result = self.retrieve(file_id)
        if not result:
            return

        path, key, nonce = result
        self.enc_dec(path, key, nonce, 'D')

        print("[+] File decrypted successfully.")


# ── CLASS 4: MAIN ────────────────────────────────────────────────────────────────────
class Main(Files):
    """
    Inherits from Files (top of the chain).
    Entry point — runs the interactive menu loop.
    Inheritance chain: ErrorHandler → Database → Files → Main
    """

    def __init__(self):
        super().__init__()
        print("\n=== Secure File Locker ===")

        while True:
            choice = self.safe_choice(
                "\n[E] Encrypt  |  [D] Decrypt  |  [Q] Quit: ",
                ['E', 'D', 'Q']
            )

            if choice == 'E':
                self.encrypt()
            elif choice == 'D':
                self.decrypt()
            else:
                print("Goodbye.")
                break


# ── RUN ──────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    Main()
