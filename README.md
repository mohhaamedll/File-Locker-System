# Secure File Locker (FLS)

A command-line file encryption tool built in Python using a hybrid cryptographic scheme — AES-256-CTR for fast file encryption, with the AES key and nonce themselves protected by RSA-2048-OAEP before being stored in a MySQL database. Each encrypted file gets its own unique RSA key pair, splitting decryption authority between the database and local storage so neither side alone is sufficient to decrypt.

---

## How It Works

```
File → AES-256-CTR encryption (in-place, chunked)
         ↓
AES key + nonce → RSA-2048-OAEP encryption (public key)
         ↓
Encrypted AES material → MySQL database
RSA private key        → keys/ directory (local only)
```

To decrypt, both the database record AND the private key must be present. Losing either one makes decryption impossible.

---

## Architecture

The project uses a 4-layer inheritance chain:

```
ErrorHandler       ← input validation (base)
    └── Database   ← MySQL operations + RSA key management
          └── Files ← AES encryption/decryption engine
                └── Main  ← interactive menu (top)
```

**`ErrorHandler`** — reusable input validation. No raw `input()` calls anywhere else in the codebase.

**`Database`** — handles MySQL connection, stores RSA-encrypted AES material, and retrieves + decrypts it using the private key on demand.

**`Files`** — AES-256-CTR engine. Reads and writes files in 16-byte chunks for memory efficiency. Handles both encrypt and decrypt flows.

**`Main`** — entry point. Runs the interactive menu loop.

---

## Tech Stack

| Tool | Purpose |
|---|---|
| Python 3 | Core language |
| PyCryptodome | AES-256-CTR + RSA-2048-OAEP cryptography |
| MySQL | Stores encrypted AES key and nonce |
| mysql-connector-python | Database driver |

---

## Database Setup

You need MySQL installed and running locally. Create the database and table before running:

```sql
CREATE DATABASE sfl_db;
USE sfl_db;

CREATE TABLE enc_data (
    file_id   INT PRIMARY KEY,
    filePath  VARCHAR(500) NOT NULL,
    aes_key   TEXT         NOT NULL,
    nonce     TEXT         NOT NULL
);
```

---

## Configuration

Open `FLS.py` and update the credentials at the top of the file:

```python
DB_HOST     = "localhost"
DB_USER     = "root"
DB_PASSWORD = "your_password_here"
DB_NAME     = "sfl_db"
```

---

## Installation & Running

```bash
# Install dependencies
pip install pycryptodome mysql-connector-python

# Run the tool
python FLS.py
```

---

## How to Use

**Encrypt a file:**
1. Run `python FLS.py`
2. Choose `[E] Encrypt`
3. Enter the full path to the file
4. The file is encrypted in-place
5. A File ID is printed — **save this, you need it to decrypt**

**Decrypt a file:**
1. Run `python FLS.py`
2. Choose `[D] Decrypt`
3. Enter the File ID you received during encryption
4. The file is restored to its original state

---

## Key Design Decisions

**Hybrid encryption** — AES-256-CTR is fast for large files; RSA-2048-OAEP secures the AES material. Pure RSA file encryption would be too slow and size-limited.

**Per-file RSA key pair** — each encrypted file gets its own RSA-2048 key pair generated at encryption time. Compromise of one file's key does not affect others.

**Split storage** — encrypted AES material lives in the DB, the private key lives locally in `keys/`. An attacker with only the database cannot decrypt anything. An attacker with only the `keys/` folder cannot either.

**Chunked in-place I/O** — files are read and written in 16-byte chunks directly, avoiding loading the entire file into memory. Handles large files efficiently.

---

## Why No Live Demo

This tool requires a running MySQL database and direct filesystem access to encrypt and decrypt real files. It cannot be hosted as a web demo. The full source code, SQL schema, and setup instructions above are everything needed to run it locally.

---

## Author

**Mohamed Abd El Megeed**
Cybersecurity Student — AI College, Menofia University
[GitHub](https://github.com/mohhaamedll) · [LinkedIn](https://www.linkedin.com/in/mohhaamedll)
