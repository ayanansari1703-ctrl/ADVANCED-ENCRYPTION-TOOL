# 🔐 Advanced Encryption Tool

A professional **AES-256 file encryption and decryption tool** built in Python for cybersecurity education and learning. Features a modern, hacker-style terminal UI powered by the `rich` library.

---

## 📋 Project Overview

This tool allows you to:
- **Encrypt** any file on your system using military-grade AES-256 encryption
- **Decrypt** previously encrypted files using the correct password
- **Browse** your encrypted files through a styled terminal dashboard
- **Learn** how AES-256 encryption works through a built-in Help section

Everything runs from a beautiful interactive terminal interface — no GUI required.

---

## ✨ Features

| Feature | Details |
|---|---|
| **AES-256-CBC Encryption** | Military-grade symmetric encryption |
| **PBKDF2 Key Derivation** | 200,000 iterations of HMAC-SHA256 |
| **Random Salt & IV** | Fresh random bytes per encryption — same file, different ciphertext |
| **Magic Header Verification** | Rejects non-tool files before attempting decryption |
| **Secure Password Input** | Characters hidden during entry (no echo) |
| **Password Confirmation** | Double-entry check to prevent typos |
| **Original Filename Preserved** | Embedded in the encrypted file, restored on decryption |
| **Collision-Safe Naming** | Auto-increments filename if output already exists |
| **Animated Progress Bars** | Visual feedback during encryption/decryption |
| **Rich Tables & Panels** | Professional terminal UI |
| **Built-in Help Guide** | Explains AES-256, key derivation, password tips, and usage |

---

## 🗂️ Project Structure

```
advanced_encryption_tool/
│
├── main.py               ← Entry point — run this
├── utils.py              ← Crypto logic + all UI helper functions
├── requirements.txt      ← Dependencies
├── README.md             ← This file
├── .gitignore            ← Excludes sensitive output files from git
│
├── encrypted_files/      ← All .enc output files saved here
└── decrypted_files/      ← All restored files saved here
```

---

## ⚙️ Installation

### 1. Make sure Python is installed
```bash
python --version
# Should be 3.8 or higher
```

### 2. Install dependencies
```bash
pip install cryptography rich
```
Or use the requirements file:
```bash
pip install -r requirements.txt
```

### 3. Run the tool
```bash
python main.py
```

---

## 🚀 Usage

### Encrypting a File
1. Run `python main.py`
2. Select **Option 1** from the menu
3. Enter the full path to your file:
   ```
   C:\Users\you\Documents\secret.pdf
   ```
4. Enter a strong password (input is hidden)
5. Confirm the password
6. The encrypted file is saved to `encrypted_files/secret.pdf.enc`

### Decrypting a File
1. Run `python main.py`
2. Select **Option 2** from the menu
3. Enter the filename or full path:
   ```
   secret.pdf.enc
   ```
   *(If inside `encrypted_files/`, just the filename is enough)*
4. Enter the same password used during encryption
5. The original file is restored to `decrypted_files/secret.pdf`

### View Encrypted Files
- Select **Option 3** to see a table of all encrypted files with sizes and timestamps.

### Help Guide
- Select **Option 4** to learn how AES-256 works, safe password practices, and more.

---

## 📸 Screenshots

```
╭─────────────────────────────────────────────────────────────────────────╮
│                                                                         │
│    ___    _____    _____   _   _   _____  ____   _     ___   _____      │
│   / _ \  | ____|  / ____| | \ | | |  __ \|  _ \ | |   / _ \ |_   _|   │
│  | | | | | |__   | |      |  \| | | |__) | |_) || |  | | | |  | |     │
│  ...                                                                    │
│  [ AES-256 File Encryption Tool  |  Cybersecurity Education Project ]   │
│                                                                         │
╰─────────────────────────────────────────────────────────────────────────╯
```

---

## 🔧 Technologies Used

| Library | Purpose |
|---|---|
| `cryptography` | AES-256-CBC encryption, PKCS7 padding, PBKDF2 key derivation |
| `rich` | Terminal UI — panels, tables, progress bars, spinners |
| `hashlib` | PBKDF2-HMAC-SHA256 key derivation |
| `secrets` | Cryptographically secure random salt and IV generation |
| `getpass` | Hidden password input |
| `struct` | Binary packing of the file header |
| `pathlib` | Cross-platform file path handling |

---

## 🔐 How It Works (Encrypted File Format)

Every `.enc` file written by this tool has the following binary structure:

```
[5 bytes]   Magic header:  "AETV1"  (lets us verify the file is ours)
[16 bytes]  Salt           (random, unique per file)
[16 bytes]  IV             (random, unique per encryption)
[4 bytes]   Original filename length (big-endian uint32)
[N bytes]   Original filename (UTF-8)
[rest]      AES-256-CBC ciphertext (PKCS7-padded)
```

The key is **never stored** — it is re-derived from your password + the stored salt every time.

---

## ⚠️ Security Warning

- **Do not lose your password.** There is no recovery mechanism — encrypted files are unrecoverable without the correct password.
- This tool is for **educational purposes**. For production use, consider authenticated encryption (AES-GCM) which also provides tamper detection.
- Keep your `encrypted_files/` directory backed up.
- Do not share `.enc` files and passwords through the same channel.

---

## 🔮 Future Improvements

- [ ] AES-256-GCM mode for authenticated encryption (tamper detection)
- [ ] Encrypt entire folders (directory encryption)
- [ ] File integrity verification (SHA-256 checksum stored in header)
- [ ] Key file support (encryption key stored in a separate file)
- [ ] Secure file shredding (overwrite original after encryption)
- [ ] Config file for custom output directories
- [ ] GUI version using Tkinter or PyQt

---

## 👨‍💻 Author

Built as a cybersecurity education project demonstrating real-world application of:
- Symmetric encryption (AES-256)
- Password-based key derivation (PBKDF2)
- Secure random number generation
- Binary file format design
- Professional Python terminal UI

---

## 📜 License

MIT License — free to use, modify, and distribute for educational purposes.
