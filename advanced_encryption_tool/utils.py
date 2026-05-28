# =============================================================================
# utils.py — Helper functions for the Advanced Encryption Tool
# =============================================================================
# This file contains all the core cryptographic logic and UI helper functions.
# Keeping it separate from main.py makes the code clean and modular.

import os
import hashlib
import secrets
import struct
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.backends import default_backend

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.text import Text
from rich import box

# Shared console object used across the whole app
console = Console()

# ---------------------------------------------------------------------------
# DIRECTORY SETUP
# ---------------------------------------------------------------------------

BASE_DIR      = Path(__file__).parent
ENCRYPTED_DIR = BASE_DIR / "encrypted_files"
DECRYPTED_DIR = BASE_DIR / "decrypted_files"


def ensure_directories():
    """Create output directories if they don't already exist."""
    ENCRYPTED_DIR.mkdir(exist_ok=True)
    DECRYPTED_DIR.mkdir(exist_ok=True)


# ---------------------------------------------------------------------------
# CRYPTOGRAPHIC CONSTANTS
# ---------------------------------------------------------------------------

# AES-256 uses a 256-bit (32-byte) key
KEY_SIZE       = 32
# AES block size is always 128 bits (16 bytes)
BLOCK_SIZE     = 16
# Salt adds randomness so the same password produces different keys each time
SALT_SIZE      = 16
# IV (Initialisation Vector) makes every encryption unique
IV_SIZE        = 16
# How many times PBKDF2 iterates — higher = harder to brute-force
KDF_ITERATIONS = 200_000
# Magic bytes written at the start of every encrypted file so we can verify it
MAGIC_HEADER   = b"AETV1"


# ---------------------------------------------------------------------------
# KEY DERIVATION
# ---------------------------------------------------------------------------

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Turn a human password into a 256-bit AES key using PBKDF2-HMAC-SHA256.

    PBKDF2 is the industry-standard way to convert a password into a
    cryptographic key. The salt ensures that two users with the same password
    still get different keys, defeating precomputed rainbow-table attacks.

    Args:
        password: The plain-text password entered by the user.
        salt:     16 random bytes generated at encryption time.

    Returns:
        32 bytes suitable for use as an AES-256 key.
    """
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        KDF_ITERATIONS,
        dklen=KEY_SIZE,
    )


# ---------------------------------------------------------------------------
# ENCRYPTION
# ---------------------------------------------------------------------------

def encrypt_file(input_path: str, password: str):
    """
    Encrypt a file with AES-256-CBC and save it to encrypted_files/.

    File format on disk:
        [MAGIC_HEADER  5 bytes ]
        [salt         16 bytes ]
        [IV           16 bytes ]
        [filename_len  4 bytes, big-endian uint32]
        [filename bytes        ]
        [ciphertext            ]

    Returns:
        (True, output_path_str) on success
        (False, error_message)  on failure
    """
    try:
        input_path = Path(input_path)

        if not input_path.exists():
            return False, f"File not found: {input_path}"
        if not input_path.is_file():
            return False, "Path is not a file."

        # Read plaintext bytes
        with open(input_path, "rb") as f:
            plaintext = f.read()

        # Fresh salt and IV for every encryption operation
        salt = secrets.token_bytes(SALT_SIZE)
        iv   = secrets.token_bytes(IV_SIZE)

        # Derive a 256-bit AES key from the password
        key = derive_key(password, salt)

        # PKCS7 padding so plaintext length is a multiple of 16
        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()

        # Encrypt with AES-256-CBC
        cipher     = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor  = cipher.encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()

        # Build a collision-safe output filename
        out_name = input_path.name + ".enc"
        out_path = ENCRYPTED_DIR / out_name
        counter  = 1
        while out_path.exists():
            out_path = ENCRYPTED_DIR / f"{input_path.name}_{counter}.enc"
            counter += 1

        # Write the structured encrypted file
        filename_bytes = input_path.name.encode("utf-8")
        with open(out_path, "wb") as f:
            f.write(MAGIC_HEADER)
            f.write(salt)
            f.write(iv)
            f.write(struct.pack(">I", len(filename_bytes)))
            f.write(filename_bytes)
            f.write(ciphertext)

        return True, str(out_path)

    except PermissionError:
        return False, "Permission denied. Cannot read the source file."
    except Exception as e:
        return False, f"Unexpected error during encryption: {e}"


# ---------------------------------------------------------------------------
# DECRYPTION
# ---------------------------------------------------------------------------

def decrypt_file(input_path: str, password: str):
    """
    Decrypt a .enc file produced by encrypt_file() and save it to decrypted_files/.

    Returns:
        (True, output_path_str) on success
        (False, error_message)  on failure
    """
    try:
        input_path = Path(input_path)

        if not input_path.exists():
            return False, f"File not found: {input_path}"
        if not input_path.is_file():
            return False, "Path is not a file."

        with open(input_path, "rb") as f:
            # Verify the magic header so we reject random files quickly
            magic = f.read(len(MAGIC_HEADER))
            if magic != MAGIC_HEADER:
                return False, "Invalid file format. Not encrypted by this tool."

            salt          = f.read(SALT_SIZE)
            iv            = f.read(IV_SIZE)
            name_len      = struct.unpack(">I", f.read(4))[0]
            original_name = f.read(name_len).decode("utf-8")
            ciphertext    = f.read()

        # Re-derive the same key using the stored salt + user-supplied password
        key = derive_key(password, salt)

        # Decrypt
        cipher    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded    = decryptor.update(ciphertext) + decryptor.finalize()

        # Remove PKCS7 padding — raises ValueError if the key was wrong
        unpadder  = sym_padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()

        # Save with the original filename (collision-safe)
        out_path = DECRYPTED_DIR / original_name
        counter  = 1
        while out_path.exists():
            stem     = Path(original_name).stem
            suffix   = Path(original_name).suffix
            out_path = DECRYPTED_DIR / f"{stem}_{counter}{suffix}"
            counter += 1

        with open(out_path, "wb") as f:
            f.write(plaintext)

        return True, str(out_path)

    except ValueError:
        # PKCS7 unpadding raises ValueError when the wrong password is used
        return False, "Incorrect password or corrupted file."
    except PermissionError:
        return False, "Permission denied. Cannot write to decrypted_files/."
    except Exception as e:
        return False, f"Unexpected error during decryption: {e}"


# ---------------------------------------------------------------------------
# STATISTICS / LISTING HELPERS
# ---------------------------------------------------------------------------

def get_file_size_str(path: Path) -> str:
    """Return a human-readable file size (B / KB / MB / GB)."""
    size = path.stat().st_size
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def list_encrypted_files():
    """Return a sorted list of .enc files in encrypted_files/."""
    return sorted(ENCRYPTED_DIR.glob("*.enc"))


# ---------------------------------------------------------------------------
# UI HELPERS
# ---------------------------------------------------------------------------

def print_banner():
    """Print the hacker-style ASCII art banner."""
    banner = r"""
   ___    _____    _____   _   _   _____  ____   _     ___   _____  _   __
  / _ \  | ____|  / ____| | \ | | |  __ \|  _ \ | |   / _ \ |_   _|| | / /
 | | | | | |__   | |      |  \| | | |__) | |_) || |  | | | |  | |  | |/ /
 | | | | |  __|  | |      | . ` | |  ___/|  _ < | |  | | | |  | |  |   <
 | |_| | | |___  | |____  | |\  | | |    | |_) || |__| |_| | _| |_ | |\ \
  \___/  |_____|  \_____| |_| \_| |_|    |____/ |_____\___/ |_____||_| \_\
    """
    sub = "  [ AES-256 File Encryption Tool  |  Cybersecurity Education Project ]"

    console.print(Panel(
        Text(banner, style="bold green") + Text(f"\n{sub}", style="bold cyan"),
        border_style="bright_green",
        padding=(0, 2),
    ))


def print_section(title: str):
    """Styled section separator / rule."""
    console.rule(f"[bold cyan]{title}[/bold cyan]", style="cyan")


def success(msg: str):
    console.print(f"\n[bold green]  ✔  {msg}[/bold green]")


def error(msg: str):
    console.print(f"\n[bold red]  ✘  {msg}[/bold red]")


def info(msg: str):
    console.print(f"\n[bold yellow]  ⓘ  {msg}[/bold yellow]")


def show_encryption_summary(src: str, dst: str, elapsed: float):
    """Rich panel summarising a completed encryption."""
    src_p = Path(src)
    dst_p = Path(dst)

    t = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    t.add_column("Field", style="cyan",        no_wrap=True)
    t.add_column("Value", style="bright_white", no_wrap=False)

    t.add_row("Source File",    src_p.name)
    t.add_row("Original Size",  get_file_size_str(src_p))
    t.add_row("Encrypted File", dst_p.name)
    t.add_row("Encrypted Size", get_file_size_str(dst_p))
    t.add_row("Algorithm",      "AES-256-CBC")
    t.add_row("Key Derivation", f"PBKDF2-HMAC-SHA256  ({KDF_ITERATIONS:,} iterations)")
    t.add_row("Time Taken",     f"{elapsed:.2f}s")
    t.add_row("Status",         "[bold green]ENCRYPTED ✔[/bold green]")

    console.print(Panel(t,
        title="[bold green]Encryption Summary[/bold green]",
        border_style="green",
        padding=(1, 2),
    ))


def show_decryption_summary(src: str, dst: str, elapsed: float):
    """Rich panel summarising a completed decryption."""
    src_p = Path(src)
    dst_p = Path(dst)

    t = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    t.add_column("Field", style="cyan",        no_wrap=True)
    t.add_column("Value", style="bright_white", no_wrap=False)

    t.add_row("Encrypted File",  src_p.name)
    t.add_row("Restored File",   dst_p.name)
    t.add_row("Restored Size",   get_file_size_str(dst_p))
    t.add_row("Algorithm",       "AES-256-CBC")
    t.add_row("Time Taken",      f"{elapsed:.2f}s")
    t.add_row("Status",          "[bold green]DECRYPTED ✔[/bold green]")

    console.print(Panel(t,
        title="[bold green]Decryption Summary[/bold green]",
        border_style="green",
        padding=(1, 2),
    ))


def show_encrypted_files_table():
    """List all encrypted files in a styled rich table."""
    files = list_encrypted_files()

    if not files:
        info("No encrypted files found in encrypted_files/ directory.")
        return

    table = Table(
        title="[bold cyan]Encrypted Files[/bold cyan]",
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("#",         style="dim",          width=4)
    table.add_column("File Name", style="bright_white")
    table.add_column("Size",      style="green",  justify="right")
    table.add_column("Modified",  style="yellow")

    for i, f in enumerate(files, 1):
        stat     = f.stat()
        modified = time.strftime("%Y-%m-%d  %H:%M", time.localtime(stat.st_mtime))
        table.add_row(str(i), f.name, get_file_size_str(f), modified)

    console.print()
    console.print(table)
    console.print(
        f"\n  [bold cyan]Total:[/bold cyan] "
        f"[bold white]{len(files)} encrypted file(s)[/bold white]\n"
    )


def animated_progress(label: str, duration: float = 1.4):
    """
    Short animated progress bar displayed while crypto operations run.
    `transient=True` removes it once complete so the terminal stays clean.
    """
    with Progress(
        SpinnerColumn(style="bold green"),
        TextColumn(f"[bold cyan]{label}"),
        BarColumn(bar_width=40, style="green", complete_style="bright_green"),
        TextColumn("[bold white]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task  = progress.add_task("", total=100)
        steps = 50
        for _ in range(steps):
            time.sleep(duration / steps)
            progress.advance(task, 2)


def show_help():
    """Print the full Help & Usage Guide."""
    console.print()

    # ── What is AES-256? ─────────────────────────────────────────────────────
    aes_text = (
        "[bold green]AES-256[/bold green] (Advanced Encryption Standard with 256-bit keys) "
        "is the gold standard for symmetric encryption. It is used by governments, militaries, "
        "and financial institutions worldwide.\n\n"
        "A 256-bit key has [bold]2^256[/bold] possible combinations — more than the estimated "
        "number of atoms in the observable universe. Breaking it with today's hardware would "
        "take longer than the age of the universe."
    )
    console.print(Panel(aes_text,
        title="[bold cyan]What is AES-256?[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))

    # ── How it works ─────────────────────────────────────────────────────────
    steps = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    steps.add_column("Step",        style="bold cyan",  no_wrap=True)
    steps.add_column("Description", style="white")

    steps.add_row("1. Password Input",  "You provide a password (never stored on disk).")
    steps.add_row("2. Salt Generation", "16 random bytes prevent rainbow-table attacks.")
    steps.add_row("3. Key Derivation",  "PBKDF2-HMAC-SHA256 (200,000 iterations) stretches your password into a 256-bit AES key.")
    steps.add_row("4. IV Generation",   "A random 16-byte IV makes every encryption of the same file unique.")
    steps.add_row("5. PKCS7 Padding",   "Plaintext is padded to a multiple of 16 bytes.")
    steps.add_row("6. AES-256-CBC",      "The padded plaintext is encrypted block-by-block in CBC mode.")
    steps.add_row("7. File Written",    "Magic header + salt + IV + ciphertext saved to encrypted_files/.")

    console.print(Panel(steps,
        title="[bold cyan]How Encryption Works (Step by Step)[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))

    # ── Password tips ─────────────────────────────────────────────────────────
    tips = (
        "[bold yellow]•[/bold yellow] Use at least [bold]16 characters[/bold].\n"
        "[bold yellow]•[/bold yellow] Mix uppercase, lowercase, numbers, and symbols.\n"
        "[bold yellow]•[/bold yellow] [bold red]Never[/bold red] reuse passwords across different tools.\n"
        "[bold yellow]•[/bold yellow] Store it in a password manager — if you lose it, "
        "[bold red]your encrypted file is permanently unrecoverable[/bold red].\n"
        "[bold yellow]•[/bold yellow] A 32-character passphrase beats a 10-character complex password."
    )
    console.print(Panel(tips,
        title="[bold cyan]Safe Password Practices[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))

    # ── Workflow ──────────────────────────────────────────────────────────────
    workflow = (
        "[bold green]Encrypt a file[/bold green]\n"
        "  1. Choose [bold]Option 1[/bold] from the main menu.\n"
        "  2. Enter the full path to your file.\n"
        "  3. Enter a strong password (input is hidden).\n"
        "  4. Find the encrypted file in [bold cyan]encrypted_files/[/bold cyan].\n\n"
        "[bold green]Decrypt a file[/bold green]\n"
        "  1. Choose [bold]Option 2[/bold] from the main menu.\n"
        "  2. Enter the path to the .enc file (or just its name if inside encrypted_files/).\n"
        "  3. Enter the same password used during encryption.\n"
        "  4. The original file is restored to [bold cyan]decrypted_files/[/bold cyan]."
    )
    console.print(Panel(workflow,
        title="[bold cyan]Example Usage Workflow[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))
