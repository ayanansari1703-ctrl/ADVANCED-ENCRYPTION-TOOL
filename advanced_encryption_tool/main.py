# -*- coding: utf-8 -*-
# =============================================================================
# main.py — Advanced Encryption Tool  (Entry Point)
# =============================================================================
# Run this file with:  python main.py
#
# This tool lets you encrypt and decrypt files using AES-256-CBC encryption.
# All encrypted files are saved to encrypted_files/
# All decrypted files are saved to decrypted_files/
#
# Dependencies (install once):
#   pip install cryptography rich
# =============================================================================

import os
import sys
import getpass
from pathlib import Path

# Import everything from our helper module
from utils import (
    console,
    ensure_directories,
    ENCRYPTED_DIR,
    encrypt_file,
    decrypt_file,
    animated_progress,
    show_encryption_summary,
    show_decryption_summary,
    show_encrypted_files_table,
    show_help,
    print_banner,
    print_section,
    success,
    error,
    info,
    list_encrypted_files,
)

import time
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
from rich.prompt import Prompt


# ---------------------------------------------------------------------------
# MENU HELPERS
# ---------------------------------------------------------------------------

def show_menu():
    """Print the main interactive menu."""
    console.print()
    menu_table = Table(
        box=box.ROUNDED,
        border_style="bright_green",
        header_style="bold bright_green",
        show_lines=True,
        title="[bold bright_green]MAIN MENU[/bold bright_green]",
    )
    menu_table.add_column("Option", style="bold cyan",  justify="center", width=8)
    menu_table.add_column("Action", style="bold white", justify="left")

    menu_table.add_row("  1  ", "🔒  Encrypt a File")
    menu_table.add_row("  2  ", "🔓  Decrypt a File")
    menu_table.add_row("  3  ", "📂  View Encrypted Files")
    menu_table.add_row("  4  ", "❓  Help & Usage Guide")
    menu_table.add_row("  5  ", "🚪  Exit")

    console.print(menu_table)
    console.print()


def get_password(prompt_label: str = "Enter password") -> str:
    """
    Securely read a password from stdin without echoing characters.
    Falls back to a visible prompt if the terminal does not support hidden input.
    """
    try:
        pwd = getpass.getpass(f"  [🔑] {prompt_label}: ")
    except Exception:
        # Some terminals (e.g. IDLE) don't support getpass
        pwd = input(f"  [🔑] {prompt_label} (visible): ")
    return pwd


def get_confirmed_password() -> str:
    """Ask the user to enter and confirm a new password. Returns the password."""
    while True:
        pwd1 = get_password("Enter a strong password")
        if len(pwd1) < 8:
            error("Password must be at least 8 characters. Please try again.")
            continue

        pwd2 = get_password("Confirm password")
        if pwd1 != pwd2:
            error("Passwords do not match. Please try again.")
            continue

        return pwd1


def resolve_enc_path(user_input: str) -> str:
    """
    Accept either:
      • a full absolute path to the .enc file, OR
      • just the filename — and we look inside encrypted_files/ automatically.
    Returns the best-guess path as a string.
    """
    p = Path(user_input)
    if p.exists():
        return str(p)

    # Try inside the encrypted_files directory
    candidate = ENCRYPTED_DIR / p.name
    if candidate.exists():
        return str(candidate)

    return user_input  # Return as-is; decrypt_file will produce a proper error


# ---------------------------------------------------------------------------
# OPTION 1 — ENCRYPT
# ---------------------------------------------------------------------------

def handle_encrypt():
    """Interactive flow for encrypting a file."""
    print_section("Encrypt a File")

    console.print("\n  Enter the [bold cyan]full path[/bold cyan] to the file you want to encrypt.")
    console.print("  Example:  [dim]C:\\Users\\you\\Documents\\secret.pdf[/dim]\n")

    file_path = Prompt.ask("  [bold cyan]File path[/bold cyan]").strip().strip('"')

    src_path = Path(file_path)
    if not src_path.exists():
        error(f"File not found: {file_path}")
        return
    if not src_path.is_file():
        error("That path is a directory, not a file.")
        return

    # Show basic info about the file before proceeding
    console.print()
    info_table = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
    info_table.add_column("Field", style="cyan")
    info_table.add_column("Value", style="white")
    info_table.add_row("File",        src_path.name)
    info_table.add_row("Location",    str(src_path.parent))
    info_table.add_row("Size",        _human_size(src_path.stat().st_size))
    console.print(Panel(info_table, title="[cyan]File Info[/cyan]", border_style="cyan", padding=(0, 2)))

    console.print()
    password = get_confirmed_password()

    console.print()
    animated_progress("Encrypting  —  AES-256-CBC", duration=1.4)

    start    = time.time()
    ok, result = encrypt_file(str(src_path), password)
    elapsed  = time.time() - start

    if ok:
        success("File encrypted successfully!")
        show_encryption_summary(str(src_path), result, elapsed)
    else:
        error(f"Encryption failed: {result}")


# ---------------------------------------------------------------------------
# OPTION 2 — DECRYPT
# ---------------------------------------------------------------------------

def handle_decrypt():
    """Interactive flow for decrypting a .enc file."""
    print_section("Decrypt a File")

    # Show a quick list of available files as a convenience
    files = list_encrypted_files()
    if files:
        console.print("\n  [bold cyan]Available encrypted files:[/bold cyan]")
        for i, f in enumerate(files, 1):
            console.print(f"    [dim]{i}.[/dim] [white]{f.name}[/white]")
        console.print()
    else:
        info("No .enc files found in encrypted_files/ yet.\n")

    console.print("  Enter the filename (e.g. [dim]secret.pdf.enc[/dim]) or the full path.\n")
    file_input = Prompt.ask("  [bold cyan]File path or name[/bold cyan]").strip().strip('"')

    enc_path = resolve_enc_path(file_input)

    if not Path(enc_path).exists():
        error(f"File not found: {enc_path}")
        return

    console.print()
    password = get_password("Enter the decryption password")

    console.print()
    animated_progress("Decrypting  —  AES-256-CBC", duration=1.0)

    start    = time.time()
    ok, result = decrypt_file(enc_path, password)
    elapsed  = time.time() - start

    if ok:
        success("File decrypted successfully!")
        show_decryption_summary(enc_path, result, elapsed)
    else:
        error(f"Decryption failed: {result}")


# ---------------------------------------------------------------------------
# OPTION 3 — VIEW
# ---------------------------------------------------------------------------

def handle_view():
    """Display all encrypted files in a styled table."""
    print_section("Encrypted Files")
    show_encrypted_files_table()


# ---------------------------------------------------------------------------
# OPTION 4 — HELP
# ---------------------------------------------------------------------------

def handle_help():
    """Display the help guide."""
    print_section("Help & Usage Guide")
    show_help()


# ---------------------------------------------------------------------------
# UTILITY
# ---------------------------------------------------------------------------

def _human_size(size: int) -> str:
    """Convert bytes to a readable string."""
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def goodbye():
    """Print a farewell message before exiting."""
    console.print()
    console.print(Panel(
        Text("  Thank you for using the Advanced Encryption Tool!\n"
             "  Stay secure. Stay curious.  🔐", style="bold green"),
        border_style="bright_green",
        padding=(1, 4),
    ))
    console.print()


# ---------------------------------------------------------------------------
# MAIN LOOP
# ---------------------------------------------------------------------------

def main():
    """Application entry point — runs the interactive menu loop."""

    # Make sure output folders exist
    ensure_directories()

    # Print the banner once at startup
    print_banner()

    # Print a quick security notice
    console.print(Panel(
        "[bold yellow]⚠  SECURITY NOTICE[/bold yellow]\n\n"
        "  This tool uses [bold]AES-256-CBC[/bold] encryption for educational purposes.\n"
        "  [bold red]Never forget your password[/bold red] — encrypted files cannot be "
        "recovered without it.\n"
        "  Do not use this on files you cannot afford to lose without a backup.",
        border_style="yellow",
        padding=(1, 2),
    ))

    # ── Menu loop ─────────────────────────────────────────────────────────────
    while True:
        show_menu()

        choice = Prompt.ask(
            "  [bold bright_green]Select an option[/bold bright_green]",
            choices=["1", "2", "3", "4", "5"],
            show_choices=False,
        ).strip()

        if choice == "1":
            handle_encrypt()
        elif choice == "2":
            handle_decrypt()
        elif choice == "3":
            handle_view()
        elif choice == "4":
            handle_help()
        elif choice == "5":
            goodbye()
            sys.exit(0)
        else:
            error("Invalid option. Please enter 1-5.")

        # Pause before redrawing the menu
        console.print()
        input("  Press [Enter] to return to the main menu...")
        console.clear()
        print_banner()


# ---------------------------------------------------------------------------
# Entry guard — only run when executed directly, not when imported
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n\n  [bold yellow]Interrupted by user. Goodbye![/bold yellow]\n")
        sys.exit(0)
