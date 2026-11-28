import os
import re
import sys
import json
import time
import getpass
import logging
import argon2
from zxcvbn import zxcvbn
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# --- CONFIGURATION ---
DATA_DIR = "./data"
METADATA_FILE = f"{DATA_DIR}/metadata.json"
SESSION_TIMEOUT_SECONDS = 180  # 3 minutes inactivity timeout
MAX_FAILED_ATTEMPTS = 3
MAX_INPUT_LENGTH = 128
MAX_PASSWORD_LENGTH = 256

os.makedirs(DATA_DIR, exist_ok=True)

# --- AUDIT LOGGING ---
logging.basicConfig(
    filename=f"{DATA_DIR}/security_audit.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


# --- TERMINAL & INPUT HARDENING ---
def clear_terminal() -> None:
    """Clears the visible terminal screen and scrollback buffer to prevent data leakage."""
    sys.stdout.write("\033[2J\033[3J\033[H")
    sys.stdout.flush()


def sanitize_input(value: str, max_len: int = MAX_INPUT_LENGTH) -> str:
    """Strips control/ANSI characters and enforces maximum input length."""
    cleaned = "".join(ch for ch in value.strip() if ch.isprintable())
    if len(cleaned) > max_len:
        raise ValueError(f"Input exceeds maximum allowed length of {max_len} characters.")
    return cleaned


# --- METADATA (IAM) ---
def load_metadata() -> dict:
    if not os.path.exists(METADATA_FILE):
        return {}
    with open(METADATA_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_metadata(data: dict) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(METADATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


# --- CRYPTOGRAPHY & MEMORY SAFETY ---
def wipe_memory(byte_obj: bytearray) -> None:
    """Overwrites sensitive memory with zero bytes before garbage collection."""
    for i in range(len(byte_obj)):
        byte_obj[i] = 0


def derive_key(master_password: str, salt: bytes) -> bytearray:
    """Derives a 256-bit key using Argon2id."""
    key = argon2.low_level.hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=2,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        type=argon2.low_level.Type.ID,
    )
    return bytearray(key)


def validate_username(username: str) -> bool:
    return bool(re.fullmatch(r"^[a-zA-Z0-9]+$", username)) and len(username) <= 30


def check_password_strength(password: str) -> tuple:
    result = zxcvbn(password)
    score = result["score"]
    crack_time = result["crack_times_display"]["offline_slow_hashing_1e4_per_second"]
    return score, crack_time


# --- CORE VAULT OPERATIONS ---
def init_vault(username: str, master_password: str) -> str:
    if not validate_username(username):
        logger.warning(f"Invalid username / potential path traversal attempt: {username}")
        raise ValueError("Invalid username format. Use only alphanumeric characters (max 30).")

    if len(master_password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password exceeds maximum length of {MAX_PASSWORD_LENGTH} characters.")

    score, crack_time = check_password_strength(master_password)
    if score < 3:
        raise ValueError(f"Master password is too weak (score {score}/4, est. crack time: {crack_time}).")

    vault_path = f"{DATA_DIR}/{username}_vault.enc"
    salt_path = f"{DATA_DIR}/{username}_salt.bin"

    if os.path.exists(vault_path):
        raise ValueError("Vault already exists for this user.")

    os.makedirs(DATA_DIR, exist_ok=True)
    salt = os.urandom(16)
    with open(salt_path, "wb") as f:
        f.write(salt)

    key = derive_key(master_password, salt)
    try:
        aesgcm = AESGCM(bytes(key))
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, json.dumps({}).encode("utf-8"), None)
        with open(vault_path, "wb") as f:
            f.write(nonce + ciphertext)
    finally:
        wipe_memory(key)

    role = "admin" if username == "admin" else "user"
    metadata = load_metadata()
    metadata[username] = {
        "role": role,
        "status": "active",
        "failed_attempts": 0,
    }
    save_metadata(metadata)
    logger.info(f"New vault initialized for user '{username}' (role: {role}).")
    return role


def authenticate(username: str, master_password: str) -> tuple:
    metadata = load_metadata()
    user_meta = metadata.get(username)

    if not user_meta:
        logger.warning(f"Login attempt for non-existent user: {username}")
        raise ValueError("Vault not found.")

    if user_meta["status"] == "locked":
        logger.warning(f"Login attempt on locked account: {username}")
        raise PermissionError("Account is locked due to multiple failed attempts. Contact Admin.")

    vault_path = f"{DATA_DIR}/{username}_vault.enc"
    salt_path = f"{DATA_DIR}/{username}_salt.bin"

    with open(salt_path, "rb") as f:
        salt = f.read()
    with open(vault_path, "rb") as f:
        data = f.read()

    key = derive_key(master_password, salt)
    try:
        AESGCM(bytes(key)).decrypt(data[:12], data[12:], None)
        user_meta["failed_attempts"] = 0
        save_metadata(metadata)
        logger.info(f"Successful login: {username}")
        return key, user_meta["role"]
    except InvalidTag:
        wipe_memory(key)
        user_meta["failed_attempts"] += 1
        remaining = MAX_FAILED_ATTEMPTS - user_meta["failed_attempts"]
        if user_meta["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            user_meta["status"] = "locked"
            logger.critical(f"Account LOCKED: {username} exceeded {MAX_FAILED_ATTEMPTS} failed attempts.")
        else:
            logger.warning(f"Failed login for {username}. Attempts left: {remaining}")
        save_metadata(metadata)
        raise ValueError(f"Incorrect master password. Attempts left: {max(0, remaining)}")


def get_vault(username: str, key: bytearray) -> dict:
    vault_path = f"{DATA_DIR}/{username}_vault.enc"
    with open(vault_path, "rb") as f:
        data = f.read()
    plaintext = AESGCM(bytes(key)).decrypt(data[:12], data[12:], None)
    return json.loads(plaintext.decode("utf-8"))


def add_credential(
    username: str,
    key: bytearray,
    service: str,
    service_username: str,
    service_password: str,
) -> None:
    service = sanitize_input(service)
    service_username = sanitize_input(service_username)
    if len(service_password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password exceeds maximum length of {MAX_PASSWORD_LENGTH} characters.")

    vault_data = get_vault(username, key)
    if service not in vault_data:
        vault_data[service] = {}
    vault_data[service][service_username] = service_password

    new_nonce = os.urandom(12)
    new_ciphertext = AESGCM(bytes(key)).encrypt(
        new_nonce, json.dumps(vault_data).encode("utf-8"), None
    )
    with open(f"{DATA_DIR}/{username}_vault.enc", "wb") as f:
        f.write(new_nonce + new_ciphertext)
    logger.info(f"User '{username}' added credential for service '{service}'.")


def update_credential(
    username: str,
    key: bytearray,
    service: str,
    service_username: str,
    new_password: str,
) -> None:
    service = sanitize_input(service)
    service_username = sanitize_input(service_username)
    if len(new_password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password exceeds maximum length of {MAX_PASSWORD_LENGTH} characters.")

    vault_data = get_vault(username, key)
    if service not in vault_data or service_username not in vault_data[service]:
        raise ValueError("Credential not found.")

    vault_data[service][service_username] = new_password

    new_nonce = os.urandom(12)
    new_ciphertext = AESGCM(bytes(key)).encrypt(
        new_nonce, json.dumps(vault_data).encode("utf-8"), None
    )
    with open(f"{DATA_DIR}/{username}_vault.enc", "wb") as f:
        f.write(new_nonce + new_ciphertext)
    logger.info(f"User '{username}' updated credential for service '{service}'.")


def delete_credential(
    username: str,
    key: bytearray,
    service: str,
    service_username: str,
) -> None:
    service = sanitize_input(service)
    service_username = sanitize_input(service_username)

    vault_data = get_vault(username, key)
    if service not in vault_data or service_username not in vault_data[service]:
        raise ValueError("Credential not found.")

    del vault_data[service][service_username]
    if not vault_data[service]:
        del vault_data[service]

    new_nonce = os.urandom(12)
    new_ciphertext = AESGCM(bytes(key)).encrypt(
        new_nonce, json.dumps(vault_data).encode("utf-8"), None
    )
    with open(f"{DATA_DIR}/{username}_vault.enc", "wb") as f:
        f.write(new_nonce + new_ciphertext)
    logger.info(f"User '{username}' deleted credential for service '{service}'.")


# --- ADMIN OPERATIONS ---
def admin_list_users() -> dict:
    return load_metadata()


def admin_unlock_user(target_user: str) -> None:
    metadata = load_metadata()
    if target_user not in metadata:
        raise ValueError("User not found.")

    if metadata[target_user]["status"] != "locked":
        raise ValueError(f"User '{target_user}' is not locked.")

    metadata[target_user]["status"] = "active"
    metadata[target_user]["failed_attempts"] = 0
    save_metadata(metadata)
    logger.info(f"Admin unlocked user account: {target_user}")


def admin_delete_user(target_user: str) -> None:
    if target_user == "admin":
        raise ValueError("Cannot delete the admin account.")

    metadata = load_metadata()
    if target_user not in metadata:
        raise ValueError("User not found.")

    del metadata[target_user]
    save_metadata(metadata)

    for ext in ("_vault.enc", "_salt.bin"):
        path = f"{DATA_DIR}/{target_user}{ext}"
        if os.path.exists(path):
            os.remove(path)

    logger.info(f"Admin securely deleted user account: {target_user}")


# --- CLI INTERFACE ---
def check_timeout(last_activity: float) -> bool:
    if time.time() - last_activity > SESSION_TIMEOUT_SECONDS:
        clear_terminal()
        print("[!] Session timed out due to inactivity (3 minutes). Memory wiped.")
        return True
    return False


def user_menu(username: str, key: bytearray) -> None:
    last_activity = time.time()
    while True:
        if check_timeout(last_activity):
            break
        print(f"\n--- Vault Menu ({username}) ---")
        print("1. View stored credentials (masked)")
        print("2. Add new credential")
        print("3. Update existing credential")
        print("4. Delete a credential")
        print("5. Logout")
        choice = input("Select an option: ").strip()

        if check_timeout(last_activity):
            break
        last_activity = time.time()

        if choice == "1":
            vault = get_vault(username, key)
            if not vault:
                print("\nVault is currently empty.")
                continue

            entries = []
            print("\n--- Stored Credentials ---")
            idx = 1
            for service, accounts in vault.items():
                for acc_user, acc_pass in accounts.items():
                    entries.append((service, acc_user, acc_pass))
                    print(f"  {idx}. [{service}] User: {acc_user} | Pass: ********")
                    idx += 1

            sel = input("\nEnter number to reveal password (or press Enter to go back): ").strip()
            if sel.isdigit() and 1 <= int(sel) <= len(entries):
                srv, usr, pwd = entries[int(sel) - 1]
                print(f"\n[{srv}] {usr} -> {pwd}")
                input("Press Enter to clear screen and hide password...")
                clear_terminal()
            elif sel != "":
                print("[!] Invalid selection.")

        elif choice == "2":
            try:
                service = sanitize_input(input("Website / Service: "))
                s_user = sanitize_input(input("Username / Email: "))
                s_pass = getpass.getpass("Password (hidden): ")
                if not service or not s_user or not s_pass:
                    print("[!] All fields are required.")
                    continue
                add_credential(username, key, service, s_user, s_pass)
                print("[+] Credential encrypted and saved.")
            except ValueError as e:
                print(f"[!] Error: {e}")

        elif choice == "3":
            try:
                service = sanitize_input(input("Website / Service to update: "))
                s_user = sanitize_input(input("Username / Email: "))
                new_pass = getpass.getpass("New Password (hidden): ")
                if not service or not s_user or not new_pass:
                    print("[!] All fields are required.")
                    continue
                update_credential(username, key, service, s_user, new_pass)
                print("[+] Credential updated and re-encrypted.")
            except ValueError as e:
                print(f"[!] Error: {e}")

        elif choice == "4":
            try:
                service = sanitize_input(input("Website / Service to delete: "))
                s_user = sanitize_input(input("Username / Email: "))
                confirm = input(f"Type 'DELETE' to remove '{s_user}' from '{service}': ").strip()
                if confirm == "DELETE":
                    delete_credential(username, key, service, s_user)
                    print("[+] Credential permanently removed from vault.")
                else:
                    print("[*] Deletion cancelled.")
            except ValueError as e:
                print(f"[!] Error: {e}")

        elif choice == "5":
            clear_terminal()
            print("[*] Logged out. Key wiped from RAM and terminal cleared.")
            break
        else:
            print("[!] Invalid option.")


def admin_menu(username: str) -> None:
    last_activity = time.time()
    while True:
        if check_timeout(last_activity):
            break
        print(f"\n--- System Administrator Dashboard ({username}) ---")
        print("1. List all users & security status")
        print("2. Unlock a locked user account")
        print("3. Delete a user account permanently")
        print("4. Logout")
        choice = input("Select an option: ").strip()

        if check_timeout(last_activity):
            break
        last_activity = time.time()

        if choice == "1":
            users = admin_list_users()
            print(f"\n{'USERNAME':<18} {'ROLE':<10} {'STATUS':<10} {'FAILED ATTEMPTS'}")
            print("-" * 55)
            for u, meta in users.items():
                print(f"{u:<18} {meta['role']:<10} {meta['status'].upper():<10} {meta['failed_attempts']}")

        elif choice == "2":
            target = input("Enter username to unlock: ").strip()
            try:
                admin_unlock_user(target)
                print(f"[+] User '{target}' has been unlocked (failed attempts reset to 0).")
            except ValueError as e:
                print(f"[!] Error: {e}")

        elif choice == "3":
            target = input("Enter username to delete: ").strip()
            confirm = input(f"Type 'DELETE' to permanently destroy '{target}': ").strip()
            if confirm == "DELETE":
                try:
                    admin_delete_user(target)
                    print(f"[+] User '{target}' and encrypted vault securely deleted.")
                except ValueError as e:
                    print(f"[!] Error: {e}")
            else:
                print("[*] Deletion cancelled.")

        elif choice == "4":
            clear_terminal()
            print("[*] Admin session destroyed and terminal cleared.")
            break
        else:
            print("[!] Invalid option.")


def main() -> None:
    print("=========================================")
    print("   Zero-Knowledge Password Manager CLI   ")
    print("=========================================")

    while True:
        print("\n1. Login")
        print("2. Initialize New Vault")
        print("3. Exit")
        choice = input("Select an option: ").strip()

        if choice == "1":
            username = input("Username: ").strip()
            password = getpass.getpass("Master Password (hidden): ")
            try:
                key, role = authenticate(username, password)
                try:
                    if role == "admin":
                        admin_menu(username)
                    else:
                        user_menu(username, key)
                finally:
                    wipe_memory(key)
            except (ValueError, PermissionError) as e:
                print(f"[!] {e}")

        elif choice == "2":
            username = input("New Username (use 'admin' for Super Admin): ").strip()
            password = getpass.getpass("Master Password (hidden): ")
            confirm = getpass.getpass("Confirm Master Password (hidden): ")

            if password != confirm:
                print("[!] Error: Passwords do not match.")
                continue

            try:
                role = init_vault(username, password)
                print(f"[+] Vault initialized successfully for '{username}' (role: {role}).")
            except ValueError as e:
                print(f"[!] {e}")

        elif choice == "3":
            clear_terminal()
            print("Goodbye.")
            break
        else:
            print("[!] Invalid option.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        clear_terminal()
        print("[*] Program interrupted. Exiting securely.")