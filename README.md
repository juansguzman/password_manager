# Zero-Knowledge Password Manager CLI

## Scope
A Python-based, 100% offline, containerized Command-Line Interface (CLI) password manager developed for **ICS0022 Secure Programming**. It enforces strong master password policies, authenticated encrypted vault storage, full credential CRUD, Role-Based Access Control (RBAC), and terminal anti-exfiltration controls to mitigate brute-force cracking, vault tampering, path traversal, shoulder surfing, terminal scrollback leakage, and RAM scraping.

---

## Project Structure
```text
password_manager/
├── main.py              # Core CLI application, cryptography, IAM, and audit logging
├── test_main.py         # Automated security & functional test suite (9 pytest cases)
├── Dockerfile           # Hardened non-root container build (Python 3.9-slim)
├── requirements.txt     # Pinned Python dependencies
├── readme.md            # Setup guide, User Manual, and testing instructions
└── data/                # Auto-generated at runtime (ignored by Git)
    ├── <user>_vault.enc # AES-GCM encrypted per-user vault
    ├── <user>_salt.bin  # Unique 16-byte random Argon2id salt
    ├── metadata.json    # IAM roles, lock status, and failed login counters
    └── security_audit.log # Structured audit log (no secrets recorded)
```

---

## Architecture & Security Features
- **Zero-Knowledge Key Derivation (`Argon2id`):** Master passwords are never stored. A 256-bit key is derived locally using `Argon2id` (64 MB memory cost, 2 iterations, 2 parallelism) with a unique 16-byte random salt per user.
- **Authenticated Encryption (`AES-GCM`):** Vault contents are encrypted at rest with 256-bit `AES-GCM` and a fresh 12-byte random nonce on every write, ensuring confidentiality and tamper detection.
- **Secure Memory Handling:** Derived keys are stored in mutable `bytearray` objects and explicitly zeroed (`\x00`) via `wipe_memory()` inside `finally` blocks after operations, logout, or inactivity timeout (180 seconds).
- **Full Credential CRUD & Per-User Isolation:** Users can view (masked), add, update, and delete credentials. Every operation is bound to the authenticated user's isolated file (`data/<username>_vault.enc`) and individually derived key—even `admin` cannot decrypt standard user vaults.
- **Input Validation & Terminal Hardening:**
  - Strict alphanumeric username regex (`^[a-zA-Z0-9]+$`, max 30 chars) prevents path traversal.
  - `sanitize_input()` strips non-printable/ANSI control characters and enforces length bounds (128 chars for metadata, 256 for passwords).
  - `zxcvbn` enforces master password strength locally (minimum score `3/4`) with double-entry confirmation.
  - Hidden input via `getpass`, masked credential listings (`********`), and ANSI screen/scrollback clearing (`\033[2J\033[3J\033[H`) after revealing a password, logging out, or timing out.
- **IAM, Brute-Force Lockout & Audit Logging:**
  - 3 consecutive failed logins lock the account and log a `CRITICAL` event, rejecting subsequent attempts before running Argon2id.
  - The `admin` dashboard lists user statuses, unlocks locked accounts without data loss, and permanently deletes compromised accounts.
  - Structured events are written to `data/security_audit.log` without logging any secrets. The Docker container runs as a dedicated non-root user (`appuser`).

---

## Setup & Execution

### Option A: Run with Docker (Recommended)

#### 1. Prerequisites
Ensure [Docker](https://www.docker.com/get-started) is installed and running:
```bash
docker --version
```

#### 2. Clone the repository & build the image
```bash
git clone [https://github.com/juansguzman/password_manager.git](https://github.com/juansguzman/password_manager.git)
cd password_manager
docker build -t password-cli .
```

#### 3. Run the interactive CLI (with persistent local storage)
- **macOS / Linux:**
  ```bash
  docker run -it --rm -v "$(pwd)/data:/app/data" password-cli
  ```
- **Windows (PowerShell):**
  ```powershell
  docker run -it --rm -v "${PWD}/data:/app/data" password-cli
  ```

#### 4. Resetting local data (Optional — clean slate for testing)
To wipe all local test vaults, salts, metadata, and logs before a fresh run:
```bash
rm -rf data/*
```

---

### Option B: Run Locally with Python (Without Docker)

#### 1. Prerequisites
Python **3.9 or higher**.

#### 2. Create a virtual environment & install dependencies
- **macOS / Linux:**
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  pip install -r requirements.txt
  ```
- **Windows (PowerShell):**
  ```powershell
  python -m venv venv
  .\venv\Scripts\Activate.ps1
  pip install -r requirements.txt
  ```

#### 3. Launch the CLI
```bash
python main.py
```

---

## Running Automated Tests (`pytest`)

The test suite (`test_main.py`) contains **9 automated security and functional tests** covering memory wiping, path traversal rejection, password strength enforcement, encryption/decryption, full CRUD, 3-strike lockout, and Admin RBAC.

### Run all tests inside Docker (Recommended)
```bash
docker run --rm password-cli pytest test_main.py -v
```

### Run all tests locally (inside active `venv`)
```bash
pytest test_main.py -v
```

### Run a single specific test
```bash
docker run --rm password-cli pytest test_main.py -k test_brute_force_lockout -v
```

### Expected Output
All 9 tests should pass:
```text
test_main.py::test_wipe_memory PASSED
test_main.py::test_init_invalid_username PASSED
test_main.py::test_init_weak_password PASSED
test_main.py::test_init_login_and_credentials PASSED
test_main.py::test_brute_force_lockout PASSED
test_main.py::test_admin_creation_and_delete PASSED
test_main.py::test_admin_unlock_user PASSED
test_main.py::test_update_credential PASSED
test_main.py::test_delete_credential PASSED
========================= 9 passed in ~1.5s =========================
```

---

## User Manual

### Main Menu
1. **Login:** Authenticate with an existing username and hidden master password. Standard users enter the Vault Menu; `admin` enters the System Administrator Dashboard.
2. **Initialize New Vault:** Register a new user (use the exact username `admin` to create the Super Administrator). Requires an alphanumeric username (max 30 chars) and a strong master password (`zxcvbn` score >= 3/4) entered twice.
3. **Exit:** Clears the terminal and exits securely.

### Vault Menu (Standard Users)
1. **View stored credentials (masked):** Lists all services and usernames with passwords hidden as `********`. Enter an entry number to reveal that password, then press **Enter** to wipe the screen and scrollback buffer.
2. **Add new credential:** Stores a new service, username/email, and hidden password, re-encrypting the vault with a fresh nonce.
3. **Update existing credential:** Replaces the password for an existing service/username pair and re-encrypts the vault.
4. **Delete a credential:** Permanently removes an entry after typing `DELETE` to confirm.
5. **Logout:** Wipes the derived key from RAM, clears the terminal/scrollback, and returns to the Main Menu.

### System Administrator Dashboard (`admin`)
1. **List all users & security status:** Displays all accounts, roles, `ACTIVE`/`LOCKED` status, and failed login counts.
2. **Unlock a locked user account:** Resets `status` to `active` and `failed_attempts` to `0` while keeping the user's encrypted vault intact.
3. **Delete a user account permanently:** Requires `DELETE` confirmation; removes metadata, `.enc` vault, and `.bin` salt files.
4. **Logout:** Destroys the admin session and clears the terminal.

> **Out-of-Band Admin Recovery:** Because the 3-strike lockout applies uniformly to all accounts (including `admin`), if `admin` is locked out, the host owner can reset `"status": "active"` and `"failed_attempts": 0` in `data/metadata.json`. This preserves Zero-Knowledge security because `admin_vault.enc` remains mathematically undecryptable without the master password.

---

## Manual Testing Guide (For Evaluators)

Launch the CLI with `docker run -it --rm -v "$(pwd)/data:/app/data" password-cli` and verify each control:

1. **Password Policy & Confirmation:** Select `2` (**Initialize New Vault**). Try creating `alice` with mismatched passwords (rejected), then with `123456` (blocked by `zxcvbn`), then with a strong passphrase (e.g., `CorrectHorseBatteryStaple!99`).
2. **Full CRUD, Masked View & Scrollback Clearing:**
   - Log in as `alice` (`1`) and add a credential (`2`).
   - View credentials (`1`) -> verify `Pass: ********`, enter `1` to reveal it, then press **Enter** to verify the screen and scrollback clear immediately.
   - Update the credential (`3`) and verify the new password under View (`1`).
   - Delete the credential (`4`, typing `DELETE`) and confirm the vault is empty.
   - Log out (`5`).
3. **3-Strike Brute-Force Lockout:** Attempt to log in as `alice` with an incorrect password **3 consecutive times**. Confirm the 4th attempt (even with the correct password) is rejected as locked.
4. **Super Admin Unlock & Delete:** Initialize a vault with username `admin` and log in. Select `1` to confirm `alice` is `LOCKED` with `3` failed attempts. Select `2` to unlock `alice` (verify she can log in again), or select `3` and type `DELETE` to permanently remove her vault and salt.
5. **Audit Log Verification:** Exit the CLI (`3`) and inspect the structured log:
   ```bash
   cat data/security_audit.log
   ```
   Confirm that vault creations, CRUD actions, failed logins, the `CRITICAL` lockout alert, and admin actions are recorded with zero plaintext secrets.

---


## AI Usage Disclosure
In the development of this repository, Artificial Intelligence tools (Gemini) were utilized as an assistive technology to:
- Guide architectural refactoring and threat modeling.
- Assist with Docker containerization, `pytest` troubleshooting, and boilerplate code.
- Refine documentation and testing guides.

**Human Oversight:** All AI-generated outputs were reviewed, tested, and validated for cryptographic correctness and security logic prior to committing. The repository owner takes full responsibility for the codebase.