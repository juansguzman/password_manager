# Zero-Knowledge Password Manager CLI

## Scope
A Python-based, 100% offline, containerized CLI password manager enforcing strong master password policies, authenticated encrypted vault storage, Role-Based Access Control (RBAC), and terminal anti-exfiltration controls. Built to mitigate brute-force cracking, database extraction, shoulder surfing, terminal scrollback leakage, and RAM scraping.

## Architecture & Security Features
This application strictly adheres to a **Zero-Knowledge** model:

- **Key Derivation (`Argon2id`):** Master passwords are never stored. A 256-bit key is derived locally using `Argon2id` (64 MB memory cost, 2 iterations, 2 parallelism) with a unique 16-byte random salt per user.
- **Authenticated Encryption (`AES-GCM`):** Vault contents are encrypted at rest using 256-bit `AES-GCM` with a fresh 12-byte random nonce on every write, ensuring confidentiality and tamper detection.
- **Secure Memory Handling:** Derived keys are stored in mutable `bytearray` objects and explicitly overwritten with zero bytes (`\x00`) via `wipe_memory()` inside `finally` blocks after operations, logout, or inactivity timeout.
- **Terminal Hardening & Anti-Exfiltration:**
  - Hidden password input via `getpass` (prevents shoulder surfing and shell history exposure).
  - Stored credentials are displayed masked (`********`) by default; users reveal one entry at a time.
  - ANSI escape sequence clearing (`\033[2J\033[3J\033[H`) wipes both the visible screen and terminal scrollback buffer after revealing a password, logging out, or hitting the 3-minute inactivity timeout.
  - Strict input sanitization strips non-printable/ANSI control characters and enforces length limits (30 chars for usernames, 128 for metadata, 256 for passwords).
- **Password Entropy Enforcement:** Integrates `zxcvbn` locally to reject weak master passwords (minimum score `3/4`) alongside double-entry confirmation.
- **IAM & Brute-Force Lockout:**
  - Tracks user roles (`admin` / `user`), account status, and failed attempts in `data/metadata.json`.
  - **3-Strike Lockout:** 3 consecutive AES-GCM decryption failures lock the account and log a `CRITICAL` alert, blocking further login attempts without running Argon2id.
  - **Super Administrator (`admin`):** Dedicated CLI dashboard to audit user statuses, unlock locked accounts without data loss, or permanently delete compromised vaults and salts. *(If the `admin` account itself is locked out, recovery requires out-of-band host filesystem access to reset `metadata.json`, preserving Zero-Knowledge protection on the encrypted vault).*
- **Audit Logging & Isolation:** Security events are recorded in `data/security_audit.log`, and the Docker container runs under a dedicated non-root user (`appuser`).

---

## Build and Run Instructions

### Prerequisites
- [Docker](https://www.docker.com/get-started) (recommended) or Python 3.9+

### 1. Clone the repository
```bash
git clone [https://github.com/juansguzman/password_manager.git](https://github.com/juansguzman/password_manager.git)
cd password_manager

### Test
docker build -t password-cli .
docker run --rm password-cli pytest test_main.py -v
docker run -it --rm -v $(pwd)/data:/app/data password-cli
