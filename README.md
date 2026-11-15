# Zero-Knowledge Password Manager API

**Scope:** Originally developed as a 100% offline Python CLI (Checkpoint 2), this project has evolved into a fully containerized, Zero-Knowledge Password Manager Web API (Checkpoint 3). It features a FastAPI backend and a volatile single-page application (SPA) frontend, demonstrating secure cryptographic implementations, Identity and Access Management (IAM), and proactive threat mitigation.

## 🛡️ Security Architecture & Features

- **Zero-Knowledge Cryptography:** The server never stores or transmits plaintext master passwords. Cryptographic keys are derived locally using **Argon2id** and data is encrypted/decrypted via **AES-GCM (256-bit)**.
- **Secure Memory Handling:** Sensitive bytearrays containing derived keys are explicitly zeroed out (`\x00`) from RAM before Python garbage collection to mitigate memory scraping.
- **Identity & Access Management (IAM):** Role-based access control (RBAC) via JSON Web Tokens (JWT) with strict 15-minute expirations. Includes a dedicated Super Administrator dashboard for account monitoring.
- **Proactive Threat Mitigation:**
  - **Rate Limiting:** Integration of `slowapi` to prevent DoS and credential stuffing attacks (e.g., max 5 login requests per minute per IP).
  - **Brute-Force Lockout:** A 3-strike failure system that automatically locks accounts upon repeated cryptographic decryption failures, blocking further API access.
- **Client-Side Enforcement:** Evaluates master password entropy using the `zxcvbn` library prior to vault creation and auto-destroys volatile session data after 3 minutes of inactivity.
- **Injection Protection:** The use of strict `json` parsing and sanitized regex inputs prevents Path Traversal and Code/Command Injection.

## 🚀 Prerequisites

- [Docker](https://www.docker.com/get-started) (Ensure the Docker daemon is running)
- Git

## ⚙️ Installation & Usage

**1. Clone the repository:**
```bash
git clone https://github.com/juansguzman/password_manager.git
cd password_manager
```

**2. Build the Docker image:**
```bash
docker build -t password-api .
```

**3. Run the container:**
```bash
docker run -p 8000:8000 -v $(pwd)/data:/app/data password-api
```
*(Note: The `-v` flag maps a local `data` directory to ensure your encrypted vaults persist across container restarts).*

**4. Access the Web Interface:**
Open your browser and navigate to `http://localhost:8000`

## 🧪 Running the Security Test Suite

The system includes a comprehensive automated test suite built with `pytest`. It verifies memory wiping, input sanitization, cryptographic correctness, brute-force lockouts, and IAM isolation.

To execute the tests inside the isolated container environment, run:

```bash
docker run password-api pytest test_main.py -v
```

## 📂 Checkpoints & Progress

Specific deliverables, run instructions, and progress notes for the course checkpoints are documented in their respective files:
- [Checkpoint 2 (Week 9) - Core Requirements](./Checkpoint\ 2.md)
- [Checkpoint 3 (Week 12) - Web API & Containerization](./Checkpoint\ 3.md)

## 🤖 AI Usage Disclosure

In the development of this repository, Artificial Intelligence tools were utilized as an assistive technology. AI was used to:
- Guide the architectural design and threat modeling.
- Generate boilerplate code, frontend interfaces, and structural templates.
- Assist with syntax debugging, Docker container configuration, and `pytest` execution.

**Human Oversight:** All AI-generated outputs were strictly reviewed, refactored, and validated for cryptographic security, Zero-Knowledge principles, and logic flaws prior to committing. The repository owner takes full responsibility for the accuracy, security, and functionality of the codebase.

## ⚠️ Disclaimer
This is an academic and portfolio project demonstrating applied cybersecurity concepts. While it implements industry-standard cryptographic primitives, it should be thoroughly audited before being used to store critical production credentials.