import pytest
from fastapi.testclient import TestClient
from main import app, wipe_memory, DATA_DIR, METADATA_FILE, limiter
import os
import json

client = TestClient(app)
limiter.enabled = False
# --- HELPER FUNCTION FOR CLEANUP ---
def cleanup_test_user(username: str):
    """Safely removes crypto files and metadata for a test user."""
    vault_path = f"{DATA_DIR}/{username}_vault.enc"
    salt_path = f"{DATA_DIR}/{username}_salt.bin"
    if os.path.exists(vault_path): os.remove(vault_path)
    if os.path.exists(salt_path): os.remove(salt_path)
    
    if os.path.exists(METADATA_FILE):
        with open(METADATA_FILE, "r") as f:
            meta = json.load(f)
        if username in meta:
            del meta[username]
            with open(METADATA_FILE, "w") as f:
                json.dump(meta, f)

# --- 1. MEMORY HANDLING CHECKS ---
def test_wipe_memory():
    sensitive_data = bytearray(b"super_secret_key_12345")
    wipe_memory(sensitive_data)
    assert sensitive_data == bytearray(b"\x00" * 22)
    assert b"super_secret" not in sensitive_data

# --- 2. INPUT VALIDATION EDGE CASES ---
def test_init_invalid_username():
    response = client.post("/api/init", json={
        "username": "../admin",
        "master_password": "Password123"
    })
    assert response.status_code == 400

# --- 3. AUTHENTICATION & ENCRYPTION CORRECTNESS ---
def test_init_and_login_success():
    test_user = "testuser1"
    cleanup_test_user(test_user)

    client.post("/api/init", json={"username": test_user, "master_password": "StrongPass1!"})
    res_login = client.post("/api/login", json={"username": test_user, "master_password": "StrongPass1!"})
    
    assert res_login.status_code == 200
    assert "access_token" in res_login.json()
    assert res_login.json()["role"] == "user" # Ensure standard role
    cleanup_test_user(test_user)

# --- 4. BRUTE FORCE LOCKOUT (NEW FEATURE TEST) ---
def test_brute_force_lockout():
    """Test that 3 failed logins lock the account."""
    test_user = "lockeduser"
    cleanup_test_user(test_user)

    client.post("/api/init", json={"username": test_user, "master_password": "CorrectPass!"})
    
    # 3 Failed Attempts
    for _ in range(3):
        res = client.post("/api/login", json={"username": test_user, "master_password": "WrongPassword!"})
        assert res.status_code == 401
        
    # 4th Attempt (Should be locked out, yielding 403 instead of 401)
    res_locked = client.post("/api/login", json={"username": test_user, "master_password": "WrongPassword!"})
    assert res_locked.status_code == 403
    assert "locked" in res_locked.json()["detail"]
    cleanup_test_user(test_user)

# --- 5. PER-USER ACCESS CONTROL (UPDATED TO POST) ---
def test_access_vault_without_token():
    response = client.post("/api/vault", json={
        "username": "testuser1",
        "master_password": "StrongPass1!"
    })
    # 403 Forbidden because no Bearer token was provided
    assert response.status_code == 403 

# --- 6. SUPER ADMINISTRATOR ISOLATION (NEW FEATURE TEST) ---
def test_admin_creation_and_access():
    cleanup_test_user("admin")
    
    # Create admin
    client.post("/api/init", json={"username": "admin", "master_password": "AdminPassword123!"})
    res_login = client.post("/api/login", json={"username": "admin", "master_password": "AdminPassword123!"})
    
    assert res_login.status_code == 200
    assert res_login.json()["role"] == "admin"
    
    token = res_login.json()["access_token"]
    
    # Access Admin Endpoint
    res_admin = client.get("/api/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert res_admin.status_code == 200
    assert "admin" in res_admin.json()["users"]
    
    cleanup_test_user("admin")