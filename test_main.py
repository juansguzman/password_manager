import os
import json
import pytest
from main import (
    DATA_DIR,
    METADATA_FILE,
    wipe_memory,
    init_vault,
    authenticate,
    get_vault,
    add_credential,
    update_credential,
    delete_credential,
    admin_list_users,
    admin_unlock_user,
    admin_delete_user,
)


def cleanup_test_user(username: str):
    for ext in ("_vault.enc", "_salt.bin"):
        path = f"{DATA_DIR}/{username}{ext}"
        if os.path.exists(path):
            os.remove(path)

    if os.path.exists(METADATA_FILE):
        with open(METADATA_FILE, "r", encoding="utf-8") as f:
            meta = json.load(f)
        if username in meta:
            del meta[username]
            with open(METADATA_FILE, "w", encoding="utf-8") as f:
                json.dump(meta, f)


def test_wipe_memory():
    sensitive = bytearray(b"super_secret_key_12345")
    wipe_memory(sensitive)
    assert sensitive == bytearray(b"\x00" * 22)
    assert b"super_secret" not in sensitive


def test_init_invalid_username():
    with pytest.raises(ValueError, match="Invalid username"):
        init_vault("../admin", "CorrectHorseBatteryStaple!99")


def test_init_weak_password():
    with pytest.raises(ValueError, match="too weak"):
        init_vault("weakuser", "123456")


def test_init_login_and_credentials():
    user = "testuser1"
    cleanup_test_user(user)
    strong_pass = "CorrectHorseBatteryStaple!99"

    role = init_vault(user, strong_pass)
    assert role == "user"

    key, auth_role = authenticate(user, strong_pass)
    assert auth_role == "user"

    add_credential(user, key, "github.com", "juanse", "MySecretRepoPass!")
    vault = get_vault(user, key)
    assert vault["github.com"]["juanse"] == "MySecretRepoPass!"

    wipe_memory(key)
    cleanup_test_user(user)


def test_brute_force_lockout():
    user = "lockeduser"
    cleanup_test_user(user)
    init_vault(user, "CorrectHorseBatteryStaple!99")

    for _ in range(3):
        with pytest.raises(ValueError, match="Incorrect master password"):
            authenticate(user, "WrongPassword!")

    with pytest.raises(PermissionError, match="Account is locked"):
        authenticate(user, "CorrectHorseBatteryStaple!99")

    cleanup_test_user(user)


def test_admin_creation_and_delete():
    cleanup_test_user("admin")
    cleanup_test_user("victimuser")

    role = init_vault("admin", "AdminSuperSecurePassphrase!42")
    assert role == "admin"

    init_vault("victimuser", "VictimSecurePassphrase!99")
    users = admin_list_users()
    assert "admin" in users and "victimuser" in users

    admin_delete_user("victimuser")
    assert "victimuser" not in admin_list_users()

    cleanup_test_user("admin")


def test_admin_unlock_user():
    user = "unlockme"
    cleanup_test_user(user)
    strong_pass = "CorrectHorseBatteryStaple!99"
    init_vault(user, strong_pass)

    for _ in range(3):
        with pytest.raises(ValueError):
            authenticate(user, "WrongPass!")

    assert admin_list_users()[user]["status"] == "locked"

    admin_unlock_user(user)
    assert admin_list_users()[user]["status"] == "active"
    assert admin_list_users()[user]["failed_attempts"] == 0

    key, role = authenticate(user, strong_pass)
    assert role == "user"
    wipe_memory(key)
    cleanup_test_user(user)


def test_update_credential():
    user = "updateuser"
    cleanup_test_user(user)
    strong_pass = "CorrectHorseBatteryStaple!99"
    init_vault(user, strong_pass)
    key, _ = authenticate(user, strong_pass)

    add_credential(user, key, "github.com", "juanse", "OldPassword123!")
    update_credential(user, key, "github.com", "juanse", "NewSuperPassword456!")

    vault = get_vault(user, key)
    assert vault["github.com"]["juanse"] == "NewSuperPassword456!"

    with pytest.raises(ValueError, match="Credential not found"):
        update_credential(user, key, "nonexistent.com", "nobody", "Pass123!")

    wipe_memory(key)
    cleanup_test_user(user)


def test_delete_credential():
    user = "deleteuser"
    cleanup_test_user(user)
    strong_pass = "CorrectHorseBatteryStaple!99"
    init_vault(user, strong_pass)
    key, _ = authenticate(user, strong_pass)

    add_credential(user, key, "github.com", "juanse", "SecretPass!")
    delete_credential(user, key, "github.com", "juanse")

    vault = get_vault(user, key)
    assert "github.com" not in vault

    with pytest.raises(ValueError, match="Credential not found"):
        delete_credential(user, key, "github.com", "juanse")

    wipe_memory(key)
    cleanup_test_user(user)