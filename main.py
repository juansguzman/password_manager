import os
import json
import re
import logging
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import FileResponse
from pydantic import BaseModel
import jwt
import argon2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# --- SECURITY CONFIGURATION ---
SECRET_KEY = os.urandom(32).hex() 
ALGORITHM = "HS256"
SESSION_MINUTES = 15
DATA_DIR = "./data"
METADATA_FILE = f"{DATA_DIR}/metadata.json"
os.makedirs(DATA_DIR, exist_ok=True)

# --- AUDIT LOGGING CONFIGURATION ---
logging.basicConfig(
    filename=f'{DATA_DIR}/security_audit.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# --- RATE LIMITER ---
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="Zero-Knowledge Password API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

security = HTTPBearer()

# --- DATA MODELS ---
class AuthRequest(BaseModel):
    username: str
    master_password: str

class AddCredential(BaseModel):
    username: str
    master_password: str
    service: str
    service_username: str
    service_password: str

# --- METADATA SYSTEM (IAM) ---
def load_metadata():
    if not os.path.exists(METADATA_FILE):
        return {}
    with open(METADATA_FILE, "r") as f:
        return json.load(f)

def save_metadata(data):
    with open(METADATA_FILE, "w") as f:
        json.dump(data, f)

# --- CRYPTOGRAPHIC FUNCTIONS ---
def wipe_memory(byte_obj: bytearray):
    for i in range(len(byte_obj)): byte_obj[i] = 0

def derive_key(master_password: str, salt: bytes) -> bytearray:
    key = argon2.low_level.hash_secret_raw(
        secret=master_password.encode('utf-8'),
        salt=salt,
        time_cost=2,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        type=argon2.low_level.Type.ID
    )
    return bytearray(key)

# --- SESSION MANAGEMENT (JWT) ---
def create_access_token(username: str, role: str):
    expire = datetime.utcnow() + timedelta(minutes=SESSION_MINUTES)
    to_encode = {"sub": username, "role": role, "exp": expire}
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token.")

def verify_admin(payload: dict = Depends(verify_token)):
    if payload.get("role") != "admin":
        logger.warning(f"Unauthorized admin access attempt by {payload.get('sub')}")
        raise HTTPException(status_code=403, detail="Admin privileges required.")
    return payload

# --- FRONTEND ROUTE ---
@app.get("/")
def serve_frontend():
    return FileResponse("static/index.html")

# --- API ENDPOINTS ---
@app.post("/api/init")
@limiter.limit("5/minute")
def init_vault(request: Request, req: AuthRequest):
    if not re.fullmatch(r"^[a-zA-Z0-9]+$", req.username) or len(req.username) > 30:
        logger.warning(f"Path Traversal attempt from {request.client.host}")
        raise HTTPException(status_code=400, detail="Invalid username format.")
        
    vault_path = f"{DATA_DIR}/{req.username}_vault.enc"
    salt_path = f"{DATA_DIR}/{req.username}_salt.bin"
    
    if os.path.exists(vault_path):
        raise HTTPException(status_code=400, detail="Vault already exists for this user.")
        
    # Metadata Registration
    metadata = load_metadata()
    role = "admin" if req.username == "admin" else "user"
    metadata[req.username] = {
        "role": role,
        "status": "active",
        "failed_attempts": 0
    }
    save_metadata(metadata)

    # Crypto Generation
    salt = os.urandom(16)
    with open(salt_path, "wb") as f: f.write(salt)
        
    key = derive_key(req.master_password, salt)
    aesgcm = AESGCM(bytes(key))
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, json.dumps({}).encode('utf-8'), None)
    
    with open(vault_path, "wb") as f: f.write(nonce + ciphertext)
    wipe_memory(key)
    
    logger.info(f"New vault created for user: {req.username} ({role})")
    return {"message": "Vault initialized successfully."}

@app.post("/api/login")
@limiter.limit("5/minute")
def login(request: Request, req: AuthRequest):
    metadata = load_metadata()
    user_meta = metadata.get(req.username)
    
    if not user_meta:
        logger.warning(f"Login attempt for non-existent user ({req.username})")
        raise HTTPException(status_code=404, detail="Vault not found.")
        
    if user_meta["status"] == "locked":
        logger.warning(f"Login attempt on locked account ({req.username})")
        raise HTTPException(status_code=403, detail="Account is locked due to multiple failed attempts. Contact Admin.")

    vault_path = f"{DATA_DIR}/{req.username}_vault.enc"
    salt_path = f"{DATA_DIR}/{req.username}_salt.bin"
    
    with open(salt_path, "rb") as f: salt = f.read()
    with open(vault_path, "rb") as f: data = f.read()
        
    nonce, ciphertext = data[:12], data[12:]
    key = derive_key(req.master_password, salt)
    aesgcm = AESGCM(bytes(key))
    
    try:
        aesgcm.decrypt(nonce, ciphertext, None)
        wipe_memory(key)
        
        # Reset failed attempts on success
        user_meta["failed_attempts"] = 0
        save_metadata(metadata)
        
        token = create_access_token(req.username, user_meta["role"])
        logger.info(f"Successful login: {req.username}")
        return {"access_token": token, "role": user_meta["role"], "token_type": "bearer"}
        
    except InvalidTag:
        wipe_memory(key)
        # Handle Brute Force Lockout
        user_meta["failed_attempts"] += 1
        if user_meta["failed_attempts"] >= 3:
            user_meta["status"] = "locked"
            logger.critical(f"Account LOCKED: {req.username} exceeded 3 failed attempts.")
        save_metadata(metadata)
        
        raise HTTPException(status_code=401, detail=f"Incorrect master password. Attempts left: {3 - user_meta['failed_attempts']}")

@app.post("/api/vault")
@limiter.limit("20/minute")
def get_vault(request: Request, req: AuthRequest, payload: dict = Depends(verify_token)):
    username = payload.get("sub")
    if username != req.username:
        raise HTTPException(status_code=403, detail="Access denied.")
        
    with open(f"{DATA_DIR}/{username}_salt.bin", "rb") as f: salt = f.read()
    with open(f"{DATA_DIR}/{username}_vault.enc", "rb") as f: data = f.read()
        
    key = derive_key(req.master_password, salt)
    try:
        plaintext = AESGCM(bytes(key)).decrypt(data[:12], data[12:], None)
        wipe_memory(key)
        return {"vault": json.loads(plaintext.decode('utf-8'))}
    except Exception:
        wipe_memory(key)
        raise HTTPException(status_code=401, detail="Decryption failed.")

@app.post("/api/add")
@limiter.limit("10/minute")
def add_credential(request: Request, req: AddCredential, payload: dict = Depends(verify_token)):
    username = payload.get("sub")
    if username != req.username:
        raise HTTPException(status_code=403, detail="Access denied.")
        
    vault_path = f"{DATA_DIR}/{username}_vault.enc"
    salt_path = f"{DATA_DIR}/{username}_salt.bin"
    
    with open(salt_path, "rb") as f: salt = f.read()
    with open(vault_path, "rb") as f: data = f.read()
        
    key = derive_key(req.master_password, salt)
    aesgcm = AESGCM(bytes(key))
    
    try:
        plaintext = aesgcm.decrypt(data[:12], data[12:], None)
        vault_data = json.loads(plaintext.decode('utf-8'))
        
        if req.service not in vault_data:
            vault_data[req.service] = {}
        vault_data[req.service][req.service_username] = req.service_password
        
        new_nonce = os.urandom(12)
        new_ciphertext = aesgcm.encrypt(new_nonce, json.dumps(vault_data).encode('utf-8'), None)
        
        with open(vault_path, "wb") as f: f.write(new_nonce + new_ciphertext)
        wipe_memory(key)
        return {"message": "Credential added successfully."}
    except Exception:
        wipe_memory(key)
        raise HTTPException(status_code=401, detail="Decryption failed. Cannot add credential.")

# --- ADMIN ENDPOINTS ---
@app.get("/api/admin/users")
def get_all_users(payload: dict = Depends(verify_admin)):
    metadata = load_metadata()
    return {"users": metadata}

@app.delete("/api/admin/users/{target_user}")
def delete_user(target_user: str, payload: dict = Depends(verify_admin)):
    if target_user == "admin":
        raise HTTPException(status_code=400, detail="Cannot delete the admin account.")
        
    metadata = load_metadata()
    if target_user not in metadata:
        raise HTTPException(status_code=404, detail="User not found.")
        
    # Delete metadata entry
    del metadata[target_user]
    save_metadata(metadata)
    
    # Delete cryptographic files
    vault_path = f"{DATA_DIR}/{target_user}_vault.enc"
    salt_path = f"{DATA_DIR}/{target_user}_salt.bin"
    if os.path.exists(vault_path): os.remove(vault_path)
    if os.path.exists(salt_path): os.remove(salt_path)
    
    logger.info(f"Admin deleted user account: {target_user}")
    return {"message": f"User {target_user} securely deleted."}