# -*- coding: utf-8 -*-
import os
import json
import base64
import logging
import uuid
from datetime import datetime, timedelta
from typing import Dict
from functools import wraps

from flask import Flask, request, jsonify, g
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

SERVER_HOST = os.environ.get('SERVER_HOST', '0.0.0.0')
SERVER_PORT = int(os.environ.get('SERVER_PORT', 5000))
SESSION_TIMEOUT = int(os.environ.get('SESSION_TIMEOUT', 3600))
KEYS_DIR = 'keys'
LOGS_DIR = 'logs'

os.makedirs(KEYS_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(f'{LOGS_DIR}/server.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
sessions: Dict[str, Dict] = {}
private_key = None
public_key = None

def generate_rsa_keys():
    global private_key, public_key
    private_key_path = os.path.join(KEYS_DIR, 'private_key.pem')
    public_key_path = os.path.join(KEYS_DIR, 'public_key.pem')
    
    if os.path.exists(private_key_path) and os.path.exists(public_key_path):
        logger.info("Loading existing keys...")
        with open(private_key_path, 'rb') as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
        with open(public_key_path, 'rb') as f:
            public_key = serialization.load_pem_public_key(f.read(), backend=default_backend())
        logger.info("Keys loaded")
    else:
        logger.info("Generating new RSA 2048-bit keys...")
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        public_key = private_key.public_key()
        with open(private_key_path, 'wb') as f:
            f.write(private_key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption()))
        with open(public_key_path, 'wb') as f:
            f.write(public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo))
        logger.info("Keys generated")

def decrypt_rsa(encrypted_data: bytes) -> bytes:
    return private_key.decrypt(encrypted_data, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def encrypt_aes(key: bytes, plaintext: str) -> Dict:
    iv = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
    return {'iv': base64.b64encode(iv).decode(), 'ciphertext': base64.b64encode(ciphertext).decode(), 'tag': base64.b64encode(encryptor.tag).decode()}

def decrypt_aes(key: bytes, iv_b64: str, ciphertext_b64: str, tag_b64: str) -> str:
    iv = base64.b64decode(iv_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    tag = base64.b64decode(tag_b64)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    return (decryptor.update(ciphertext) + decryptor.finalize()).decode()

def require_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        session_id = request.headers.get('X-Session-ID')
        if not session_id:
            logger.warning(f"Unauthorized attempt - No session ID - IP: {request.remote_addr}")
            return jsonify({'error': 'Session ID required', 'status': 'unauthorized'}), 401
        if session_id not in sessions:
            logger.warning(f"Invalid session: {session_id}")
            return jsonify({'error': 'Invalid session', 'status': 'unauthorized'}), 401
        session = sessions[session_id]
        if datetime.now() > session['expires_at']:
            del sessions[session_id]
            return jsonify({'error': 'Session expired', 'status': 'expired'}), 401
        g.session_key = session['aes_key']
        g.session_id = session_id
        if request.data and request.is_json:
            try:
                encrypted_data = request.get_json()
                decrypted_body = decrypt_aes(session['aes_key'], encrypted_data['iv'], encrypted_data['ciphertext'], encrypted_data['tag'])
                g.decrypted_body = json.loads(decrypted_body)
            except Exception as e:
                logger.error(f"Decryption error: {e}")
                return jsonify({'error': 'Decryption error', 'status': 'error'}), 400
        return f(*args, **kwargs)
    return decorated_function

@app.route('/public-key', methods=['GET'])
def get_public_key():
    public_key_pem = public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return jsonify({'public_key': public_key_pem, 'algorithm': 'RSA', 'key_size': 2048}), 200

@app.route('/handshake', methods=['POST'])
def handshake():
    data = request.get_json()
    if not data or 'client_id' not in data or 'encrypted_session_key' not in data:
        return jsonify({'error': 'Missing data', 'status': 'error'}), 400
    try:
        encrypted_key = base64.b64decode(data['encrypted_session_key'])
        aes_key = decrypt_rsa(encrypted_key)
        if len(aes_key) != 32:
            return jsonify({'error': 'Invalid AES key', 'status': 'error'}), 400
        session_id = str(uuid.uuid4())
        sessions[session_id] = {'client_id': data['client_id'], 'aes_key': aes_key, 'created_at': datetime.now(), 'expires_at': datetime.now() + timedelta(seconds=SESSION_TIMEOUT)}
        logger.info(f"Session created: {session_id}")
        return jsonify({'status': 'success', 'session_id': session_id, 'validity': SESSION_TIMEOUT}), 200
    except Exception as e:
        logger.error(f"Handshake error: {e}")
        return jsonify({'error': 'Handshake failed', 'status': 'error'}), 500

@app.route('/message', methods=['POST'])
@require_auth
def message():
    decrypted_data = getattr(g, 'decrypted_body', {})
    if 'content' not in decrypted_data:
        return jsonify({'error': 'Empty message', 'status': 'error'}), 400
    logger.info(f"Message received: {decrypted_data['content']}")
    response = {'status': 'success', 'response': f"Message received: {decrypted_data['content']}", 'timestamp': datetime.now().isoformat()}
    encrypted_response = encrypt_aes(g.session_key, json.dumps(response))
    return jsonify(encrypted_response), 200

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'active_sessions': len(sessions), 'rsa_key_size': 2048}), 200

if __name__ == '__main__':
    logger.info("Starting RSA server...")
    generate_rsa_keys()
    app.run(host=SERVER_HOST, port=SERVER_PORT, debug=True)
