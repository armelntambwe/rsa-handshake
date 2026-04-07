#!/usr/bin/env python3
import os
import json
import uuid
import base64
import logging
from typing import Dict, Optional

import requests
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

SERVER_HOST = os.environ.get('SERVER_HOST', 'localhost')
SERVER_PORT = os.environ.get('SERVER_PORT', 5000)
BASE_URL = f"http://{SERVER_HOST}:{SERVER_PORT}"

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class RSAClient:
    def __init__(self):
        self.client_id = str(uuid.uuid4())
        self.session_id = None
        self.aes_key = None
        self.server_public_key = None
    
    def get_server_public_key(self) -> bool:
        try:
            response = requests.get(f"{BASE_URL}/public-key", timeout=10)
            response.raise_for_status()
            data = response.json()
            self.server_public_key = serialization.load_pem_public_key(
                data['public_key'].encode(), 
                backend=default_backend()
            )
            logger.info(f"Public key retrieved - {data['key_size']} bits")
            return True
        except Exception as e:
            logger.error(f"Error: {e}")
            return False
    
    def generate_aes_key(self) -> None:
        self.aes_key = os.urandom(32)
        logger.info("AES-256 key generated")
    
    def encrypt_aes_with_rsa(self) -> str:
        encrypted = self.server_public_key.encrypt(
            self.aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return base64.b64encode(encrypted).decode()
    
    def perform_handshake(self) -> bool:
        if not self.server_public_key:
            return False
        
        self.generate_aes_key()
        encrypted_aes_key_b64 = self.encrypt_aes_with_rsa()
        
        handshake_data = {
            'client_id': self.client_id,
            'encrypted_session_key': encrypted_aes_key_b64
        }
        
        logger.info(f"Sending handshake with client_id: {self.client_id}")
        
        try:
            response = requests.post(
                f"{BASE_URL}/handshake", 
                json=handshake_data, 
                timeout=10
            )
            logger.info(f"Response status: {response.status_code}")
            
            if response.status_code == 200:
                data = response.json()
                if data['status'] == 'success':
                    self.session_id = data['session_id']
                    logger.info(f"Handshake successful! Session: {self.session_id[:8]}...")
                    logger.info(f"Validity: {data['validity']} seconds")
                    return True
            else:
                logger.error(f"Handshake failed: {response.text}")
                return False
        except Exception as e:
            logger.error(f"Handshake error: {e}")
            return False
    
    def encrypt_message(self, plaintext: str) -> Dict:
        iv = os.urandom(12)
        cipher = Cipher(
            algorithms.AES(self.aes_key), 
            modes.GCM(iv), 
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
        return {
            'iv': base64.b64encode(iv).decode(),
            'ciphertext': base64.b64encode(ciphertext).decode(),
            'tag': base64.b64encode(encryptor.tag).decode()
        }
    
    def decrypt_response(self, encrypted_response: Dict) -> Optional[str]:
        try:
            iv = base64.b64decode(encrypted_response['iv'])
            ciphertext = base64.b64decode(encrypted_response['ciphertext'])
            tag = base64.b64decode(encrypted_response['tag'])
            cipher = Cipher(
                algorithms.AES(self.aes_key), 
                modes.GCM(iv, tag), 
                backend=default_backend()
            )
            decryptor = cipher.decryptor()
            return (decryptor.update(ciphertext) + decryptor.finalize()).decode()
        except Exception as e:
            logger.error(f"Decryption error: {e}")
            return None
    
    def send_message(self, content: str) -> bool:
        if not self.session_id:
            logger.error("No active session")
            return False
        
        encrypted_message = self.encrypt_message(json.dumps({'content': content}))
        headers = {
            'X-Session-ID': self.session_id,
            'Content-Type': 'application/json'
        }
        
        try:
            response = requests.post(
                f"{BASE_URL}/message", 
                json=encrypted_message, 
                headers=headers, 
                timeout=10
            )
            
            if response.status_code == 200:
                decrypted = self.decrypt_response(response.json())
                if decrypted:
                    data = json.loads(decrypted)
                    logger.info(f"Server response: {data['response']}")
                    return True
            else:
                error = response.json()
                logger.error(f"Error: {error.get('error', 'Unknown')}")
                return False
        except Exception as e:
            logger.error(f"Error: {e}")
            return False
    
    def simulate_mitm(self):
        logger.warning("\n=== MITM ATTACK SIMULATION ===")
        logger.info("Attempting with fake session ID...")
        try:
            response = requests.post(
                f"{BASE_URL}/message", 
                headers={'X-Session-ID': 'fake-id', 'Content-Type': 'application/json'}, 
                json={'iv': 'test', 'ciphertext': 'test', 'tag': 'test'}, 
                timeout=5
            )
            if response.status_code == 401:
                logger.info("Attack rejected (HTTP 401 Unauthorized)")
            else:
                logger.warning(f"Unexpected response: {response.status_code}")
        except Exception as e:
            logger.info(f"Rejected: {e}")

def interactive_mode(client: RSAClient):
    print("\n" + "="*50)
    print("CLIENT RSA - SECURE MESSAGING")
    print("="*50)
    
    if not client.perform_handshake():
        print("Handshake failed!")
        return
    
    print("\nHandshake successful!")
    print("\nCommands: type message | 'mitm' | 'quit'")
    print("-"*50)
    
    while True:
        try:
            msg = input("\nMessage: ").strip()
            if msg.lower() in ['quit', 'exit']:
                print("Goodbye!")
                break
            elif msg.lower() == 'mitm':
                client.simulate_mitm()
            elif msg:
                print("Encrypting...")
                if client.send_message(msg):
                    print("Sent successfully!")
                else:
                    print("Send failed")
        except KeyboardInterrupt:
            print("\nGoodbye!")
            break

def main():
    print("\nStarting RSA client...")
    client = RSAClient()
    if client.get_server_public_key():
        interactive_mode(client)
    else:
        print("Cannot contact server. Make sure it is running.")

if __name__ == '__main__':
    main()
