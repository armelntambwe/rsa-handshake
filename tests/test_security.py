#!/usr/bin/env python3
import unittest
import requests

BASE_URL = "http://localhost:5000"

class TestRSASecurity(unittest.TestCase):
    def test_public_key(self):
        r = requests.get(f"{BASE_URL}/public-key")
        self.assertEqual(r.status_code, 200)
        self.assertIn('public_key', r.json())
    
    def test_unauthorized(self):
        r = requests.post(f"{BASE_URL}/message", json={})
        self.assertEqual(r.status_code, 401)
    
    def test_invalid_session(self):
        headers = {'X-Session-ID': 'invalid'}
        r = requests.post(f"{BASE_URL}/message", headers=headers, json={})
        self.assertEqual(r.status_code, 401)

if __name__ == '__main__':
    unittest.main()
