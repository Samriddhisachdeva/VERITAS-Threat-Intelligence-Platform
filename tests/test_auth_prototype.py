import os, tempfile, unittest
from pathlib import Path
from fastapi.testclient import TestClient
import auth
from fastapi import FastAPI

class AuthTest(unittest.TestCase):
 def test_flow(self):
  with tempfile.TemporaryDirectory() as d:
   original_db=auth.DB
   auth.DB=Path(d)/"auth.db"
   app=FastAPI(); app.include_router(auth.router)
   c=TestClient(app)
   data={"name":"Demo","email":"demo@example.com","password":"test-password"}
   self.assertEqual(c.post("/api/v1/auth/register",json=data).status_code,200)
   self.assertEqual(c.get("/api/v1/auth/me").status_code,200)
   self.assertEqual(c.post("/api/v1/auth/register",json=data).status_code,409)
   c.post("/api/v1/auth/logout")
   self.assertEqual(c.get("/api/v1/auth/me").status_code,401)
   self.assertEqual(c.post("/api/v1/auth/login",json={**data,"password":"wrong-password"}).status_code,401)
   self.assertEqual(c.post("/api/v1/auth/login",json=data).status_code,200)
   auth.DB=original_db
