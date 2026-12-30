import os, tempfile, unittest
DB=tempfile.NamedTemporaryFile(suffix=".sqlite3",delete=False);DB.close()
os.environ["DATABASE_PATH"]=DB.name
os.environ["ADMIN_TOKEN"]="test-admin-token"
import server
from fastapi.testclient import TestClient
class ServerTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  server.init_db();cls.client=TestClient(server.app)
 def test_health(self):
  r=self.client.get("/api/health");self.assertEqual(r.status_code,200);self.assertTrue(r.json()["ok"])
 def test_register_login_me(self):
  login="test_"+os.urandom(3).hex();payload={"login":login,"parol":"StrongPass123!"}
  r=self.client.post("/api/auth/register",json=payload);self.assertEqual(r.status_code,201)
  token=r.json()["token"];me=self.client.get("/api/auth/me",headers={"Authorization":"Bearer "+token})
  self.assertEqual(me.json()["user"]["login"],login)
  self.assertEqual(self.client.post("/api/auth/login",json=payload).status_code,200)
 def test_notes(self):
  r=self.client.post("/register",json={"login":"note_"+os.urandom(3).hex(),"parol":"StrongPass123!"})
  auth={"Authorization":"Bearer "+r.json()["token"]}
  note=self.client.post("/api/notes",json={"title":"Test","content":"Hello"},headers=auth)
  self.assertEqual(note.status_code,201);nid=note.json()["note"]["id"]
  self.assertEqual(self.client.delete(f"/api/notes/{nid}",headers=auth).status_code,200)
 def test_admin_guard(self):
  self.assertEqual(self.client.get("/api/admin/users").status_code,403)
  self.assertEqual(self.client.get("/api/admin/users",headers={"X-Admin-Token":"test-admin-token"}).status_code,200)
if __name__=="__main__":unittest.main()
