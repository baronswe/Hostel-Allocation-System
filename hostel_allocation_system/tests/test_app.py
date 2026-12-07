import os, tempfile, unittest
os.environ["SEED_DEMO"] = "0"  # tests build their own data
from app import app, get_db

class HostelAppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False)
        self.tmp.close()
        app.config.update(TESTING=True, DATABASE=self.tmp.name, SECRET_KEY="test-secret")
        # app.py's DATABASE is module-level; point it to the temporary database.
        import app as app_module
        app_module.DATABASE = self.tmp.name
        with app.app_context():
            get_db().executescript("""
            DROP TABLE IF EXISTS applications; DROP TABLE IF EXISTS rooms;
            DROP TABLE IF EXISTS hostels; DROP TABLE IF EXISTS users;
            """)
            app_module.init_db()
        self.client = app.test_client()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def token(self):
        self.client.get("/login")  # a page load creates the session's CSRF token
        with self.client.session_transaction() as sess:
            return sess["csrf_token"]

    def test_registration_and_login(self):
        token = self.token()
        response = self.client.post("/register", data={
            "csrf_token": token, "full_name": "Test Student", "matric_no": "T001",
            "gender": "Male", "email": "student@example.com", "password": "StrongPass123"
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        token = self.token()
        response = self.client.post("/login", data={
            "csrf_token": token, "email": "student@example.com",
            "password": "StrongPass123"
        })
        self.assertEqual(response.status_code, 302)

    def test_student_cannot_access_admin_hostels(self):
        token = self.token()
        self.client.post("/register", data={
            "csrf_token": token, "full_name": "Test Student", "matric_no": "T002",
            "gender": "Male", "email": "student2@example.com", "password": "StrongPass123"
        })
        self.client.post("/login", data={
            "csrf_token": self.token(), "email": "student2@example.com",
            "password": "StrongPass123"
        })
        self.assertEqual(self.client.get("/admin/hostels").status_code, 403)

    # ---- allocation workflow ----
    def register(self, matric, email, gender):
        self.client.post("/register", data={
            "csrf_token": self.token(), "full_name": "S " + matric, "matric_no": matric,
            "gender": gender, "email": email, "password": "StrongPass123"})

    def login(self, email, password="StrongPass123"):
        self.client.post("/logout", data={"csrf_token": self.token()})
        self.client.post("/login", data={"csrf_token": self.token(), "email": email, "password": password})

    def setup_rooms(self):
        import app as m
        with app.app_context():
            db = get_db()
            db.execute("INSERT INTO hostels(name, gender) VALUES('Male Hall','Male'),('Female Hall','Female')")
            db.execute("INSERT INTO rooms(hostel_id, room_number, capacity) VALUES(1,'M1',1),(2,'F1',1)")
            db.commit()

    def apply(self):
        self.client.post("/apply", data={"csrf_token": self.token(), "preference": ""})

    def test_room_options_match_gender_and_capacity(self):
        self.setup_rooms()
        self.register("M001", "m1@example.com", "Male")
        self.register("M002", "m2@example.com", "Male")
        self.login("m1@example.com"); self.apply()
        self.login("m2@example.com"); self.apply()
        self.login("admin@hostel.local", "ChangeMe123!")
        page = self.client.get("/admin/applications").get_data(as_text=True)
        self.assertIn("Male Hall", page)
        self.assertNotIn("Female Hall \u00b7", page)  # not offered to male students
        # Allocate the only male room to the first student
        self.client.post("/admin/allocate/1", data={"csrf_token": self.token(), "room_id": 1})
        # Room is full, so the second student is refused and sees a reason
        self.client.post("/admin/allocate/2", data={"csrf_token": self.token(), "room_id": 1})
        with app.app_context():
            rows = get_db().execute("SELECT status FROM applications ORDER BY id").fetchall()
        self.assertEqual([r["status"] for r in rows], ["Allocated", "Pending"])
        page = self.client.get("/admin/applications").get_data(as_text=True)
        self.assertIn("No free room matches", page)

    def test_gender_mismatch_is_rejected_server_side(self):
        self.setup_rooms()
        self.register("M003", "m3@example.com", "Male")
        self.login("m3@example.com"); self.apply()
        self.login("admin@hostel.local", "ChangeMe123!")
        self.client.post("/admin/allocate/1", data={"csrf_token": self.token(), "room_id": 2})
        with app.app_context():
            status = get_db().execute("SELECT status FROM applications").fetchone()["status"]
        self.assertEqual(status, "Pending")

if __name__ == "__main__":
    unittest.main()
