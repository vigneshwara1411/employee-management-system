"""Security tests.  Run:  python -m unittest test_security -v
Uses a temporary folder, so your real data is not touched.
"""
import io
import os
import re
import shutil
import tempfile
import unittest
import zipfile
from datetime import date, datetime, timedelta

TMP = tempfile.mkdtemp()
os.environ["APP_DATA"] = TMP
os.environ.pop("APP_HTTPS", None)
os.environ.pop("APP_PROXY", None)
os.environ.pop("APP_HOSTS", None)
for key in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM"):
    os.environ.pop(key, None)

import app as web  # noqa: E402
import security as sec  # noqa: E402

PW = "Correct-Horse-91"


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


def sql(query, *args):
    db = web.connect()
    try:
        return db.execute(query, args).fetchall()
    finally:
        db.close()


def add(name, role, approved=1, must_change=0):
    email = f"{name}@example.com"
    sql("INSERT INTO users (name,email,role,password,approved,must_change) VALUES (?,?,?,?,?,?)",
        name, email, role, sec.hash_password(PW), approved, must_change)
    user_id = sql("SELECT id FROM users WHERE email=?", email)[0][0]
    if role == "staff":
        sql("INSERT OR IGNORE INTO employee_profiles (user_id) VALUES (?)", user_id)
    return user_id


def token(client, path="/login"):
    client.get(path)
    with client.session_transaction() as s:
        if "csrf" not in s:
            s["csrf"] = "test-token"
        return s["csrf"]


def post(client, path, data=None, **kw):
    data = dict(data or {})
    data["csrf_token"] = token(client)
    return client.post(path, data=data, **kw)


def login(name, role, password=PW, client=None):
    client = client or web.app.test_client()
    response = post(client, "/login", {"email": f"{name}@example.com", "password": password, "role": role})
    return client, response


def full_login(name, role):
    client, response = login(name, role)
    assert response.status_code == 302, response.status_code
    return client


class SecurityTests(unittest.TestCase):
    def setUp(self):
        for table in (
            "notifications", "announcements", "interviews", "job_applications", "job_postings",
            "leave_requests", "leave_balances", "holidays", "attendance", "performance_targets",
            "salary_records", "employee_profiles", "departments", "submissions", "assignees",
            "tasks", "sessions", "users", "attempts", "audit",
        ):
            sql(f"DELETE FROM {table}")
        for name in os.listdir(web.UPLOADS):
            os.remove(os.path.join(web.UPLOADS, name))
        self.admin_id = add("boss", "admin")
        self.staff_id = add("staff", "staff")
        add("staff2", "staff")
        self.s1 = add("anu", "student")
        add("bala", "student")

    def make_task(self, client, **extra):
        due = datetime.now() + timedelta(days=1)
        data = {"title": "Unit 1", "description": "x", "target": "all",
                "date": due.strftime("%Y-%m-%d"), "time": due.strftime("%H:%M"), **extra}
        post(client, "/staff/tasks", data)
        return sql("SELECT MAX(id) FROM tasks")[0][0]

    def upload(self, client, task, name, content):
        return post(client, f"/student/tasks/{task}/upload", {"file": (io.BytesIO(content), name)},
                    follow_redirects=True)

    # ----- login protection -----
    def test_passwords_are_hashed(self):
        stored = sql("SELECT password FROM users")[0][0]
        self.assertNotIn(PW, stored)
        self.assertTrue(stored.startswith("scrypt:"))

    def test_pages_need_login(self):
        c = web.app.test_client()
        for path in ("/admin", "/staff", "/student", "/files/1", "/password"):
            self.assertTrue(c.get(path).location.endswith("/login"), path)

    def test_same_message_for_every_failure(self):
        add("new", "student", approved=0)
        cases = [("anu", "student", "wrong-password"), ("nobody", "student", PW),
                 ("anu", "staff", PW), ("new", "student", PW)]
        replies = set()
        for case in cases:
            _, r = login(*case)
            self.assertEqual(r.status_code, 401)
            replies.add(re.search(r'role="alert">(.*?)<', r.text).group(1))
        self.assertEqual(len(replies), 1)

    def test_brute_force_is_blocked(self):
        c = web.app.test_client()
        for _ in range(5):
            self.assertEqual(login("anu", "student", "bad", c)[1].status_code, 401)
        self.assertEqual(login("anu", "student", PW, c)[1].status_code, 429)

    def test_sql_injection_does_not_log_in(self):
        c = web.app.test_client()
        r = post(c, "/login", {"email": "' OR 1=1 --", "password": "' OR '1'='1", "role": "admin"})
        self.assertEqual(r.status_code, 401)

    def test_all_roles_login_without_two_factor(self):
        for name, role in (("boss", "admin"), ("staff", "staff"), ("anu", "student")):
            client, response = login(name, role)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(response.location, "/")
            self.assertEqual(client.get(f"/{role}").status_code, 200)
        self.assertEqual(web.app.test_client().get("/two-factor").status_code, 404)

    def test_admin_login_requires_email_and_password(self):
        client = web.app.test_client()
        page = client.get("/login?role=admin")
        self.assertNotIn("Login as Admin", page.text)
        self.assertIn('id="login-email"', page.text)
        self.assertIn('id="login-password"', page.text)
        response = post(client, "/login", {"role": "admin", "local_admin_login": "1"})
        self.assertEqual(response.status_code, 401)
        self.assertTrue(client.get("/admin").location.endswith("/login"))

    def test_students_are_created_by_admin(self):
        public = web.app.test_client()
        self.assertEqual(public.get("/register").status_code, 404)
        self.assertNotIn("New student? Sign up", public.get("/login?role=student").text)

        admin = full_login("boss", "admin")
        post(admin, "/admin/users", {
            "name": "New Student", "email": "new@example.com",
            "role": "student", "password": PW,
        })
        row = sql("SELECT role, approved, must_change FROM users WHERE email='new@example.com'")[0]
        self.assertEqual(tuple(row), ("student", 1, 1))

        student, response = login("new", "student")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(student.get("/student").location.endswith("/password"))

    def test_weak_password_rejected(self):
        for weak in ("short", "aaaaaaaaaaaa", "password123"):
            self.assertIsNotNone(sec.password_problem(weak), weak)

    def test_first_login_forces_password_change(self):
        add("temp", "student", must_change=1)
        c = full_login("temp", "student")
        self.assertTrue(c.get("/student").location.endswith("/password"))

    # ----- sessions and browser attacks -----
    def test_csrf_required(self):
        c = full_login("anu", "student")
        self.assertEqual(c.post("/logout").status_code, 400)
        self.assertEqual(c.post("/logout", data={"csrf_token": "wrong"}).status_code, 400)
        self.assertEqual(post(c, "/logout", headers={"Sec-Fetch-Site": "cross-site"}).status_code, 400)

    def test_logout_kills_stolen_cookie(self):
        c = full_login("anu", "student")
        stolen = c.get_cookie("session").value
        post(c, "/logout")
        thief = web.app.test_client()
        thief.set_cookie("session", stolen)
        self.assertTrue(thief.get("/student").location.endswith("/login"))

    def test_forged_cookie_rejected(self):
        c = web.app.test_client()
        c.set_cookie("session", "eyJzaWQiOiJhIn0.fake.signature")
        self.assertEqual(c.get("/admin").status_code, 302)

    def test_idle_timeout(self):
        c = full_login("anu", "student")
        sql("UPDATE sessions SET last_seen = last_seen - ?", web.IDLE_LIMIT + 1)
        self.assertEqual(c.get("/student").status_code, 302)

    def test_password_change_logs_out_other_devices(self):
        a, b = full_login("anu", "student"), full_login("anu", "student")
        post(a, "/password", {"old": PW, "new": "Brand-New-Pass-7", "again": "Brand-New-Pass-7"})
        self.assertEqual(a.get("/student").status_code, 200)
        self.assertEqual(b.get("/student").status_code, 302)

    def test_headers_and_cookie_flags(self):
        r = web.app.test_client().get("/login")
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        cookie = r.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_unknown_host_rejected(self):
        r = web.app.test_client().get("/login", headers={"Host": "evil.example"})
        self.assertEqual(r.status_code, 400)

    def test_xss_is_escaped(self):
        staff = full_login("staff", "staff")
        self.make_task(staff, title="<script>alert(1)</script>")
        page = full_login("anu", "student").get("/student").text
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn("&lt;script&gt;", page)

    # ----- permissions -----
    def test_roles_are_enforced(self):
        student = full_login("anu", "student")
        self.assertEqual(student.get("/admin").status_code, 403)
        self.assertEqual(student.get("/staff").status_code, 403)
        self.assertEqual(post(student, "/admin/users", {}).status_code, 403)
        self.assertEqual(post(student, f"/admin/users/{self.staff_id}/delete").status_code, 403)
        self.assertEqual(post(student, "/staff/tasks", {}).status_code, 403)
        staff = full_login("staff", "staff")
        self.assertEqual(staff.get("/admin").status_code, 403)

    def test_admin_account_cannot_be_deleted_from_web(self):
        admin = full_login("boss", "admin")
        self.assertEqual(post(admin, f"/admin/users/{self.admin_id}/delete").status_code, 404)

    def test_files_and_tasks_are_private(self):
        staff = full_login("staff", "staff")
        task = self.make_task(staff, target="some", students=[str(self.s1)])
        anu, bala = full_login("anu", "student"), full_login("bala", "student")
        self.assertEqual(self.upload(bala, task, "a.pdf", b"%PDF-1").status_code, 404)
        self.upload(anu, task, "பதில்.pdf", b"%PDF-secret")
        sub = sql("SELECT id FROM submissions")[0][0]
        other_staff = full_login("staff2", "staff")
        self.assertEqual(bala.get(f"/files/{sub}").status_code, 404)
        self.assertEqual(other_staff.get(f"/files/{sub}").status_code, 404)
        self.assertEqual(post(other_staff, f"/tasks/{task}/delete").status_code, 404)
        for allowed in (anu, staff, full_login("boss", "admin")):
            r = allowed.get(f"/files/{sub}")
            self.assertEqual(r.data, b"%PDF-secret")
            self.assertIn("attachment", r.headers["Content-Disposition"])

    # ----- uploads -----
    def test_dangerous_uploads_rejected(self):
        task = self.make_task(full_login("staff", "staff"))
        anu = full_login("anu", "student")
        macro = io.BytesIO()
        with zipfile.ZipFile(macro, "w") as z:
            for n in ("[Content_Types].xml", "word/document.xml", "word/vbaProject.bin"):
                z.writestr(n, "x")
        for name, content in [("virus.exe", b"MZ"), ("page.html", b"<script>"), ("fake.pdf", b"MZ.."),
                              ("x.svg", b"<svg>"), ("bad.docx", b"not zip"), ("m.docx", macro.getvalue()),
                              ("a.txt", b"\x00\x01"), ("empty.pdf", b"")]:
            self.upload(anu, task, name, content)
            self.assertEqual(sql("SELECT COUNT(*) FROM submissions")[0][0], 0, name)
        self.assertEqual(os.listdir(web.UPLOADS), [])

    def test_path_traversal_name_is_harmless(self):
        task = self.make_task(full_login("staff", "staff"))
        self.upload(full_login("anu", "student"), task, "../../app.txt", b"hello")
        self.assertEqual(sql("SELECT file_name FROM submissions")[0][0], "app.txt")
        stored = os.listdir(web.UPLOADS)
        self.assertEqual(len(stored), 1)
        self.assertRegex(stored[0], r"^[0-9a-f]{32}$")

    def test_hidden_direction_characters_removed(self):
        self.assertEqual(sec.clean_filename("photo‮gnp.txt"), "photognp.txt")

    def test_large_upload_rejected(self):
        task = self.make_task(full_login("staff", "staff"))
        anu = full_login("anu", "student")
        r = self.upload(anu, task, "big.pdf", b"%PDF-" + b"0" * (web.MAX_FILE + 100_000))
        self.assertEqual(r.status_code, 413)

    # ----- normal working flow -----
    def test_status_and_cleanup(self):
        staff = full_login("staff", "staff")
        task = self.make_task(staff)
        anu = full_login("anu", "student")
        self.assertIn(">Pending<", anu.get("/student").text)
        self.upload(anu, task, "a.pdf", b"%PDF-1")
        self.upload(anu, task, "b.pdf", b"%PDF-2")
        self.assertEqual(len(os.listdir(web.UPLOADS)), 1)
        self.assertIn(">Completed<", anu.get("/student").text)
        bala = full_login("bala", "student")
        sql("UPDATE tasks SET due='2020-01-01T10:00'")
        self.assertIn(">Overdue<", bala.get("/student").text)
        self.assertIn(">Late<", anu.get("/student").text)
        self.assertEqual(post(staff, f"/tasks/{task}/delete").status_code, 302)
        self.assertEqual(os.listdir(web.UPLOADS), [])

    def test_admin_actions(self):
        new = add("new", "student", approved=0)
        admin = full_login("boss", "admin")
        self.assertIn("new@example.com", admin.get("/admin").text)
        post(admin, f"/admin/users/{new}/approve")
        full_login("new", "student")
        post(admin, "/admin/users", {"name": "T", "email": "t@example.com", "role": "admin", "password": PW})
        self.assertEqual(sql("SELECT COUNT(*) FROM users WHERE email='t@example.com'")[0][0], 0)
        student = full_login("anu", "student")
        post(admin, f"/admin/users/{self.s1}/delete")
        self.assertEqual(student.get("/student").status_code, 302)

    def test_admin_dashboard_has_management_sections(self):
        admin = full_login("boss", "admin")
        page = admin.get("/admin").text
        self.assertIn('action="/admin/users"', page)
        self.assertIn('name="role"', page)
        self.assertIn("Pending approvals", page)
        self.assertIn("Reset password", page)
        self.assertIn("Task and submission reports", page)
        self.assertIn("Recent security activity", page)
        self.assertIn('class="admin-menu"', page)
        self.assertIn('href="/admin/modules/add-new-employees"', page)
        self.assertIn("Add new employees", page)
        self.assertIn("Edit employee details", page)
        self.assertIn("Delete employee records", page)
        self.assertIn("View all employee profile", page)
        self.assertIn('id="admin-topic-details"', page)
        for topic in (
            "employees", "attendance", "recruitment", "leave", "salary",
            "performance", "reports", "departments", "roles", "settings",
        ):
            self.assertIn(f'data-topic="{topic}"', page)
        menu = page.split('<nav class="admin-menu"', 1)[1].split("</nav>", 1)[0]
        submenu_links = re.findall(r'href="/admin/modules/([a-z0-9-]+)"', menu)
        self.assertEqual(len(submenu_links), 40)
        self.assertEqual(len(set(submenu_links)), 40)
        self.assertEqual(menu.count('target="_blank" rel="noopener"'), 40)
        self.assertEqual(
            set(submenu_links),
            {item[0] for item in web.ADMIN_SUBMENU_ITEMS},
        )
        self.assertNotIn('href="#approvals"', menu)
        self.assertNotIn('href="#reports"', menu)
        self.assertIn('href="/admin/modules/view-system-activity-logs"', menu)
        for heading in (
            "2. Attendance Management", "3. Recruitment Management", "4. Leave Management",
            "5. Salary Management", "6. Performance Management", "7. Reports &amp; Analytics",
            "8. Department Management", "9. User &amp; Role Management",
            "10. System Settings &amp; Notifications",
        ):
            self.assertIn(heading, menu)

    def test_all_admin_submenu_pages_render_for_admin_only(self):
        admin = full_login("boss", "admin")
        for key, _category, _heading, title in web.ADMIN_SUBMENU_ITEMS:
            response = admin.get(f"/admin/modules/{key}")
            self.assertEqual(response.status_code, 200, key)
            self.assertIn(f"<h1>{title}</h1>", response.text, key)
            self.assertIn("Back to Dashboard", response.text, key)
        self.assertEqual(admin.get("/admin/modules/not-a-menu-item").status_code, 404)
        self.assertEqual(web.app.test_client().get("/admin/modules/add-new-employees").status_code, 302)

    def test_employee_registration_update_photo_and_delete(self):
        admin = full_login("boss", "admin")
        sql("INSERT INTO departments (name,created_at) VALUES (?,?)", "Operations", web.now_text())
        department_id = sql("SELECT id FROM departments WHERE name='Operations'")[0][0]
        values = {
            "name": "New Employee",
            "email": "new-employee@example.com",
            "phone": "+1 (555) 010-0100",
            "gender": "prefer_not_to_say",
            "date_of_birth": "1990-01-02",
            "address": "100 Main Street",
            "department_id": str(department_id),
            "position": "Analyst",
            "hire_date": "2026-01-02",
            "employment_type": "full_time",
            "salary": "52000.25",
            "qualification": "Bachelor degree",
            "emergency_contact": "Jordan Lee +1 555 010 0101",
            "password": PW,
            "submenu": "add-new-employees",
            "profile_photo": (io.BytesIO(b"\x89PNG\r\n\x1a\n"), "profile.png"),
        }
        response = post(admin, "/admin/employees", values)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/admin/modules/add-new-employees"))
        user = sql("SELECT id,password FROM users WHERE email=?", values["email"])[0]
        profile = sql(
            "SELECT employee_code,phone,gender,date_of_birth,address,department_id,position,hire_date,"
            "employment_type,qualification,emergency_contact,profile_photo "
            "FROM employee_profiles WHERE user_id=?",
            user["id"],
        )[0]
        self.assertEqual(profile["employee_code"], f"EMP-{user['id']:06d}")
        self.assertEqual(profile["phone"], values["phone"])
        self.assertEqual(profile["department_id"], department_id)
        self.assertTrue(user["password"].startswith("scrypt:"))
        self.assertEqual(sql(
            "SELECT base_cents FROM salary_records WHERE user_id=?",
            user["id"],
        )[0]["base_cents"], 5200025)
        stored_photo = profile["profile_photo"]
        self.assertTrue(os.path.isfile(os.path.join(web.UPLOADS, stored_photo)))
        self.assertEqual(
            admin.get(f"/admin/employees/{user['id']}/photo").status_code,
            200,
        )
        self.assertIn(
            f"/admin/modules/edit-employee-details?employee_id={user['id']}",
            admin.get("/admin/modules/view-all-employee-profile").text,
        )

        updated = dict(values)
        updated.update({
            "name": "Updated Employee",
            "email": "updated-employee@example.com",
            "salary": "53000.00",
        })
        updated.pop("profile_photo")
        response = post(admin, f"/admin/employees/{user['id']}/edit", updated)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(sql("SELECT name,email FROM users WHERE id=?", user["id"])[0][:],
                         ("Updated Employee", "updated-employee@example.com"))
        self.assertEqual(sql(
            "SELECT profile_photo FROM employee_profiles WHERE user_id=?", user["id"]
        )[0]["profile_photo"], stored_photo)

        response = post(
            admin,
            f"/admin/users/{user['id']}/delete",
            {"submenu": "delete-employee-records"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(sql("SELECT COUNT(*) FROM users WHERE id=?", user["id"])[0][0], 0)
        self.assertFalse(os.path.exists(os.path.join(web.UPLOADS, stored_photo)))

    def test_employee_registration_rejects_invalid_profile_photo(self):
        admin = full_login("boss", "admin")
        sql("INSERT INTO departments (name,created_at) VALUES (?,?)", "Operations", web.now_text())
        department_id = sql("SELECT id FROM departments WHERE name='Operations'")[0][0]
        values = {
            "name": "Invalid Photo",
            "email": "invalid-photo@example.com",
            "phone": "555-010-0100",
            "gender": "other",
            "date_of_birth": "1990-01-02",
            "address": "100 Main Street",
            "department_id": str(department_id),
            "position": "Analyst",
            "hire_date": "2026-01-02",
            "employment_type": "contract",
            "salary": "50000",
            "qualification": "Bachelor degree",
            "emergency_contact": "Taylor Lee 555-010-0101",
            "password": PW,
            "submenu": "add-new-employees",
            "profile_photo": (io.BytesIO(b"not an image"), "profile.png"),
        }
        response = post(admin, "/admin/employees", values, follow_redirects=True)
        self.assertIn("file content is not a real .png file", response.text)
        self.assertEqual(sql("SELECT COUNT(*) FROM users WHERE email=?", values["email"])[0][0], 0)

    def test_submenu_pages_reject_non_admin_users(self):
        staff = full_login("staff", "staff")
        for key in ("add-new-employees", "manage-employee-salary", "give-access-permissions"):
            self.assertEqual(staff.get(f"/admin/modules/{key}").status_code, 403)

    def test_admin_csv_exports_use_database_and_escape_formulas(self):
        admin = full_login("boss", "admin")
        sql(
            "INSERT INTO job_postings (title,description,created_by,created_at) VALUES (?,?,?,?)",
            "Analyst", "Role description", self.admin_id, web.now_text(),
        )
        job_id = sql("SELECT id FROM job_postings ORDER BY id DESC LIMIT 1")[0]["id"]
        sql(
            "INSERT INTO job_applications "
            "(job_id,candidate_name,candidate_email,created_at) VALUES (?,?,?,?)",
            job_id, "=1+1", "candidate@example.com", web.now_text(),
        )
        response = admin.get("/admin/reports/recruitment.csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn("'=1+1", response.data.decode("utf-8-sig"))
        self.assertEqual(admin.get("/admin/reports/unknown.csv").status_code, 404)
        self.assertEqual(web.app.test_client().get("/admin/reports/employees.csv").status_code, 302)

    def test_admin_manual_attendance_performance_and_notification_actions(self):
        admin = full_login("boss", "admin")
        response = post(admin, "/hr/attendance/manual", {
            "user_id": str(self.staff_id),
            "work_date": date.today().isoformat(),
            "check_in": "09:00",
            "check_out": "17:00",
            "correction_note": "Approved correction",
            "submenu": "manage-attendance-correction",
        })
        self.assertTrue(response.location.endswith("/admin/modules/manage-attendance-correction"))
        attendance = sql(
            "SELECT check_in,check_out,correction_note FROM attendance WHERE user_id=?",
            self.staff_id,
        )[0]
        self.assertEqual(tuple(attendance), ("09:00", "17:00", "Approved correction"))

        post(admin, "/hr/performance", {
            "user_id": str(self.staff_id),
            "title": "Quarterly objective",
            "description": "Complete the objective",
            "due_date": "",
            "submenu": "manage-employee-tar",
        })
        target_id = sql("SELECT id FROM performance_targets ORDER BY id DESC LIMIT 1")[0]["id"]
        response = post(
            admin,
            f"/hr/performance/{target_id}/delete",
            {"submenu": "manage-employee-tar"},
        )
        self.assertTrue(response.location.endswith("/admin/modules/manage-employee-tar"))
        self.assertEqual(sql("SELECT COUNT(*) FROM performance_targets WHERE id=?", target_id)[0][0], 0)

        post(admin, "/hr/announcements", {
            "title": "System update",
            "body": "The system was updated.",
            "submenu": "send-company-announcements",
        })
        notification_id = sql("SELECT id FROM notifications ORDER BY id DESC LIMIT 1")[0]["id"]
        response = post(
            admin,
            f"/admin/notifications/{notification_id}/delete",
            {"submenu": "manage-notifications"},
        )
        self.assertTrue(response.location.endswith("/admin/modules/manage-notifications"))
        self.assertEqual(sql("SELECT COUNT(*) FROM notifications WHERE id=?", notification_id)[0][0], 0)

    def test_legacy_employee_profiles_receive_new_columns_and_ids(self):
        legacy_path = os.path.join(TMP, "legacy-employee-profiles.db")
        db = __import__("sqlite3").connect(legacy_path)
        db.executescript(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, "
            "email TEXT NOT NULL UNIQUE, role TEXT NOT NULL, password TEXT NOT NULL, "
            "approved INTEGER NOT NULL DEFAULT 0, must_change INTEGER NOT NULL DEFAULT 0);"
            "CREATE TABLE employee_profiles (user_id INTEGER PRIMARY KEY, department_id INTEGER, "
            "position TEXT NOT NULL DEFAULT '', hire_date TEXT NOT NULL DEFAULT '');"
        )
        db.execute(
            "INSERT INTO users (name,email,role,password,approved) VALUES (?,?,?,?,1)",
            ("Legacy Employee", "legacy@example.com", "staff", sec.hash_password(PW)),
        )
        db.execute("INSERT INTO employee_profiles (user_id) VALUES (1)")
        db.commit()
        db.close()
        previous_path = web.DB_PATH
        try:
            web.DB_PATH = legacy_path
            web.init_db()
            migrated = web.connect()
            try:
                profile = migrated.execute(
                    "SELECT employee_code,phone,profile_photo FROM employee_profiles WHERE user_id=1"
                ).fetchone()
                columns = {row["name"] for row in migrated.execute("PRAGMA table_info(employee_profiles)")}
            finally:
                migrated.close()
            self.assertEqual(profile["employee_code"], "EMP-000001")
            self.assertEqual(profile["phone"], "")
            self.assertEqual(profile["profile_photo"], "")
            self.assertIn("emergency_contact", columns)
        finally:
            web.DB_PATH = previous_path
            if os.path.exists(legacy_path):
                os.remove(legacy_path)

    def test_admin_can_edit_employee_details(self):
        staff = full_login("staff", "staff")
        admin = full_login("boss", "admin")
        response = post(
            admin,
            f"/admin/users/{self.staff_id}/edit",
            {"name": "Updated Staff", "email": "updated-staff@example.com", "role": "staff"},
        )
        self.assertEqual(response.status_code, 302)
        row = sql("SELECT name, email FROM users WHERE id=?", self.staff_id)[0]
        self.assertEqual(tuple(row), ("Updated Staff", "updated-staff@example.com"))
        self.assertTrue(staff.get("/staff").location.endswith("/login"))

    def test_admin_can_create_and_assign_hr_manager_roles(self):
        admin = full_login("boss", "admin")
        for name, role in (("people", "hr"), ("lead", "manager")):
            post(
                admin,
                "/admin/users",
                {
                    "name": name.title(),
                    "email": f"{name}@example.com",
                    "role": role,
                    "password": PW,
                },
            )
            account = sql(
                "SELECT id, role FROM users WHERE email=?", f"{name}@example.com"
            )[0]
            self.assertEqual(account["role"], "staff")
            self.assertEqual(
                sql("SELECT role FROM account_roles WHERE user_id=?", account["id"])[0]["role"],
                role,
            )
            sql("UPDATE users SET must_change=0 WHERE id=?", account["id"])
            client, response = login(name, role)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(client.get(f"/{role}").status_code, 200)
            _, wrong_role = login(name, "staff")
            self.assertEqual(wrong_role.status_code, 401)

    def test_manager_access_is_department_scoped(self):
        sql(
            "INSERT INTO departments (name,created_at) VALUES (?,?)",
            "Engineering", web.now_text(),
        )
        department_id = sql("SELECT id FROM departments WHERE name='Engineering'")[0][0]
        sql("UPDATE employee_profiles SET department_id=? WHERE user_id=?",
            department_id, self.staff_id)
        admin = full_login("boss", "admin")
        self.assertEqual(admin.get("/admin").status_code, 200)
        post(admin, "/admin/users", {
            "name": "Department Manager", "email": "lead@example.com",
            "role": "manager", "password": PW, "department_id": str(department_id),
        })
        manager_id = sql("SELECT id FROM users WHERE email='lead@example.com'")[0][0]
        sql("UPDATE users SET must_change=0 WHERE id=?", manager_id)
        manager = full_login("lead", "manager")

        page = manager.get("/manager")
        self.assertEqual(page.status_code, 200)
        self.assertIn("staff@example.com", page.text)
        self.assertEqual(manager.get("/admin").status_code, 403)
        self.assertEqual(post(manager, "/hr/salaries", {}).status_code, 403)

        post(manager, "/hr/performance", {
            "user_id": str(self.staff_id), "title": "Quarterly objective",
        })
        self.assertEqual(sql("SELECT COUNT(*) FROM performance_targets")[0][0], 1)
        other_department = sql(
            "INSERT INTO departments (name,created_at) VALUES (?,?)",
            "Sales", web.now_text(),
        )
        other_id = sql("SELECT id FROM departments WHERE name='Sales'")[0][0]
        sql("UPDATE employee_profiles SET department_id=? WHERE user_id=?",
            other_id, sql("SELECT id FROM users WHERE email='staff2@example.com'")[0][0])
        post(manager, "/hr/performance", {
            "user_id": str(sql("SELECT id FROM users WHERE email='staff2@example.com'")[0][0]),
            "title": "Out-of-scope target",
        })
        self.assertEqual(sql("SELECT COUNT(*) FROM performance_targets")[0][0], 1)

    def test_employee_attendance_leave_salary_and_notifications(self):
        staff = full_login("staff", "staff")
        post(staff, "/employee/attendance", {"action": "in"})
        post(staff, "/employee/attendance", {"action": "in"})
        post(staff, "/employee/attendance", {"action": "out"})
        record = sql("SELECT * FROM attendance WHERE user_id=?", self.staff_id)[0]
        self.assertTrue(record["check_in"])
        self.assertTrue(record["check_out"])
        self.assertEqual(sql("SELECT COUNT(*) FROM attendance WHERE user_id=?", self.staff_id)[0][0], 1)

        next_monday = date.today() + timedelta(days=(7 - date.today().weekday()) % 7 + 7)
        end = next_monday + timedelta(days=1)
        post(staff, "/employee/leave", {
            "start_date": next_monday.isoformat(), "end_date": end.isoformat(), "reason": "Personal leave",
        })
        leave = sql("SELECT id FROM leave_requests WHERE user_id=?", self.staff_id)[0]
        admin = full_login("boss", "admin")
        post(admin, "/hr/leaves/balance", {
            "user_id": str(self.staff_id), "leave_year": str(next_monday.year), "available_days": "2",
        })
        post(admin, f"/hr/leaves/{leave['id']}/decision", {
            "decision": "approved", "decision_note": "Approved",
        })
        balance = sql(
            "SELECT available_days FROM leave_balances WHERE user_id=? AND leave_year=?",
            self.staff_id, next_monday.year,
        )[0][0]
        self.assertEqual(balance, 0)
        self.assertEqual(sql("SELECT status FROM leave_requests WHERE id=?", leave["id"])[0][0],
                         "approved")

        post(admin, "/hr/salaries", {
            "user_id": str(self.staff_id), "pay_period": "2026-03", "base_salary": "1000.00",
            "bonus": "100.25", "deduction": "50.25",
        })
        salary = sql("SELECT * FROM salary_records WHERE user_id=?", self.staff_id)[0]
        self.assertEqual(salary["base_cents"] + salary["bonus_cents"] - salary["deduction_cents"], 105000)
        self.assertEqual(staff.get(f"/employee/payslips/{salary['id']}").status_code, 200)

        post(admin, "/hr/announcements", {"title": "Office update", "body": "The office is closed Friday."})
        notification = sql("SELECT id FROM notifications WHERE user_id=?", self.staff_id)[0]
        self.assertIn("Office update", staff.get("/employee").text)
        post(staff, f"/notifications/{notification['id']}/read")
        self.assertIsNotNone(sql("SELECT read_at FROM notifications WHERE id=?",
                                 notification["id"])[0][0])

    def test_admin_can_deactivate_and_reactivate_accounts(self):
        admin = full_login("boss", "admin")
        staff = full_login("staff", "staff")
        post(admin, f"/admin/users/{self.staff_id}/deactivate")
        self.assertTrue(staff.get("/staff").location.endswith("/login"))
        self.assertEqual(login("staff", "staff")[1].status_code, 401)
        post(admin, f"/admin/users/{self.staff_id}/activate")
        self.assertEqual(login("staff", "staff")[1].status_code, 302)

    def test_recruitment_and_company_settings_workflows(self):
        admin = full_login("boss", "admin")
        post(admin, "/hr/jobs", {
            "title": "People coordinator", "description": "Coordinate hiring and onboarding.",
        })
        job = sql("SELECT * FROM job_postings")[0]
        self.assertIn("People coordinator", web.app.test_client().get("/jobs").text)
        candidate = web.app.test_client()
        post(candidate, f"/jobs/{job['id']}/apply", {
            "candidate_name": "Candidate One", "candidate_email": "candidate@example.com",
            "message": "I am interested.",
        })
        application = sql("SELECT * FROM job_applications")[0]
        post(admin, f"/hr/applications/{application['id']}/status", {"status": "shortlisted"})
        post(admin, f"/hr/applications/{application['id']}/interview", {
            "scheduled_at": "2027-06-15T10:30", "notes": "First interview",
        })
        self.assertEqual(sql("SELECT status FROM job_applications")[0][0], "shortlisted")
        self.assertEqual(sql("SELECT COUNT(*) FROM interviews")[0][0], 1)

        post(admin, "/hr/settings", {
            "company_name": "Example Company", "company_email": "hr@example.com",
            "company_phone": "555-0100", "company_address": "Main Street",
        })
        self.assertEqual(sql("SELECT value FROM company_settings WHERE name='company_name'")[0][0],
                         "Example Company")
        staff = full_login("staff", "staff")
        self.assertEqual(post(staff, "/hr/settings", {}).status_code, 403)

    def test_admin_cannot_edit_employee_to_duplicate_email(self):
        admin = full_login("boss", "admin")
        response = post(
            admin,
            f"/admin/users/{self.staff_id}/edit",
            {"name": "Updated Staff", "email": "anu@example.com", "role": "staff"},
        )
        self.assertEqual(response.status_code, 302)
        row = sql("SELECT name, email FROM users WHERE id=?", self.staff_id)[0]
        self.assertEqual(tuple(row), ("staff", "staff@example.com"))

    def test_create_admin_command(self):
        sql("DELETE FROM users")
        result = web.app.test_cli_runner().invoke(
            args=["create-admin"], input=f"Boss\nboss@example.com\n{PW}\n{PW}\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(sql("SELECT role FROM users")[0][0], "admin")


if __name__ == "__main__":
    unittest.main()
