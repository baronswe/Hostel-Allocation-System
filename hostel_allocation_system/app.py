import os, secrets, sqlite3
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, g
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "change-this-secret-before-deployment"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
)
# Only enable ProxyFix when deployed behind a trusted reverse proxy.
if os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

DATABASE = os.environ.get("DATABASE", "hostel.db")

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def seed_demo_data(db):
    """Add sample hostels and rooms on an empty database so allocation works
    straight away. Set SEED_DEMO=0 to disable."""
    if os.environ.get("SEED_DEMO", "1") != "1":
        return
    if db.execute("SELECT COUNT(*) FROM hostels").fetchone()[0]:
        return
    demo = [
        ("Unity Hall", "Male", "Male students", ["A101", "A102", "A103", "A104"], 4),
        ("Grace Hall", "Female", "Female students", ["B101", "B102", "B103", "B104"], 4),
        ("Campus Lodge", "Any", "Open to all students", ["C101", "C102"], 2),
    ]
    for name, gender, desc, numbers, cap in demo:
        hid = db.execute("INSERT INTO hostels(name, gender, description) VALUES(?,?,?)",
                         (name, gender, desc)).lastrowid
        db.executemany("INSERT INTO rooms(hostel_id, room_number, capacity) VALUES(?,?,?)",
                       [(hid, n, cap) for n in numbers])

def room_availability(db):
    """All rooms with hostel info, occupied count and free spaces (one query)."""
    rows = db.execute("""
        SELECT r.id, r.room_number, r.capacity, h.id AS hostel_id,
               h.name AS hostel, h.gender, COUNT(a.id) AS occupied
        FROM rooms r JOIN hostels h ON h.id = r.hostel_id
        LEFT JOIN applications a ON a.room_id = r.id AND a.status = 'Allocated'
        GROUP BY r.id ORDER BY h.name, r.room_number
    """).fetchall()
    return [dict(r, free=r["capacity"] - r["occupied"]) for r in rows]

def eligible(room, student_gender):
    return room["gender"] == "Any" or room["gender"] == student_gender

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        matric_no TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'student' CHECK(role IN ('admin','student')),
        gender TEXT NOT NULL DEFAULT '' CHECK(gender IN ('','Male','Female')),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS hostels (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        gender TEXT NOT NULL CHECK(gender IN ('Male','Female','Any')),
        description TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS rooms (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hostel_id INTEGER NOT NULL REFERENCES hostels(id) ON DELETE CASCADE,
        room_number TEXT NOT NULL,
        capacity INTEGER NOT NULL CHECK(capacity > 0),
        UNIQUE(hostel_id, room_number)
    );
    CREATE TABLE IF NOT EXISTS applications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        preference TEXT DEFAULT '',
        status TEXT NOT NULL DEFAULT 'Pending'
            CHECK(status IN ('Pending','Allocated','Rejected')),
        room_id INTEGER REFERENCES rooms(id),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_rooms_hostel ON rooms(hostel_id);
    CREATE INDEX IF NOT EXISTS idx_apps_room_status ON applications(room_id, status);
    CREATE INDEX IF NOT EXISTS idx_apps_user_status ON applications(user_id, status);
    """)
    # Upgrade databases created before the gender column existed.
    cols = [c["name"] for c in db.execute("PRAGMA table_info(users)")]
    if "gender" not in cols:
        db.execute("ALTER TABLE users ADD COLUMN gender TEXT NOT NULL DEFAULT '' "
                   "CHECK(gender IN ('','Male','Female'))")
    seed_demo_data(db)
    # Demo admin. Change credentials immediately and set a strong SECRET_KEY.
    admin_email = os.environ.get("ADMIN_EMAIL", "admin@hostel.local").lower()
    admin_password = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
    existing = db.execute("SELECT id FROM users WHERE email = ?", (admin_email,)).fetchone()
    if not existing:
        db.execute(
            "INSERT INTO users(full_name, matric_no, email, password_hash, role) VALUES(?,?,?,?,?)",
            ("System Administrator", "ADMIN001", admin_email,
             generate_password_hash(admin_password), "admin")
        )
    db.commit()

@app.before_request
def security_setup():
    if request.endpoint == "static":
        return
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    # A logged-in user is reloaded from the database, not trusted from form input.
    g.user = None
    if session.get("user_id"):
        g.user = get_db().execute(
            "SELECT id, full_name, matric_no, email, role, gender FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    )
    if request.endpoint == "static":
        response.headers["Cache-Control"] = "public, max-age=3600"
    else:
        response.headers["Cache-Control"] = "no-store"
    return response

def csrf_protect():
    token = request.form.get("csrf_token", "")
    if not secrets.compare_digest(token, session.get("csrf_token", "")):
        abort(400, "Invalid or expired form token.")

@app.context_processor
def inject_globals():
    return {"current_user": getattr(g, "user", None),
            "csrf_token": session.get("csrf_token", "")}

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

def role_required(role):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not g.user:
                return redirect(url_for("login"))
            if g.user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator

@app.route("/")
def index():
    if g.user:
        return redirect(url_for("dashboard"))
    return render_template("home.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        csrf_protect()
        name = request.form.get("full_name", "").strip()
        matric = request.form.get("matric_no", "").strip().upper()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        gender = request.form.get("gender", "")
        if gender not in ("Male", "Female"):
            flash("Select your gender so you can be matched to an eligible hostel.", "error")
        elif not name or len(name) > 100 or not matric or len(matric) > 40:
            flash("Enter a valid name and matriculation number.", "error")
        elif "@" not in email or len(email) > 150:
            flash("Enter a valid email address.", "error")
        elif len(password) < 10:
            flash("Password must contain at least 10 characters.", "error")
        else:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users(full_name, matric_no, email, password_hash, role, gender) VALUES(?,?,?,?,?,?)",
                    (name, matric, email, generate_password_hash(password), "student", gender)
                )
                db.commit()
                flash("Registration successful. You can now log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email or matriculation number is already registered.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        csrf_protect()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()  # prevents session fixation
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "error")
    return render_template("login.html")

@app.post("/logout")
@login_required
def logout():
    csrf_protect()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    if g.user["role"] == "admin":
        stats = {
            "students": db.execute("SELECT COUNT(*) FROM users WHERE role='student'").fetchone()[0],
            "hostels": db.execute("SELECT COUNT(*) FROM hostels").fetchone()[0],
            "rooms": db.execute("SELECT COUNT(*) FROM rooms").fetchone()[0],
            "applications": db.execute("SELECT COUNT(*) FROM applications").fetchone()[0],
        }
        recent = db.execute("""
            SELECT a.id, a.status, u.full_name, u.matric_no, h.name AS hostel,
                   r.room_number
            FROM applications a JOIN users u ON a.user_id=u.id
            LEFT JOIN rooms r ON a.room_id=r.id
            LEFT JOIN hostels h ON r.hostel_id=h.id
            ORDER BY a.created_at DESC LIMIT 8
        """).fetchall()
        return render_template("admin_dashboard.html", stats=stats, recent=recent)
    application = db.execute("""
        SELECT a.*, h.name AS hostel, r.room_number
        FROM applications a LEFT JOIN rooms r ON a.room_id=r.id
        LEFT JOIN hostels h ON r.hostel_id=h.id
        WHERE a.user_id=? ORDER BY a.created_at DESC LIMIT 1
    """, (g.user["id"],)).fetchone()
    return render_template("student_dashboard.html", application=application)

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        csrf_protect()
        db = get_db()
        name = request.form.get("full_name", "").strip()
        gender = request.form.get("gender", g.user["gender"])
        allocated = db.execute(
            "SELECT 1 FROM applications WHERE user_id=? AND status='Allocated'", (g.user["id"],)
        ).fetchone()
        if allocated or g.user["role"] != "student":
            gender = g.user["gender"]  # cannot change category after allocation
        if not name or len(name) > 100:
            flash("Name must be between 1 and 100 characters.", "error")
        elif gender not in ("", "Male", "Female"):
            flash("Select a valid gender option.", "error")
        else:
            db.execute("UPDATE users SET full_name=?, gender=? WHERE id=?", (name, gender, g.user["id"]))
            db.commit()
            flash("Profile updated.", "success")
            return redirect(url_for("profile"))
    locked = bool(get_db().execute(
        "SELECT 1 FROM applications WHERE user_id=? AND status='Allocated'", (g.user["id"],)).fetchone())
    return render_template("profile.html", gender_locked=locked)

@app.route("/apply", methods=["GET", "POST"])
@login_required
def apply():
    if g.user["role"] != "student":
        abort(403)
    db = get_db()
    existing = db.execute(
        "SELECT id FROM applications WHERE user_id=? AND status='Pending'",
        (g.user["id"],)
    ).fetchone()
    if request.method == "POST":
        csrf_protect()
        preference = request.form.get("preference", "").strip()[:100]
        if existing:
            flash("You already have a pending application.", "warning")
        else:
            db.execute("INSERT INTO applications(user_id, preference) VALUES(?,?)",
                       (g.user["id"], preference))
            db.commit()
            flash("Hostel application submitted.", "success")
            return redirect(url_for("dashboard"))
    hostels = db.execute(
        "SELECT name, gender FROM hostels WHERE gender='Any' OR gender=? ORDER BY name",
        (g.user["gender"],)).fetchall()
    return render_template("apply.html", hostels=hostels, existing=existing)

@app.route("/security")
def security():
    return render_template("security.html")

@app.route("/admin/hostels", methods=["GET", "POST"])
@role_required("admin")
def hostels():
    db = get_db()
    if request.method == "POST":
        csrf_protect()
        name = request.form.get("name", "").strip()
        gender = request.form.get("gender", "")
        description = request.form.get("description", "").strip()[:300]
        if not name or len(name) > 80 or gender not in ("Male", "Female", "Any"):
            flash("Provide a valid hostel name and category.", "error")
        else:
            try:
                db.execute("INSERT INTO hostels(name, gender, description) VALUES(?,?,?)",
                           (name, gender, description))
                db.commit()
                flash("Hostel added.", "success")
            except sqlite3.IntegrityError:
                flash("A hostel with that name already exists.", "error")
    rows = db.execute("SELECT * FROM hostels ORDER BY name").fetchall()
    return render_template("hostels.html", hostels=rows)

@app.route("/admin/rooms", methods=["GET", "POST"])
@role_required("admin")
def rooms():
    db = get_db()
    if request.method == "POST":
        csrf_protect()
        try:
            hostel_id = int(request.form.get("hostel_id", ""))
            number = request.form.get("room_number", "").strip()
            capacity = int(request.form.get("capacity", ""))
            if not number or len(number) > 20 or capacity < 1 or capacity > 20:
                raise ValueError
            db.execute("INSERT INTO rooms(hostel_id, room_number, capacity) VALUES(?,?,?)",
                       (hostel_id, number, capacity))
            db.commit()
            flash("Room added.", "success")
        except (ValueError, sqlite3.IntegrityError):
            flash("Check the hostel, room number and capacity. The room may already exist.", "error")
    hostels_list = db.execute("SELECT * FROM hostels ORDER BY name").fetchall()
    return render_template("rooms.html", hostels=hostels_list, rooms=room_availability(db))

@app.route("/admin/applications")
@role_required("admin")
def applications():
    db = get_db()
    q = request.args.get("q", "").strip()[:80]
    rows = db.execute("""
        SELECT a.*, u.full_name, u.matric_no, u.email, u.gender,
               h.name AS hostel, r.room_number
        FROM applications a JOIN users u ON u.id=a.user_id
        LEFT JOIN rooms r ON r.id=a.room_id
        LEFT JOIN hostels h ON h.id=r.hostel_id
        WHERE u.full_name LIKE ? OR u.matric_no LIKE ? OR a.status LIKE ?
        ORDER BY a.created_at DESC
    """, (f"%{q}%", f"%{q}%", f"%{q}%")).fetchall()
    rooms_all = room_availability(db)
    free_rooms = [r for r in rooms_all if r["free"] > 0]
    items = []
    for a in rows:
        item = dict(a, options=[], reason="")
        if a["status"] == "Pending":
            opts = [r for r in free_rooms if eligible(r, a["gender"])]
            # Rooms in the student's preferred hostel come first.
            opts.sort(key=lambda r: (r["hostel"] != a["preference"], r["hostel"], r["room_number"]))
            item["options"] = opts
            if not rooms_all:
                item["reason"] = "No rooms exist yet. Add hostels and rooms first."
            elif not free_rooms:
                item["reason"] = "Every room is full."
            elif not opts:
                item["reason"] = ("No free room matches this student's gender (%s)."
                                  % (a["gender"] or "not set"))
        items.append(item)
    return render_template("applications.html", applications=items, q=q,
                           has_rooms=bool(rooms_all))

@app.post("/admin/allocate/<int:application_id>")
@role_required("admin")
def allocate(application_id):
    csrf_protect()
    db = get_db()
    room_id = request.form.get("room_id", type=int)
    db.execute("BEGIN IMMEDIATE")  # lock so two admins cannot overfill a room
    try:
        application = db.execute(
            "SELECT * FROM applications WHERE id=? AND status='Pending'", (application_id,)
        ).fetchone()
        room = next((r for r in room_availability(db) if r["id"] == room_id), None)
        student = db.execute("SELECT * FROM users WHERE id=?",
                             (application["user_id"],)).fetchone() if application else None
        if not application or not room:
            flash("Application or room is unavailable.", "error")
        elif room["free"] <= 0:
            flash("That room is already full.", "error")
        elif not eligible(room, student["gender"]):
            flash(f"{room['hostel']} is a {room['gender']} hostel and does not match "
                  f"this student's gender ({student['gender'] or 'not set'}).", "error")
        else:
            db.execute("UPDATE applications SET status='Allocated', room_id=? WHERE id=?",
                       (room_id, application_id))
            flash(f"{room['hostel']}, room {room['room_number']} allocated to {student['full_name']}.", "success")
        db.commit()
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("applications"))

@app.post("/admin/reject/<int:application_id>")
@role_required("admin")
def reject(application_id):
    csrf_protect()
    db = get_db()
    db.execute("UPDATE applications SET status='Rejected' WHERE id=? AND status='Pending'",
               (application_id,))
    db.commit()
    flash("Application updated.", "success")
    return redirect(url_for("applications"))

@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="You do not have permission to access this page."), 403

@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="The page you requested was not found."), 404

@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", "Invalid request.")), 400

with app.app_context():
    init_db()

if __name__ == "__main__":
    # Debug is off by default. Use a production WSGI server for deployment.
    app.run(host="127.0.0.1", port=5000, debug=False)
