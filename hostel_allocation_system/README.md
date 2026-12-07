# Hostel Allocation System

A starter Flask + SQLite project for a university hostel allocation workflow.

## Included
- Responsive home page, registration, login, dashboard and profile
- Student applications and application status
- Admin hostel and room management
- Admin application search and allocation/rejection workflow
- Password hashing, role checks, parameterized SQL, Jinja autoescaping, CSRF tokens
- Secure cookie options, basic security headers and security information page
- Basic automated tests
- Gender-aware room matching: admins only see free rooms the student is eligible for

## Run locally
1. Install Python 3.10 or later.
2. Create and activate a virtual environment.
3. Install dependencies: `pip install -r requirements.txt`
4. Set a strong secret key and admin password:
   - Windows PowerShell:
     `$env:SECRET_KEY="a-long-random-secret"; $env:ADMIN_PASSWORD="Use-A-Strong-Password"`
   - macOS/Linux:
     `export SECRET_KEY="a-long-random-secret"; export ADMIN_PASSWORD="Use-A-Strong-Password"`
5. Run: `python app.py`
6. Open `http://127.0.0.1:5000`

On a brand-new database, sample hostels (Unity Hall, Grace Hall, Campus Lodge) and rooms are added so allocation works immediately. Set `SEED_DEMO=0` to disable this and add your own on the Hostels and Rooms pages.

Demo admin email defaults to `admin@hostel.local`; set `ADMIN_EMAIL` and `ADMIN_PASSWORD` before first run. The database is created automatically.

## Tests
Run `python -m unittest discover -s tests`.

## Important before real deployment
- This is an educational starter, not a production-certified accommodation platform.
- Change the default admin credentials and SECRET_KEY. Never commit secrets.
- Set `COOKIE_SECURE=1` only when HTTPS is configured.
- Deploy behind a properly configured HTTPS reverse proxy and production WSGI server; do not use Flask's development server in production.
- Add rate limiting, password reset with expiring one-time tokens, email verification, audit logs, backups, monitoring and database migration management.
- Students choose their gender at registration and the server enforces it when allocating to Male/Female hostels. This is self-declared; if your institution needs verified data, import it from official records instead.
- Add institutional rules for priority, payment confirmation, disability accommodation, appeals and allocation conflicts before real use.
- The app uses SQLite for demonstration. Consider PostgreSQL for multi-user production deployment.
