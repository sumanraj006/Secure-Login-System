# Secure Login System — Cybersecurity Internship Project

A responsive Flask authentication application demonstrating secure password storage, parameterized SQL, CSRF protection, session management, login rate limiting and optional TOTP two-factor authentication.

## Requirements
- Python 3.10 or newer
- pip
- A modern browser

## Run on Windows
1. Extract the ZIP file.
2. Open Command Prompt or PowerShell in the extracted `secure_login_system` folder.
3. Create a virtual environment:

   ```powershell
   py -m venv venv
   .\venv\Scripts\activate
   ```
4. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```
5. Set a secret key for local use:

   ```powershell
   $env:SECRET_KEY = (py -c "import secrets; print(secrets.token_urlsafe(48))")
   ```
6. Start the application:

   ```powershell
   py app.py
   ```
7. Open `http://127.0.0.1:5000` in your browser.

## Run on macOS / Linux
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python app.py
```
Then open `http://127.0.0.1:5000`.

## Test on another device on the same Wi-Fi
- Find the computer's local IPv4 address (`ipconfig` on Windows, `ip addr` on Linux, or `ifconfig` on macOS).
- Keep the Flask app running.
- On the other device, open `http://YOUR-COMPUTER-IP:5000`.
- Allow Python through the computer's private-network firewall if prompted.
- Both devices must be on the same trusted Wi-Fi network.

Do not expose the development server directly to the public internet.

## 2FA setup
1. Register and sign in.
2. Choose **Set up 2FA** on the dashboard.
3. Scan the QR code using an authenticator app such as Google Authenticator, Microsoft Authenticator, or Aegis.
4. Enter the six-digit code to enable 2FA.
5. Log out and sign in again to test the second step.

Keep the manual setup key private. This educational version does not implement recovery codes.

## Security controls demonstrated
- bcrypt with per-password salt and cost factor 12.
- Parameterized SQLite queries.
- Server-side validation of username, email and password.
- CSRF tokens on forms.
- HTTP-only and SameSite session cookies.
- 30-minute session lifetime.
- Login and registration rate limits.
- Basic security response headers and a restrictive Content Security Policy.
- TOTP-based 2FA.

## Important production hardening
This is an internship/demo project, not a security-audited identity provider. Before public deployment:
- Use HTTPS and set `COOKIE_SECURE=1`.
- Set a strong random `SECRET_KEY` using the hosting provider's secret manager.
- Replace Flask's development server with a production WSGI server such as Waitress or Gunicorn.
- Use a persistent rate-limit backend (for example Redis); the default limiter storage is in-memory.
- Encrypt TOTP secrets at rest and implement one-time recovery codes.
- Add email verification, password reset, account lockout/risk monitoring and audit logging.
- Add automated security tests and review dependency updates.
- Never commit real secrets, the database, or virtual-environment files to source control.

## Suggested internship demonstration
1. Register a user and show that the database contains a bcrypt hash, not the original password.
2. Try a weak password and demonstrate validation.
3. Sign in with valid credentials.
4. Enable 2FA and demonstrate the authenticator challenge.
5. Try repeated invalid logins to demonstrate rate limiting.
6. Log out and show that the protected dashboard redirects to login.
7. Test the responsive layout on a phone and desktop.

## Database
The SQLite database `users.db` is created automatically the first time the application starts. It is local to the project folder.
