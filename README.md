# login_page
Secure login and register system with HTML, CSS, JavaScript frontend and a Node.js backend. Includes password rules, scrypt hashing, brute-force lockout and automated tests.
# Gatehouse Login

A secure login and registration system. The frontend is plain HTML, CSS and JavaScript. The backend is Node.js with **no npm packages** to install.

## Features

- Create account, sign in, sign out, and session check
- Password rules checked in the browser (live checklist and strength bar) and again on the server:
  - at least 8 characters, one lowercase, one uppercase, one number, one special character
  - no spaces, must not contain the username, must not be a commonly used password
- Passwords are hashed with **scrypt** and a random salt. They are never stored in plain text.
- Brute-force protection: 5 wrong attempts lock that username and IP for 15 minutes
- Session cookie is `HttpOnly` and `SameSite=Strict`, and expires after 2 hours
- Security headers (CSP, nosniff, frame deny), request size limit, path-traversal protection, cross-origin check
- Same error message for a wrong password and an unknown username
- 26 automated tests

## Requirements

- [Node.js](https://nodejs.org) 18 or newer (LTS recommended)
- Git (only if you want to push to GitHub)

Check Node is installed:

```bash
node -v
```

## How to run on localhost

1. Download or clone this repository and open a terminal **inside the project folder** (the one that contains `server.js`).
2. Start the server:

```bash
npm start
```

3. You should see:

```
Login app running at http://localhost:3000
```

4. Open **http://localhost:3000** in your browser. Click **Create account**, register, then sign out and sign in again.
5. Stop the server with `Ctrl + C`.

No `npm install` is needed because the project has no dependencies.

### Use a different port

| System | Command |
| --- | --- |
| Windows Command Prompt | `set PORT=3001 && npm start` |
| Windows PowerShell | `$env:PORT=3001; npm start` |
| Mac / Linux | `PORT=3001 npm start` |

### Troubleshooting

- **PowerShell says "running scripts is disabled"**: use Command Prompt (`cmd`) instead, or run `npm.cmd start`, or run `node server.js` directly.
- **"Port 3000 is already in use"**: close the other program or use a different port (see above).
- **"'node' is not recognized"**: install Node.js, then close and reopen the terminal.
- **Page does not open**: make sure the terminal with the server is still open and running.

## How to run the tests

```bash
npm test
```

All 26 tests should pass. They cover password rules, hashing, lockout and unlock, sessions and logout, malformed requests, size limits, cross-origin requests, path traversal and data persistence across restarts.

## Project structure

```
server.js          HTTP server, API routes, static file serving
lib/validate.js    username and password rules
lib/password.js    scrypt hash and verify
lib/ratelimit.js   failed-attempt counter and lockout
lib/store.js       JSON file user storage
public/            frontend (index.html, style.css, app.js)
test/              automated tests
data/users.json    created on first run (ignored by git)
```

## API

All POST requests must send `Content-Type: application/json`.

| Method | Path | Body | Success | Errors |
| --- | --- | --- | --- | --- |
| POST | `/api/register` | `{ "username", "password" }` | 201 + session cookie | 400 invalid input, 409 username taken, 429 too many requests |
| POST | `/api/login` | `{ "username", "password" }` | 200 + session cookie | 400 missing fields, 401 wrong credentials, 429 locked |
| POST | `/api/logout` | `{}` | 200, cookie cleared | |
| GET | `/api/me` | none | 200 + current user | 401 not signed in |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3000` | Port to listen on |
| `HOST` | `127.0.0.1` | Address to listen on (localhost only by default) |
| `COOKIE_SECURE` | `false` | Set to `true` when serving over HTTPS |

## Upload to GitHub

1. Create an empty repository on github.com (do not add a README, one is already included).
2. In the project folder:

```bash
git init
git add .
git commit -m "Add login system"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPO.git
git push -u origin main
```

## Before using this for a real website

This project is good for learning and local use. For a public site you should also:

- replace the JSON file with a real database
- serve it over HTTPS and set `COOKIE_SECURE=true`
- keep sessions in a shared store (they are in memory here and reset when the server restarts)
- add email verification and password reset

## License

MIT
