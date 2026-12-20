# Gatehouse Login

Login / register system. Frontend: HTML + CSS + JavaScript. Backend: Node.js (no npm packages needed).

## Features
- Register and sign in, sign out, session check
- Password rules (8+ chars, upper, lower, number, special, no spaces, no username inside, not a common password), checked in the browser and again on the server
- Passwords hashed with scrypt + random salt (never stored in plain text)
- Brute-force protection: 5 wrong attempts locks that username+IP for 15 minutes
- HttpOnly, SameSite=Strict session cookie; sessions expire after 2 hours
- Security headers (CSP, nosniff, frame deny), request size limit, path-traversal protection, origin check
- 26 automated tests

## Run on localhost
Requires Node.js 18 or newer.

```bash
npm start
```
Open http://localhost:3000

Different port: `PORT=3001 npm start` (Windows PowerShell: `$env:PORT=3001; npm start`)

## Run tests
```bash
npm test
```

## Upload to GitHub
1. Create an empty repository on github.com (no README).
2. In this folder:
```bash
git init
git add .
git commit -m "Add login system"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPO.git
git push -u origin main
```

## Notes
- Users are saved in `data/users.json` (ignored by git). For a real production site use a proper database and HTTPS, and start with `COOKIE_SECURE=true`.
