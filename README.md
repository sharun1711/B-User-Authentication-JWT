# User Authentication & JWT

Live app: https://b-user-authentication-jwt.onrender.com

## What it does
Users can register, log in and log out. Passwords are hashed with bcrypt, a signed JWT is issued on login and stored in an HTTP-only cookie, and protected routes verify the token. The demo feature is a private notes list: every user only sees their own notes.

## How the security works
- **Password hashing:** `bcrypt` (10 salt rounds). Only the hash is stored, never the password.
- **JWT:** signed with HS256, expires after 1 hour, contains the user id (`sub`) and email.
- **Cookie:** `HttpOnly` (JavaScript can't read it), `SameSite=Strict`, and `Secure` in production.
- **Middleware:** `requireAuth` reads the token from the cookie (or an `Authorization: Bearer` header), verifies the signature and expiry, loads the user, and returns 401 otherwise.
- **Login errors:** the same message for a wrong email or wrong password, so attackers can't tell which emails exist.
- **Rate limiting:** login and register are limited per IP.
- **Secrets:** `JWT_SECRET` comes from an environment variable. No secrets are in the code.

## API
```
POST    /api/auth/register   body: { name, email, password }
POST    /api/auth/login      body: { email, password }  -> sets cookie, returns { user, token }
POST    /api/auth/logout     clears the cookie
GET     /api/auth/me         PROTECTED, current user
GET     /api/notes           PROTECTED, your notes
POST    /api/notes           PROTECTED, body: { text }
DELETE  /api/notes/:id       PROTECTED, delete your note
```
Protected routes return `401` without a valid token.

## Database (SQLite)
```
users  (id, name, email UNIQUE, password_hash, created_at)
notes  (id, user_id -> users.id, text, created_at)
```

## Project structure
```
server/   Express app, auth, middleware, database (index.js)
public/   Frontend (index.html, style.css, app.js)
data/     auth.db (created automatically)
```

## Run it on your computer
```
npm install
JWT_SECRET=any-long-random-string npm start
```
On Windows PowerShell: `$env:JWT_SECRET="any-long-random-string"; npm start`

Open http://localhost:3000. If `JWT_SECRET` is not set, a temporary random one is used and everyone is logged out when the server restarts.

## Deploying
Set the `JWT_SECRET` environment variable in your host's settings (on Render: Environment tab). Use a long random value.

## Notes
On free hosting the database can reset on redeploy, so accounts may be cleared.
