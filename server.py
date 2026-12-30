#!/usr/bin/env python3
"""Personal Document Vault - Backend Server."""

import base64
import email.parser
import email.policy
import hashlib
import hmac
import http.cookies
import http.server
import json
import mimetypes
import os
import secrets
import sqlite3
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
DB_PATH = os.path.join(BASE_DIR, "vault.db")
SECRET_KEY = os.environ.get("VAULT_SECRET", "dev-secret-key-change-in-prod-9f8a7b6c")
PORT = int(os.environ.get("PORT", "8080"))
CLERK_PUBLISHABLE_KEY = (
    os.environ.get("CLERK_PUBLISHABLE_KEY")
    or os.environ.get("NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY")
    or ""
)
CLERK_SECRET_KEY = os.environ.get("CLERK_SECRET_KEY", "")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, name),
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                folder_id INTEGER,
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                category TEXT NOT NULL DEFAULT 'Other',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id),
                FOREIGN KEY (folder_id) REFERENCES folders (id) ON DELETE SET NULL
            )
            """
        )
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(documents)").fetchall()]
        if "folder_id" not in cols:
            conn.execute("ALTER TABLE documents ADD COLUMN folder_id INTEGER")
        conn.commit()


def hash_password(password: str, salt: str = None):
    if salt is None:
        salt = secrets.token_hex(16)
    pw_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000
    ).hex()
    return pw_hash, salt


def sign_token(user_id: int) -> str:
    payload = f"{user_id}:{secrets.token_hex(8)}"
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_token(token: str):
    if not token:
        return None
    parts = token.split(":")
    if len(parts) != 3:
        return None
    user_id_str, nonce, sig = parts
    payload = f"{user_id_str}:{nonce}"
    expected_sig = hmac.new(
        SECRET_KEY.encode(), payload.encode(), hashlib.sha256
    ).hexdigest()
    if hmac.compare_digest(sig, expected_sig):
        try:
            return int(user_id_str)
        except ValueError:
            return None
    return None


class VaultHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Clean concise logging
        print(f"[{self.log_date_time_string()}] {args[0]}")

    def send_json(self, status: int, data: dict, cookies=None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if cookies:
            for c in cookies:
                self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def get_current_user(self):
        # 1. Check Clerk Bearer token
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            try:
                parts = token.split(".")
                if len(parts) == 3:
                    payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
                    payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
                    sub = payload.get("sub")
                    exp = payload.get("exp", 0)
                    if sub and exp > time.time():
                        with get_db() as conn:
                            row = conn.execute(
                                "SELECT id, name, email, created_at FROM users WHERE email = ?",
                                (sub,),
                            ).fetchone()
                            if not row:
                                pw_hash, salt = hash_password(secrets.token_hex(32))
                                now = datetime.now(timezone.utc).isoformat()
                                cur = conn.execute(
                                    "INSERT INTO users (name, email, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)",
                                    (sub, sub, pw_hash, salt, now),
                                )
                                conn.commit()
                                row = conn.execute(
                                    "SELECT id, name, email, created_at FROM users WHERE id = ?",
                                    (cur.lastrowid,),
                                ).fetchone()
                            return dict(row)
            except Exception:
                pass

        # 2. Fallback to local session cookie
        cookie_header = self.headers.get("Cookie", "")
        cookies = http.cookies.SimpleCookie()
        cookies.load(cookie_header)
        if "vault_session" not in cookies:
            return None
        user_id = verify_token(cookies["vault_session"].value)
        if not user_id:
            return None
        with get_db() as conn:
            row = conn.execute(
                "SELECT id, name, email, created_at FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None

    def make_session_cookie(self, token: str, max_age: int = 86400 * 7):
        c = http.cookies.SimpleCookie()
        c["vault_session"] = token
        c["vault_session"]["path"] = "/"
        c["vault_session"]["httponly"] = True
        c["vault_session"]["samesite"] = "Lax"
        c["vault_session"]["max-age"] = max_age
        return c["vault_session"].OutputString()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/google":
            if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
                self.send_response(302)
                self.send_header("Location", "/?error=Google+Sign-In+is+not+configured+yet")
                self.end_headers()
                return
            state = secrets.token_hex(16)
            proto = self.headers.get("X-Forwarded-Proto", "http")
            host = self.headers.get("Host", f"127.0.0.1:{PORT}")
            redirect_uri = f"{proto}://{host}/api/auth/google/callback"
            params = urllib.parse.urlencode(
                {
                    "client_id": GOOGLE_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "scope": "openid email profile",
                    "state": state,
                    "prompt": "select_account",
                }
            )
            c = http.cookies.SimpleCookie()
            c["oauth_state"] = state
            c["oauth_state"]["path"] = "/"
            c["oauth_state"]["httponly"] = True
            c["oauth_state"]["max-age"] = 300
            self.send_response(302)
            self.send_header("Set-Cookie", c["oauth_state"].OutputString())
            self.send_header("Location", f"https://accounts.google.com/o/oauth2/v2/auth?{params}")
            self.end_headers()
            return

        if path == "/api/auth/google/callback":
            qs = urllib.parse.parse_qs(parsed.query)
            code = qs.get("code", [""])[0]
            state = qs.get("state", [""])[0]
            cookie_header = self.headers.get("Cookie", "")
            cookies = http.cookies.SimpleCookie()
            cookies.load(cookie_header)
            saved_state = cookies["oauth_state"].value if "oauth_state" in cookies else ""

            if not code or not state or not hmac.compare_digest(state, saved_state):
                self.send_response(302)
                self.send_header("Location", "/?error=Google+Sign-In+failed")
                self.end_headers()
                return

            proto = self.headers.get("X-Forwarded-Proto", "http")
            host = self.headers.get("Host", f"127.0.0.1:{PORT}")
            redirect_uri = f"{proto}://{host}/api/auth/google/callback"

            try:
                token_data = urllib.parse.urlencode(
                    {
                        "code": code,
                        "client_id": GOOGLE_CLIENT_ID,
                        "client_secret": GOOGLE_CLIENT_SECRET,
                        "redirect_uri": redirect_uri,
                        "grant_type": "authorization_code",
                    }
                ).encode("utf-8")
                req = urllib.request.Request(
                    "https://oauth2.googleapis.com/token",
                    data=token_data,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    tokens = json.loads(resp.read().decode("utf-8"))

                info_req = urllib.request.Request(
                    "https://www.googleapis.com/oauth2/v2/userinfo",
                    headers={"Authorization": f"Bearer {tokens['access_token']}"},
                )
                with urllib.request.urlopen(info_req, timeout=10) as resp:
                    profile = json.loads(resp.read().decode("utf-8"))
            except Exception:
                self.send_response(302)
                self.send_header("Location", "/?error=Could+not+verify+Google+account")
                self.end_headers()
                return

            email_addr = (profile.get("email") or "").strip().lower()
            name = (profile.get("name") or email_addr.split("@")[0]).strip()
            if not email_addr:
                self.send_response(302)
                self.send_header("Location", "/?error=No+email+from+Google")
                self.end_headers()
                return

            with get_db() as conn:
                user = conn.execute(
                    "SELECT id FROM users WHERE email = ?", (email_addr,)
                ).fetchone()
                if user:
                    user_id = user["id"]
                else:
                    pw_hash, salt = hash_password(secrets.token_hex(32))
                    now = datetime.now(timezone.utc).isoformat()
                    cur = conn.execute(
                        "INSERT INTO users (name, email, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)",
                        (name, email_addr, pw_hash, salt, now),
                    )
                    user_id = cur.lastrowid
                    conn.commit()

            session_cookie = self.make_session_cookie(sign_token(user_id))
            self.send_response(302)
            self.send_header("Set-Cookie", session_cookie)
            self.send_header("Location", "/")
            self.end_headers()
            return

        if path == "/api/config":
            return self.send_json(200, {"clerkPublishableKey": CLERK_PUBLISHABLE_KEY})

        if path == "/api/me":
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            return self.send_json(200, {"user": user})

        if path == "/api/folders":
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            with get_db() as conn:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT f.id, f.name, f.created_at, COUNT(d.id) AS doc_count
                        FROM folders f
                        LEFT JOIN documents d ON d.folder_id = f.id AND d.user_id = f.user_id
                        WHERE f.user_id = ?
                        GROUP BY f.id
                        ORDER BY f.name COLLATE NOCASE ASC
                        """,
                        (user["id"],),
                    ).fetchall()
                ]
            return self.send_json(200, {"folders": rows})

        if path == "/api/documents":
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            qs = urllib.parse.parse_qs(parsed.query)
            search = qs.get("q", [""])[0].strip().lower()
            category = qs.get("category", ["All"])[0]
            folder_id = qs.get("folder_id", ["all"])[0]

            query = """
                SELECT d.id, d.folder_id, f.name AS folder_name, d.original_name,
                       d.mime_type, d.size_bytes, d.category, d.created_at
                FROM documents d
                LEFT JOIN folders f ON d.folder_id = f.id
                WHERE d.user_id = ?
            """
            params = [user["id"]]
            if category and category != "All":
                query += " AND d.category = ?"
                params.append(category)
            if folder_id == "unfiled":
                query += " AND d.folder_id IS NULL"
            elif folder_id and folder_id != "all":
                try:
                    query += " AND d.folder_id = ?"
                    params.append(int(folder_id))
                except ValueError:
                    return self.send_json(400, {"error": "Invalid folder_id"})
            query += " ORDER BY d.id DESC"

            with get_db() as conn:
                rows = [dict(r) for r in conn.execute(query, params).fetchall()]
            if search:
                rows = [r for r in rows if search in r["original_name"].lower()]
            return self.send_json(200, {"documents": rows})

        if path.startswith("/api/documents/") and path.endswith("/download"):
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            try:
                doc_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                return self.send_json(400, {"error": "Invalid document ID"})

            with get_db() as conn:
                doc = conn.execute(
                    "SELECT * FROM documents WHERE id = ? AND user_id = ?",
                    (doc_id, user["id"]),
                ).fetchone()
            if not doc:
                return self.send_json(404, {"error": "Document not found"})

            file_path = os.path.join(UPLOAD_DIR, str(user["id"]), doc["stored_name"])
            if not os.path.exists(file_path):
                return self.send_json(404, {"error": "File missing on disk"})

            qs = urllib.parse.parse_qs(parsed.query)
            inline = qs.get("inline", ["0"])[0] == "1"
            disposition = "inline" if inline else "attachment"

            with open(file_path, "rb") as f:
                data = f.read()

            self.send_response(200)
            self.send_header("Content-Type", doc["mime_type"])
            self.send_header("Content-Length", str(len(data)))
            self.send_header(
                "Content-Disposition",
                f'{disposition}; filename="{doc["original_name"]}"',
            )
            self.end_headers()
            self.wfile.write(data)
            return

        # Serve static files
        if path == "/":
            path = "/index.html"
        safe_path = os.path.normpath(path.lstrip("/"))
        full_path = os.path.join(STATIC_DIR, safe_path)
        if not full_path.startswith(STATIC_DIR) or not os.path.isfile(full_path):
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")
            return

        mime, _ = mimetypes.guess_type(full_path)
        with open(full_path, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path

        if path == "/api/signup":
            try:
                body = self.read_json_body()
            except Exception:
                return self.send_json(400, {"error": "Invalid JSON"})

            name = (body.get("name") or "").strip()
            email_addr = (body.get("email") or "").strip().lower()
            password = body.get("password") or ""

            if not name or not email_addr or len(password) < 6:
                return self.send_json(
                    400,
                    {"error": "Name, valid email, and password (6+ chars) are required."},
                )

            pw_hash, salt = hash_password(password)
            now = datetime.now(timezone.utc).isoformat()
            try:
                with get_db() as conn:
                    cur = conn.execute(
                        "INSERT INTO users (name, email, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)",
                        (name, email_addr, pw_hash, salt, now),
                    )
                    user_id = cur.lastrowid
                    conn.commit()
            except sqlite3.IntegrityError:
                return self.send_json(409, {"error": "An account with this email already exists."})

            token = sign_token(user_id)
            cookie = self.make_session_cookie(token)
            return self.send_json(
                201,
                {"user": {"id": user_id, "name": name, "email": email_addr}},
                cookies=[cookie],
            )

        if path == "/api/login":
            try:
                body = self.read_json_body()
            except Exception:
                return self.send_json(400, {"error": "Invalid JSON"})

            email_addr = (body.get("email") or "").strip().lower()
            password = body.get("password") or ""

            with get_db() as conn:
                user = conn.execute(
                    "SELECT * FROM users WHERE email = ?", (email_addr,)
                ).fetchone()

            if not user:
                return self.send_json(401, {"error": "Invalid email or password."})

            pw_hash, _ = hash_password(password, user["salt"])
            if not hmac.compare_digest(pw_hash, user["password_hash"]):
                return self.send_json(401, {"error": "Invalid email or password."})

            token = sign_token(user["id"])
            cookie = self.make_session_cookie(token)
            return self.send_json(
                200,
                {"user": {"id": user["id"], "name": user["name"], "email": user["email"]}},
                cookies=[cookie],
            )

        if path == "/api/logout":
            cookie = self.make_session_cookie("", max_age=0)
            return self.send_json(200, {"ok": True}, cookies=[cookie])

        if path == "/api/folders":
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            try:
                body = self.read_json_body()
            except Exception:
                return self.send_json(400, {"error": "Invalid JSON"})
            name = (body.get("name") or "").strip()
            if not name or len(name) > 50:
                return self.send_json(400, {"error": "Folder name (1-50 chars) is required."})
            now = datetime.now(timezone.utc).isoformat()
            try:
                with get_db() as conn:
                    cur = conn.execute(
                        "INSERT INTO folders (user_id, name, created_at) VALUES (?, ?, ?)",
                        (user["id"], name, now),
                    )
                    folder_id = cur.lastrowid
                    conn.commit()
            except sqlite3.IntegrityError:
                return self.send_json(409, {"error": "A folder with this name already exists."})
            return self.send_json(
                201,
                {"folder": {"id": folder_id, "name": name, "created_at": now, "doc_count": 0}},
            )

        if path == "/api/documents":
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})

            content_type = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in content_type:
                return self.send_json(400, {"error": "Expected multipart/form-data"})

            length = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > 50 * 1024 * 1024:  # 50MB limit
                return self.send_json(400, {"error": "File size must be between 1B and 50MB"})

            raw_body = self.rfile.read(length)
            raw_msg = (
                f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
                + raw_body
            )
            msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_msg)

            category = "Other"
            folder_id = None
            uploaded_files = []
            for part in msg.iter_parts():
                cd = part.get("Content-Disposition", "")
                if not cd:
                    continue
                name = part.get_param("name", header="Content-Disposition")
                filename = part.get_filename()
                if name == "category" and not filename:
                    category = part.get_content().strip() or "Other"
                elif name == "folder_id" and not filename:
                    raw_fid = part.get_content().strip()
                    if raw_fid and raw_fid.isdigit():
                        folder_id = int(raw_fid)
                elif filename:
                    file_bytes = part.get_payload(decode=True)
                    mime_type = part.get_content_type() or "application/octet-stream"
                    uploaded_files.append((filename, mime_type, file_bytes))

            if not uploaded_files:
                return self.send_json(400, {"error": "No files provided"})

            user_dir = os.path.join(UPLOAD_DIR, str(user["id"]))
            os.makedirs(user_dir, exist_ok=True)
            now = datetime.now(timezone.utc).isoformat()
            saved_docs = []

            with get_db() as conn:
                for orig_name, mime_type, file_bytes in uploaded_files:
                    safe_orig = os.path.basename(orig_name)
                    stored_name = f"{secrets.token_hex(12)}_{safe_orig}"
                    dest = os.path.join(user_dir, stored_name)
                    with open(dest, "wb") as f:
                        f.write(file_bytes)
                    cur = conn.execute(
                        """
                        INSERT INTO documents (user_id, folder_id, stored_name, original_name, mime_type, size_bytes, category, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            user["id"],
                            folder_id,
                            stored_name,
                            safe_orig,
                            mime_type,
                            len(file_bytes),
                            category,
                            now,
                        ),
                    )
                    saved_docs.append(
                        {
                            "id": cur.lastrowid,
                            "folder_id": folder_id,
                            "original_name": safe_orig,
                            "mime_type": mime_type,
                            "size_bytes": len(file_bytes),
                            "category": category,
                            "created_at": now,
                        }
                    )
                conn.commit()

            return self.send_json(201, {"documents": saved_docs})

        self.send_json(404, {"error": "Endpoint not found"})

    def do_PATCH(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/documents/"):
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            try:
                doc_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                return self.send_json(400, {"error": "Invalid document ID"})

            try:
                body = self.read_json_body()
            except Exception:
                return self.send_json(400, {"error": "Invalid JSON"})

            updates = []
            params = []
            if "category" in body and body["category"]:
                updates.append("category = ?")
                params.append(str(body["category"]).strip())
            if "folder_id" in body:
                fid = body["folder_id"]
                if fid is None or fid == "":
                    updates.append("folder_id = NULL")
                else:
                    try:
                        updates.append("folder_id = ?")
                        params.append(int(fid))
                    except (TypeError, ValueError):
                        return self.send_json(400, {"error": "Invalid folder_id"})

            if not updates:
                return self.send_json(400, {"error": "No fields to update"})

            params.extend([doc_id, user["id"]])
            with get_db() as conn:
                cur = conn.execute(
                    f"UPDATE documents SET {', '.join(updates)} WHERE id = ? AND user_id = ?",
                    params,
                )
                if cur.rowcount == 0:
                    return self.send_json(404, {"error": "Document not found"})
                conn.commit()
            return self.send_json(200, {"ok": True})

        self.send_json(404, {"error": "Endpoint not found"})

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/folders/"):
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            try:
                folder_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                return self.send_json(400, {"error": "Invalid folder ID"})
            with get_db() as conn:
                conn.execute(
                    "UPDATE documents SET folder_id = NULL WHERE folder_id = ? AND user_id = ?",
                    (folder_id, user["id"]),
                )
                cur = conn.execute(
                    "DELETE FROM folders WHERE id = ? AND user_id = ?",
                    (folder_id, user["id"]),
                )
                conn.commit()
                if cur.rowcount == 0:
                    return self.send_json(404, {"error": "Folder not found"})
            return self.send_json(200, {"ok": True})

        if path.startswith("/api/documents/"):
            user = self.get_current_user()
            if not user:
                return self.send_json(401, {"error": "Not authenticated"})
            try:
                doc_id = int(path.split("/")[3])
            except (IndexError, ValueError):
                return self.send_json(400, {"error": "Invalid document ID"})

            with get_db() as conn:
                doc = conn.execute(
                    "SELECT * FROM documents WHERE id = ? AND user_id = ?",
                    (doc_id, user["id"]),
                ).fetchone()
                if not doc:
                    return self.send_json(404, {"error": "Document not found"})
                conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
                conn.commit()

            file_path = os.path.join(UPLOAD_DIR, str(user["id"]), doc["stored_name"])
            if os.path.exists(file_path):
                os.remove(file_path)

            return self.send_json(200, {"ok": True})

        self.send_json(404, {"error": "Endpoint not found"})


if __name__ == "__main__":
    init_db()
    host = os.environ.get("HOST", "0.0.0.0")
    server = http.server.ThreadingHTTPServer((host, PORT), VaultHandler)
    print(f"Personal Document Vault running at http://{host}:{PORT}")
    server.serve_forever()
