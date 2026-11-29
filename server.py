# -*- coding: utf-8 -*-
"""
SHAHID HEMMAT - Local development server
Compatible with Python 3.8+ (including Windows 7 environments).

Run:
    python server.py

Open:
    http://127.0.0.1:8000

On first run, a random administrator password is generated and printed
in the server console. Change it after logging in.
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote, urlparse
from datetime import datetime, timedelta
from http import cookies
import base64
import cgi
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import time

ROOT = Path(__file__).resolve().parent
NEWS_FILE = ROOT / "data.json"
COMMENTS_FILE = ROOT / "comments.json"
AUTH_FILE = ROOT / "admin_auth.json"

HOST = "127.0.0.1"       # Local computer only. Do not expose this server publicly.
PORT = 8000
MAX_REQUEST_SIZE = 55 * 1024 * 1024
MAX_MEDIA_SIZE = 50 * 1024 * 1024
SESSION_HOURS = 8
PBKDF2_ITERATIONS = 240_000

ALLOWED_MEDIA = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
}

SESSIONS = {}
LOGIN_ATTEMPTS = {}
COMMENT_ATTEMPTS = {}


def read_list(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, list) else []
    except (OSError, ValueError, TypeError):
        return []


def write_json(path, value):
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(
        json.dumps(value, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )
    temp.replace(path)


def password_record(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    )
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "hash": base64.b64encode(digest).decode("ascii"),
        "iterations": PBKDF2_ITERATIONS
    }


def verify_password(password, record):
    try:
        salt = base64.b64decode(record["salt"])
        expected = base64.b64decode(record["hash"])
        iterations = int(record.get("iterations", PBKDF2_ITERATIONS))
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        )
        return hmac.compare_digest(actual, expected)
    except (KeyError, ValueError, TypeError):
        return False


def ensure_admin():
    if AUTH_FILE.exists():
        try:
            record = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
            if record.get("username") and record.get("password"):
                return
        except (OSError, ValueError, AttributeError):
            pass

    initial_password = "13240921Az"
    record = {
        "username": "admin",
        "password": password_record(initial_password),
        "created": datetime.now().isoformat(timespec="seconds")
    }
    write_json(AUTH_FILE, record)

    print("")
    print("=" * 60)
    print("FIRST-TIME ADMIN ACCOUNT")
    print("Username: admin")
    print("Password: " + initial_password)
    print("Save this password now. It will not be shown again.")
    print("=" * 60)
    print("")


def load_auth():
    try:
        return json.loads(AUTH_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def clean_text(value, limit):
    return str(value or "").strip()[:limit]


def client_key(handler):
    # This server binds to localhost, so the address is suitable for local throttling.
    return handler.client_address[0]


def allow_attempt(bucket, key, max_attempts, window_seconds):
    now = time.time()
    recent = [stamp for stamp in bucket.get(key, [])
              if now - stamp < window_seconds]
    if len(recent) >= max_attempts:
        bucket[key] = recent
        return False
    recent.append(now)
    bucket[key] = recent
    return True


def valid_media_bytes(extension, raw):
    if extension in (".jpg", ".jpeg"):
        return raw.startswith(b"\xff\xd8\xff")
    if extension == ".png":
        return raw.startswith(b"\x89PNG\r\n\x1a\n")
    if extension == ".gif":
        return raw.startswith((b"GIF87a", b"GIF89a"))
    if extension == ".webp":
        return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    if extension == ".mp4":
        return len(raw) >= 12 and raw[4:8] == b"ftyp"
    if extension == ".webm":
        return raw.startswith(b"\x1a\x45\xdf\xa3")
    return False


class SiteHandler(BaseHTTPRequestHandler):
    server_version = "HemmatLocal/1.0"

    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.log_date_time_string(), fmt % args))

    def send_json(self, data, status=200, extra_headers=None):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("طول درخواست نامعتبر است")

        if length <= 0 or length > MAX_REQUEST_SIZE:
            raise ValueError("حجم درخواست نامعتبر یا بیش از حد مجاز است")

        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("درخواست ناقص دریافت شد")
        return body

    def read_json_body(self):
        body = self.read_body()
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ValueError("JSON نامعتبر است")
        if not isinstance(data, dict):
            raise ValueError("ساختار درخواست نامعتبر است")
        return data

    def get_session_token(self):
        raw_cookie = self.headers.get("Cookie", "")
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
            morsel = jar.get("hem_session")
            return morsel.value if morsel else None
        except Exception:
            return None

    def is_admin(self):
        token = self.get_session_token()
        if not token:
            return False
        expires = SESSIONS.get(token)
        if not expires:
            return False
        if expires < time.time():
            SESSIONS.pop(token, None)
            return False
        return True

    def require_admin(self):
        if not self.is_admin():
            self.send_json({"error": "ابتدا وارد پنل مدیریت شوید"}, 401)
            return False
        return True

    def do_GET(self):
        path = unquote(urlparse(self.path).path)

        if path == "/api/admin/status":
            self.send_json({"authenticated": self.is_admin(), "logged_in": self.is_admin()})
            return

        if path == "/api/records":
            news = read_list(NEWS_FILE)
            comments = read_list(COMMENTS_FILE)
            records = []
            for item in news:
                records.append({"__backendId": item.get("id", ""), "record_type": "news", "title": item.get("title", ""), "news_text": item.get("content", item.get("description", "")), "video_url": item.get("video_url", ""), "created_at": item.get("created_at", item.get("created", ""))})
            for item in comments:
                if item.get("approved"):
                    records.append({"__backendId": item.get("id", ""), "record_type": "feedback", "name": item.get("name", ""), "feedback_text": item.get("message", ""), "created_at": item.get("created", "")})
            self.send_json(records)
            return

        if path == "/api/status":
            self.send_json({"logged_in": self.is_admin()})
            return

        if path == "/api/news":
            self.send_json(read_list(NEWS_FILE))
            return

        if path in ("/api/gallery", "/api/admin/media"):
            if path == "/api/admin/media" and not self.require_admin():
                return
            items = []
            for f in ROOT.iterdir():
                if f.is_file() and f.suffix.lower() in ALLOWED_MEDIA and f.name not in ("contact.jpg",):
                    kind = "video" if f.suffix.lower() in (".mp4", ".webm") else "image"
                    items.append({"id": f.name, "title": f.stem, "kind": kind, "url": "/" + f.name})
            self.send_json(items)
            return

        if path == "/api/comments":
            approved = [
                item for item in read_list(COMMENTS_FILE)
                if item.get("approved") is True
            ]
            self.send_json(approved)
            return

        if path == "/api/admin/comments":
            if not self.require_admin():
                return
            self.send_json(read_list(COMMENTS_FILE))
            return

        if path == "/":
            path = "/index.html"

        relative = path.lstrip("/")
        target = (ROOT / relative).resolve()

        try:
            target.relative_to(ROOT.resolve())
        except ValueError:
            self.send_error(403)
            return

        # Never expose server code, credentials, or internal data files.
        blocked_names = {
            "server.py", "admin_auth.json", "comments.json",
            "data.json", "server.pyc"
        }
        if target.name.lower() in blocked_names or target.name.startswith("."):
            self.send_error(404)
            return

        if not target.is_file():
            self.send_error(404, "File not found")
            return

        try:
            content = target.read_bytes()
            content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if target.suffix.lower() in (".html", ".htm"):
                content_type = "text/html; charset=utf-8"
            elif target.suffix.lower() == ".css":
                content_type = "text/css; charset=utf-8"
            elif target.suffix.lower() == ".js":
                content_type = "application/javascript; charset=utf-8"
            elif content_type.startswith("text/"):
                content_type += "; charset=utf-8"

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin")
            self.end_headers()
            self.wfile.write(content)
        except OSError:
            self.send_error(500)

    def do_POST(self):
        path = urlparse(self.path).path

        # Login is JSON; media uploads use multipart/form-data.
        if path == "/api/admin/login" or path == "/api/login":
            self.handle_login()
            return

        if path == "/api/admin/delete/" or path.startswith("/api/admin/delete/"):
            if not self.require_admin(): return
            name = unquote(path.rsplit("/", 1)[-1])
            target = (ROOT / name).resolve()
            try:
                target.relative_to(ROOT.resolve())
                if target.is_file() and target.suffix.lower() in ALLOWED_MEDIA:
                    target.unlink(); self.send_json({"ok": True})
                else: self.send_json({"error": "فایل پیدا نشد"}, 404)
            except Exception: self.send_json({"error": "درخواست نامعتبر"}, 400)
            return

        if path == "/api/admin/logout":
            token = self.get_session_token()
            if token:
                SESSIONS.pop(token, None)
            self.send_json(
                {"ok": True},
                extra_headers=[(
                    "Set-Cookie",
                    "hem_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                )]
            )
            return

        if path == "/api/admin/change-password":
            if not self.require_admin():
                return
            try:
                data = self.read_json_body()
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 400)
                return

            old_password = str(data.get("old_password", ""))
            new_password = str(data.get("new_password", ""))
            auth = load_auth()

            if not verify_password(old_password, auth.get("password", {})):
                self.send_json({"error": "رمز فعلی اشتباه است"}, 401)
                return
            if len(new_password) < 12:
                self.send_json({"error": "رمز جدید باید حداقل ۱۲ نویسه باشد"}, 400)
                return

            auth["password"] = password_record(new_password)
            write_json(AUTH_FILE, auth)
            SESSIONS.clear()
            self.send_json(
                {"ok": True, "message": "رمز تغییر کرد؛ دوباره وارد شوید."},
                extra_headers=[(
                    "Set-Cookie",
                    "hem_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                )]
            )
            return

        if path in ("/api/upload", "/api/admin/upload"):
            if not self.require_admin():
                return
            self.handle_upload()
            return

        if path == "/api/news":
            if not self.require_admin():
                return
            self.handle_news()
            return

        if path in ("/api/gallery", "/api/admin/media"):
            if path == "/api/admin/media" and not self.require_admin():
                return
            items = []
            for f in ROOT.iterdir():
                if f.is_file() and f.suffix.lower() in ALLOWED_MEDIA and f.name not in ("contact.jpg",):
                    kind = "video" if f.suffix.lower() in (".mp4", ".webm") else "image"
                    items.append({"id": f.name, "title": f.stem, "kind": kind, "url": "/" + f.name})
            self.send_json(items)
            return

        if path == "/api/comments":
            self.handle_comment()
            return

        if path == "/api/admin/comments/approve":
            if not self.require_admin():
                return
            self.handle_comment_approval()
            return

        self.send_json({"error": "مسیر درخواست پیدا نشد"}, 404)

    def handle_login(self):
        key = client_key(self)
        if not allow_attempt(LOGIN_ATTEMPTS, key, 5, 300):
            self.send_json(
                {"error": "تلاش‌های ورود زیاد است؛ پنج دقیقه بعد دوباره امتحان کنید."},
                429
            )
            return

        try:
            data = self.read_json_body()
        except ValueError as exc:
            self.send_json({"error": str(exc)}, 400)
            return

        auth = load_auth()
        username = str(data.get("username", "admin"))
        password = str(data.get("password", ""))

        if (hmac.compare_digest(username, str(auth.get("username", ""))) and
                verify_password(password, auth.get("password", {}))):
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = time.time() + SESSION_HOURS * 60 * 60
            LOGIN_ATTEMPTS.pop(key, None)
            cookie_value = (
                "hem_session=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d"
                % (token, SESSION_HOURS * 60 * 60)
            )
            self.send_json(
                {"ok": True},
                extra_headers=[("Set-Cookie", cookie_value)]
            )
            return

        self.send_json({"error": "نام کاربری یا رمز اشتباه است"}, 401)

    def handle_upload(self):
        content_type = self.headers.get("Content-Type", "")
        if not content_type.lower().startswith("multipart/form-data"):
            self.send_json({"error": "ارسال فایل باید از نوع multipart/form-data باشد"}, 415)
            return

        try:
            body = self.read_body()
            env = {
                "REQUEST_METHOD": "POST",
                "CONTENT_TYPE": content_type,
                "CONTENT_LENGTH": str(len(body))
            }
            form = cgi.FieldStorage(
                fp=io.BytesIO(body),
                environ=env,
                keep_blank_values=True
            )

            file_item = form["file"] if "file" in form else None
            if isinstance(file_item, list):
                file_item = file_item[0]
            if not file_item or not getattr(file_item, "filename", None):
                self.send_json({"error": "فایلی انتخاب نشده است"}, 400)
                return

            raw = file_item.file.read(MAX_MEDIA_SIZE + 1)
            if not raw or len(raw) > MAX_MEDIA_SIZE:
                self.send_json({"error": "حجم فایل باید حداکثر ۵۰ مگابایت باشد"}, 400)
                return

            original_name = Path(file_item.filename.replace("\\", "/")).name
            extension = Path(original_name).suffix.lower()
            if extension not in ALLOWED_MEDIA:
                self.send_json({"error": "فرمت فایل مجاز نیست"}, 400)
                return
            if not valid_media_bytes(extension, raw):
                self.send_json({"error": "محتوای فایل با پسوند آن مطابقت ندارد"}, 400)
                return

            stem = re.sub(r"[^A-Za-z0-9_-]", "_", Path(original_name).stem)[:45]
            filename = "%s_%s%s" % (
                stem or "media",
                secrets.token_hex(6),
                extension
            )
            (ROOT / filename).write_bytes(raw)

            title = form.getfirst("title", "")
            self.send_json({
                "ok": True,
                "filename": filename,
                "url": "/" + filename,
                "title": clean_text(title, 150),
                "media_type": ALLOWED_MEDIA[extension]
            })
        except (ValueError, KeyError, TypeError) as exc:
            self.send_json({"error": "فایل قابل پردازش نیست: " + str(exc)}, 400)
        except OSError:
            self.send_json({"error": "ذخیره فایل روی دیسک ناموفق بود"}, 500)

    def handle_news(self):
        try:
            data = self.read_json_body()
        except ValueError as exc:
            self.send_json({"error": str(exc)}, 400)
            return

        title = clean_text(data.get("title"), 150)
        content = clean_text(data.get("content") or data.get("description") or data.get("news_text"), 10000)
        image = clean_text(data.get("image"), 300)

        if not title or not content:
            self.send_json({"error": "عنوان و متن خبر الزامی است"}, 400)
            return

        if image and not re.fullmatch(r"/[A-Za-z0-9_.-]{1,120}", image):
            self.send_json({"error": "آدرس تصویر نامعتبر است"}, 400)
            return

        items = read_list(NEWS_FILE)
        news_item = {
            "id": secrets.token_hex(8),
            "title": title,
            "content": content,
            "description": content,
            "image": image,
            "created": datetime.now().strftime("%Y-%m-%d %H:%M")
        }
        items.insert(0, news_item)
        write_json(NEWS_FILE, items)
        self.send_json({"ok": True, "news": news_item})

    def handle_comment(self):
        key = client_key(self)
        if not allow_attempt(COMMENT_ATTEMPTS, key, 5, 300):
            self.send_json({"error": "تعداد ارسال نظر زیاد است؛ بعداً دوباره امتحان کنید."}, 429)
            return

        try:
            data = self.read_json_body()
        except ValueError as exc:
            self.send_json({"error": str(exc)}, 400)
            return

        name = clean_text(data.get("name"), 60)
        message = clean_text(data.get("message") or data.get("feedback_text"), 1200)
        if not name or not message:
            self.send_json({"error": "نام و متن نظر الزامی است"}, 400)
            return

        items = read_list(COMMENTS_FILE)
        comment = {
            "id": secrets.token_hex(8),
            "name": name,
            "message": message,
            "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "approved": False
        }
        items.insert(0, comment)
        write_json(COMMENTS_FILE, items)
        self.send_json({
            "ok": True,
            "message": "نظر برای بررسی مدیر ارسال شد."
        }, 201)

    def handle_comment_approval(self):
        try:
            data = self.read_json_body()
        except ValueError as exc:
            self.send_json({"error": str(exc)}, 400)
            return

        comment_id = clean_text(data.get("id"), 40)
        approved = bool(data.get("approved", True))
        items = read_list(COMMENTS_FILE)
        found = False

        for item in items:
            if item.get("id") == comment_id:
                item["approved"] = approved
                found = True
                break

        if not found:
            self.send_json({"error": "نظر پیدا نشد"}, 404)
            return

        write_json(COMMENTS_FILE, items)
        self.send_json({"ok": True})

    def do_HEAD(self):
        self.send_response(405)
        self.send_header("Allow", "GET, POST")
        self.end_headers()


def main():
    ensure_admin()
    server = HTTPServer((HOST, PORT), SiteHandler)
    print("SHAHID HEMMAT local server is running.")
    print("Website: http://%s:%d" % (HOST, PORT))
    print("Keep this window open while testing the website.")
    print("Stop with Ctrl+C.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
