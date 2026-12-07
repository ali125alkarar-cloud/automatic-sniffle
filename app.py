import json
import mimetypes
import os
import re
import secrets
import sys
from datetime import datetime
from email.parser import BytesParser
from email.policy import default as email_policy
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from db import (
    BASE_DIR,
    create_session,
    delete_session,
    get_conn,
    hash_password,
    init_db,
    validate_session,
    verify_password,
)

STATIC_DIR = (BASE_DIR / "static").resolve()
UPLOADS_DIR = (STATIC_DIR / "uploads").resolve()
TEMPLATES_DIR = (BASE_DIR / "templates").resolve()

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".avif"}
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MB

EXTRA_MIME_TYPES = {
    ".svg": "image/svg+xml",
    ".webp": "image/webp",
    ".avif": "image/avif",
    ".woff2": "font/woff2",
    ".json": "application/json; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
}


def ensure_dirs() -> None:
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)


def row_to_product(row) -> dict:
    d = dict(row)
    try:
        d["images"] = json.loads(d.get("images") or "[]")
    except json.JSONDecodeError:
        d["images"] = []
    if not d["images"]:
        d["images"] = ["/static/images/product-royal-beige.jpg"]
    d["is_featured"] = bool(d.get("is_featured"))
    d["is_offer"] = bool(d.get("is_offer"))
    d["in_stock"] = bool(d.get("in_stock"))
    return d


def sanitize_store_settings(row) -> dict:
    d = dict(row)
    d.pop("admin_password_hash", None)
    return d


def slugify_ar(text: str) -> str:
    cleaned = re.sub(r"[^\w\s-]", "", text.strip().lower())
    cleaned = re.sub(r"[-\s]+", "-", cleaned).strip("-")
    return cleaned or f"cat-{secrets.token_hex(3)}"


def parse_multipart_files(content_type: str, body: bytes) -> list[tuple[str, str, bytes]]:
    raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
    msg = BytesParser(policy=email_policy).parsebytes(raw_msg)
    files: list[tuple[str, str, bytes]] = []
    if not msg.is_multipart():
        return files
    for part in msg.iter_parts():
        filename = part.get_filename()
        if not filename:
            continue
        field_name = part.get_param("name", header="content-disposition") or "file"
        payload = part.get_payload(decode=True) or b""
        files.append((field_name, filename, payload))
    return files


class MelafHandler(BaseHTTPRequestHandler):
    server_version = "MelafAlSoorHTTP/1.0"

    def log_message(self, format: str, *args) -> None:
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), format % args))

    def send_json(self, data: dict | list, status: int = 200, extra_headers: dict | None = None) -> None:
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def send_html_file(self, path: Path, status: int = 200) -> None:
        if not path.is_file():
            self.send_error(404, "Page not found")
            return
        content = path.read_bytes()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(content)

    def serve_static(self, rel_path: str) -> None:
        clean_rel = unquote(rel_path).lstrip("/")
        target = (STATIC_DIR / clean_rel).resolve()
        try:
            target.relative_to(STATIC_DIR)
        except ValueError:
            self.send_error(403, "Forbidden")
            return
        if not target.is_file():
            self.send_error(404, "File not found")
            return
        ext = target.suffix.lower()
        mime = EXTRA_MIME_TYPES.get(ext) or mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=3600")
        self.end_headers()
        self.wfile.write(data)

    def read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def get_auth_token(self) -> str | None:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()
        cookie_header = self.headers.get("Cookie", "")
        if cookie_header:
            c = cookies.SimpleCookie()
            c.load(cookie_header)
            if "melaf_token" in c:
                return c["melaf_token"].value
        return None

    def require_admin(self) -> bool:
        token = self.get_auth_token()
        if not validate_session(token):
            self.send_json({"error": "غير مصرح، يرجى تسجيل الدخول كصاحب متجر"}, status=401)
            return False
        return True

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Static files
        if path.startswith("/static/"):
            self.serve_static(path[len("/static/"):])
            return

        # HTML Pages
        if path in ("/", "/index.html"):
            self.send_html_file(TEMPLATES_DIR / "index.html")
            return
        if path == "/admin" or path == "/admin/":
            self.send_html_file(TEMPLATES_DIR / "admin.html")
            return
        if path.startswith("/product/"):
            self.send_html_file(TEMPLATES_DIR / "product.html")
            return
        if path == "/product" or path == "/product.html":
            self.send_html_file(TEMPLATES_DIR / "product.html")
            return

        # API: Store info + categories + active offers
        if path == "/api/store":
            with get_conn() as conn:
                store_row = conn.execute("SELECT * FROM store_settings WHERE id = 1").fetchone()
                cat_rows = conn.execute(
                    "SELECT * FROM categories ORDER BY sort_order ASC, id ASC"
                ).fetchall()
                offer_rows = conn.execute(
                    "SELECT * FROM offers WHERE is_active = 1 ORDER BY id DESC"
                ).fetchall()
            self.send_json(
                {
                    "store": sanitize_store_settings(store_row) if store_row else {},
                    "categories": [dict(r) for r in cat_rows],
                    "offers": [dict(r) for r in offer_rows],
                }
            )
            return

        # API: Products list with search, category, offers filter, sort
        if path == "/api/products":
            search = (qs.get("search", [""])[0] or "").strip()
            category = (qs.get("category", [""])[0] or "").strip()
            offers_only = qs.get("offers_only", ["false"])[0].lower() == "true"
            featured_only = qs.get("featured", ["false"])[0].lower() == "true"
            sort = qs.get("sort", ["newest"])[0]

            query = """
                SELECT p.*, c.name_ar AS category_name_ar, c.name_en AS category_name_en, c.slug AS category_slug
                FROM products p
                LEFT JOIN categories c ON p.category_id = c.id
                WHERE 1=1
            """
            params: list = []

            if search:
                like = f"%{search}%"
                query += " AND (p.name_ar LIKE ? OR p.name_en LIKE ? OR p.short_desc_ar LIKE ? OR p.description_ar LIKE ? OR c.name_ar LIKE ?)"
                params.extend([like, like, like, like, like])

            if category and category != "all":
                if category.isdigit():
                    query += " AND p.category_id = ?"
                    params.append(int(category))
                else:
                    query += " AND c.slug = ?"
                    params.append(category)

            if offers_only:
                query += " AND (p.is_offer = 1 OR (p.discount_price IS NOT NULL AND p.discount_price > 0 AND p.discount_price < p.price))"

            if featured_only:
                query += " AND p.is_featured = 1"

            if sort == "price_asc":
                query += " ORDER BY COALESCE(p.discount_price, p.price) ASC, p.id DESC"
            elif sort == "price_desc":
                query += " ORDER BY COALESCE(p.discount_price, p.price) DESC, p.id DESC"
            elif sort == "featured":
                query += " ORDER BY p.is_featured DESC, p.id DESC"
            else:
                query += " ORDER BY p.id DESC"

            with get_conn() as conn:
                rows = conn.execute(query, params).fetchall()
            self.send_json({"products": [row_to_product(r) for r in rows]})
            return

        # API: Single product details
        if path.startswith("/api/products/"):
            prod_id_str = path[len("/api/products/"):].strip("/")
            if not prod_id_str.isdigit():
                self.send_json({"error": "معرّف المنتج غير صالح"}, status=400)
                return
            prod_id = int(prod_id_str)
            with get_conn() as conn:
                row = conn.execute(
                    """
                    SELECT p.*, c.name_ar AS category_name_ar, c.name_en AS category_name_en, c.slug AS category_slug
                    FROM products p
                    LEFT JOIN categories c ON p.category_id = c.id
                    WHERE p.id = ?
                    """,
                    (prod_id,),
                ).fetchone()
                if not row:
                    self.send_json({"error": "المنتج غير موجود"}, status=404)
                    return
                product = row_to_product(row)
                related_rows = conn.execute(
                    """
                    SELECT p.*, c.name_ar AS category_name_ar, c.name_en AS category_name_en, c.slug AS category_slug
                    FROM products p
                    LEFT JOIN categories c ON p.category_id = c.id
                    WHERE p.id != ?
                    ORDER BY (CASE WHEN p.category_id = ? THEN 0 ELSE 1 END), p.is_featured DESC, p.id DESC
                    LIMIT 4
                    """,
                    (prod_id, row["category_id"]),
                ).fetchall()
            self.send_json(
                {
                    "product": product,
                    "related": [row_to_product(r) for r in related_rows],
                }
            )
            return

        # API: Auth check
        if path == "/api/auth/check":
            self.send_json({"authenticated": validate_session(self.get_auth_token())})
            return

        # API: Admin offers list
        if path == "/api/admin/offers":
            if not self.require_admin():
                return
            with get_conn() as conn:
                rows = conn.execute("SELECT * FROM offers ORDER BY id DESC").fetchall()
            self.send_json({"offers": [dict(r) for r in rows]})
            return

        self.send_json({"error": "Endpoint not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        # Auth: Login
        if path == "/api/auth/login":
            try:
                data = self.read_json_body()
            except Exception:
                self.send_json({"error": "بيانات الطلب غير صالحة"}, status=400)
                return
            password = str(data.get("password", ""))
            with get_conn() as conn:
                row = conn.execute("SELECT admin_password_hash FROM store_settings WHERE id = 1").fetchone()
            if not row or not verify_password(password, row["admin_password_hash"]):
                self.send_json({"error": "كلمة المرور غير صحيحة"}, status=401)
                return
            token = create_session()
            self.send_json(
                {"ok": True, "token": token},
                status=200,
                extra_headers={
                    "Set-Cookie": f"melaf_token={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800"
                },
            )
            return

        # Auth: Logout
        if path == "/api/auth/logout":
            token = self.get_auth_token()
            delete_session(token)
            self.send_json(
                {"ok": True},
                extra_headers={"Set-Cookie": "melaf_token=; Path=/; HttpOnly; Max-Age=0"},
            )
            return

        # Auth: Change password
        if path == "/api/auth/change-password":
            if not self.require_admin():
                return
            data = self.read_json_body()
            current_pw = str(data.get("current_password", ""))
            new_pw = str(data.get("new_password", ""))
            if len(new_pw) < 6:
                self.send_json({"error": "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل"}, status=400)
                return
            with get_conn() as conn:
                row = conn.execute("SELECT admin_password_hash FROM store_settings WHERE id = 1").fetchone()
                if not row or not verify_password(current_pw, row["admin_password_hash"]):
                    self.send_json({"error": "كلمة المرور الحالية غير صحيحة"}, status=400)
                    return
                conn.execute(
                    "UPDATE store_settings SET admin_password_hash = ?, updated_at = ? WHERE id = 1",
                    (hash_password(new_pw), datetime.utcnow().isoformat()),
                )
            self.send_json({"ok": True, "message": "تم تحديث كلمة المرور بنجاح"})
            return

        # Admin: Upload image(s)
        if path == "/api/admin/upload":
            if not self.require_admin():
                return
            content_type = self.headers.get("Content-Type", "")
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > MAX_UPLOAD_BYTES:
                self.send_json({"error": "حجم الملف غير صالح (الحد الأقصى 20 ميجابايت)"}, status=400)
                return
            body = self.rfile.read(length)
            saved_urls: list[str] = []

            if "multipart/form-data" in content_type:
                files = parse_multipart_files(content_type, body)
                if not files:
                    self.send_json({"error": "لم يتم العثور على صور مرفقة"}, status=400)
                    return
                for _field, orig_name, payload in files:
                    ext = Path(orig_name).suffix.lower() or ".png"
                    if ext not in ALLOWED_IMAGE_EXTS:
                        self.send_json({"error": f"صيغة الملف غير مدعومة: {ext}"}, status=400)
                        return
                    filename = f"{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}{ext}"
                    (UPLOADS_DIR / filename).write_bytes(payload)
                    saved_urls.append(f"/static/uploads/{filename}")
            else:
                self.send_json({"error": "نوع الطلب يجب أن يكون multipart/form-data"}, status=400)
                return

            self.send_json({"ok": True, "urls": saved_urls}, status=201)
            return

        # Admin: Create product
        if path == "/api/admin/products":
            if not self.require_admin():
                return
            try:
                data = self.read_json_body()
                name_ar = str(data.get("name_ar", "")).strip()
                if not name_ar:
                    self.send_json({"error": "اسم المنتج بالعربية مطلوب"}, status=400)
                    return
                price = float(data.get("price", 0))
                if price <= 0:
                    self.send_json({"error": "يرجى تحديد سعر صحيح أكبر من صفر"}, status=400)
                    return
                discount_raw = data.get("discount_price")
                discount_price = float(discount_raw) if discount_raw not in (None, "", 0, "0") else None
                if discount_price is not None and discount_price >= price:
                    self.send_json({"error": "سعر العرض يجب أن يكون أقل من السعر الأساسي"}, status=400)
                    return

                images = data.get("images") or []
                if isinstance(images, str):
                    images = [x.strip() for x in images.split(",") if x.strip()]
                if not images:
                    images = ["/static/images/product-royal-beige.jpg"]

                cat_id = data.get("category_id")
                cat_id = int(cat_id) if cat_id not in (None, "") else None
                now = datetime.utcnow().isoformat()
                with get_conn() as conn:
                    cur = conn.execute(
                        """
                        INSERT INTO products (
                            name_ar, name_en, category_id, price, discount_price,
                            is_featured, is_offer, in_stock, short_desc_ar, description_ar,
                            dimensions_ar, care_tips_ar, images, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            name_ar,
                            str(data.get("name_en", "")).strip(),
                            cat_id,
                            price,
                            discount_price,
                            1 if data.get("is_featured") else 0,
                            1 if (data.get("is_offer") or discount_price) else 0,
                            1 if data.get("in_stock", True) else 0,
                            str(data.get("short_desc_ar", "")).strip(),
                            str(data.get("description_ar", "")).strip(),
                            str(data.get("dimensions_ar", "")).strip(),
                            str(data.get("care_tips_ar", "")).strip(),
                            json.dumps(images, ensure_ascii=False),
                            now,
                            now,
                        ),
                    )
                    new_id = cur.lastrowid
                    row = conn.execute(
                        """
                        SELECT p.*, c.name_ar AS category_name_ar, c.name_en AS category_name_en, c.slug AS category_slug
                        FROM products p LEFT JOIN categories c ON p.category_id = c.id
                        WHERE p.id = ?
                        """,
                        (new_id,),
                    ).fetchone()
                self.send_json({"ok": True, "product": row_to_product(row)}, status=201)
            except ValueError as e:
                self.send_json({"error": f"قيمة رقمية غير صالحة: {e}"}, status=400)
            return

        # Admin: Create offer
        if path == "/api/admin/offers":
            if not self.require_admin():
                return
            data = self.read_json_body()
            title_ar = str(data.get("title_ar", "")).strip()
            if not title_ar:
                self.send_json({"error": "عنوان العرض مطلوب"}, status=400)
                return
            now = datetime.utcnow().isoformat()
            with get_conn() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO offers (
                        title_ar, subtitle_ar, badge_text, discount_percent, promo_code,
                        valid_until, banner_image, product_id, is_active, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        title_ar,
                        str(data.get("subtitle_ar", "")).strip(),
                        str(data.get("badge_text", "عرض خاص")).strip() or "عرض خاص",
                        int(data.get("discount_percent") or 0),
                        str(data.get("promo_code", "")).strip().upper(),
                        str(data.get("valid_until", "")).strip(),
                        str(data.get("banner_image", "/static/images/hero-bouquet.jpg")).strip()
                        or "/static/images/hero-bouquet.jpg",
                        int(data["product_id"]) if data.get("product_id") else None,
                        1 if data.get("is_active", True) else 0,
                        now,
                    ),
                )
                row = conn.execute("SELECT * FROM offers WHERE id = ?", (cur.lastrowid,)).fetchone()
            self.send_json({"ok": True, "offer": dict(row)}, status=201)
            return

        # Admin: Create category
        if path == "/api/admin/categories":
            if not self.require_admin():
                return
            data = self.read_json_body()
            name_ar = str(data.get("name_ar", "")).strip()
            name_en = str(data.get("name_en", "")).strip()
            if not name_ar:
                self.send_json({"error": "اسم التصنيف مطلوب"}, status=400)
                return
            slug = slugify_ar(name_en or name_ar)
            with get_conn() as conn:
                max_order = conn.execute("SELECT COALESCE(MAX(sort_order), 0) FROM categories").fetchone()[0]
                cur = conn.execute(
                    "INSERT INTO categories (name_ar, name_en, slug, sort_order) VALUES (?, ?, ?, ?)",
                    (name_ar, name_en, slug, max_order + 1),
                )
                row = conn.execute("SELECT * FROM categories WHERE id = ?", (cur.lastrowid,)).fetchone()
            self.send_json({"ok": True, "category": dict(row)}, status=201)
            return

        self.send_json({"error": "Endpoint not found"}, status=404)

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self.require_admin():
            return

        # Admin: Update store settings
        if path == "/api/admin/store":
            data = self.read_json_body()
            allowed_fields = [
                "store_name_ar",
                "store_name_en",
                "tagline_ar",
                "description_ar",
                "hero_title_ar",
                "hero_subtitle_ar",
                "hero_image",
                "phone",
                "whatsapp",
                "email",
                "city_ar",
                "address_ar",
                "working_hours_ar",
                "map_embed_url",
                "map_link",
                "instagram",
                "snapchat",
                "tiktok",
                "currency",
            ]
            updates = []
            params = []
            for field in allowed_fields:
                if field in data and data[field] is not None:
                    val = str(data[field]).strip()
                    if field == "whatsapp":
                        val = re.sub(r"[^\d]", "", val)
                    updates.append(f"{field} = ?")
                    params.append(val)
            if not updates:
                self.send_json({"error": "لا توجد بيانات للتحديث"}, status=400)
                return
            updates.append("updated_at = ?")
            params.append(datetime.utcnow().isoformat())
            with get_conn() as conn:
                conn.execute(f"UPDATE store_settings SET {', '.join(updates)} WHERE id = 1", params)
                row = conn.execute("SELECT * FROM store_settings WHERE id = 1").fetchone()
            self.send_json({"ok": True, "store": sanitize_store_settings(row)})
            return

        # Admin: Update product
        if path.startswith("/api/admin/products/"):
            prod_id_str = path[len("/api/admin/products/"):].strip("/")
            if not prod_id_str.isdigit():
                self.send_json({"error": "معرّف غير صالح"}, status=400)
                return
            prod_id = int(prod_id_str)
            data = self.read_json_body()

            with get_conn() as conn:
                existing = conn.execute("SELECT * FROM products WHERE id = ?", (prod_id,)).fetchone()
                if not existing:
                    self.send_json({"error": "المنتج غير موجود"}, status=404)
                    return

                price = float(data["price"]) if "price" in data else float(existing["price"])
                if price <= 0:
                    self.send_json({"error": "السعر يجب أن يكون أكبر من صفر"}, status=400)
                    return

                if "discount_price" in data:
                    dp_raw = data["discount_price"]
                    discount_price = float(dp_raw) if dp_raw not in (None, "", 0, "0") else None
                else:
                    discount_price = existing["discount_price"]

                if discount_price is not None and discount_price >= price:
                    self.send_json({"error": "سعر العرض يجب أن يكون أقل من السعر الأساسي"}, status=400)
                    return

                if "images" in data:
                    imgs = data["images"] or []
                    if isinstance(imgs, str):
                        imgs = [x.strip() for x in imgs.split(",") if x.strip()]
                    images_json = json.dumps(imgs or ["/static/images/product-royal-beige.jpg"], ensure_ascii=False)
                else:
                    images_json = existing["images"]

                cat_id = (
                    (int(data["category_id"]) if data["category_id"] not in (None, "") else None)
                    if "category_id" in data
                    else existing["category_id"]
                )

                is_offer = (
                    (1 if data["is_offer"] else 0)
                    if "is_offer" in data
                    else (1 if discount_price else existing["is_offer"])
                )

                conn.execute(
                    """
                    UPDATE products SET
                        name_ar = ?, name_en = ?, category_id = ?, price = ?, discount_price = ?,
                        is_featured = ?, is_offer = ?, in_stock = ?, short_desc_ar = ?,
                        description_ar = ?, dimensions_ar = ?, care_tips_ar = ?, images = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        str(data.get("name_ar", existing["name_ar"])).strip(),
                        str(data.get("name_en", existing["name_en"])).strip(),
                        cat_id,
                        price,
                        discount_price,
                        1 if data.get("is_featured", existing["is_featured"]) else 0,
                        is_offer,
                        1 if data.get("in_stock", existing["in_stock"]) else 0,
                        str(data.get("short_desc_ar", existing["short_desc_ar"])).strip(),
                        str(data.get("description_ar", existing["description_ar"])).strip(),
                        str(data.get("dimensions_ar", existing["dimensions_ar"])).strip(),
                        str(data.get("care_tips_ar", existing["care_tips_ar"])).strip(),
                        images_json,
                        datetime.utcnow().isoformat(),
                        prod_id,
                    ),
                )
                row = conn.execute(
                    """
                    SELECT p.*, c.name_ar AS category_name_ar, c.name_en AS category_name_en, c.slug AS category_slug
                    FROM products p LEFT JOIN categories c ON p.category_id = c.id
                    WHERE p.id = ?
                    """,
                    (prod_id,),
                ).fetchone()
            self.send_json({"ok": True, "product": row_to_product(row)})
            return

        # Admin: Update offer
        if path.startswith("/api/admin/offers/"):
            offer_id_str = path[len("/api/admin/offers/"):].strip("/")
            if not offer_id_str.isdigit():
                self.send_json({"error": "معرّف غير صالح"}, status=400)
                return
            offer_id = int(offer_id_str)
            data = self.read_json_body()
            with get_conn() as conn:
                existing = conn.execute("SELECT * FROM offers WHERE id = ?", (offer_id,)).fetchone()
                if not existing:
                    self.send_json({"error": "العرض غير موجود"}, status=404)
                    return
                conn.execute(
                    """
                    UPDATE offers SET
                        title_ar = ?, subtitle_ar = ?, badge_text = ?, discount_percent = ?,
                        promo_code = ?, valid_until = ?, banner_image = ?, product_id = ?, is_active = ?
                    WHERE id = ?
                    """,
                    (
                        str(data.get("title_ar", existing["title_ar"])).strip(),
                        str(data.get("subtitle_ar", existing["subtitle_ar"])).strip(),
                        str(data.get("badge_text", existing["badge_text"])).strip(),
                        int(data.get("discount_percent", existing["discount_percent"]) or 0),
                        str(data.get("promo_code", existing["promo_code"])).strip().upper(),
                        str(data.get("valid_until", existing["valid_until"])).strip(),
                        str(data.get("banner_image", existing["banner_image"])).strip(),
                        int(data["product_id"]) if data.get("product_id") else existing["product_id"],
                        1 if data.get("is_active", existing["is_active"]) else 0,
                        offer_id,
                    ),
                )
                row = conn.execute("SELECT * FROM offers WHERE id = ?", (offer_id,)).fetchone()
            self.send_json({"ok": True, "offer": dict(row)})
            return

        self.send_json({"error": "Endpoint not found"}, status=404)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not self.require_admin():
            return

        if path.startswith("/api/admin/products/"):
            prod_id_str = path[len("/api/admin/products/"):].strip("/")
            if not prod_id_str.isdigit():
                self.send_json({"error": "معرّف غير صالح"}, status=400)
                return
            with get_conn() as conn:
                cur = conn.execute("DELETE FROM products WHERE id = ?", (int(prod_id_str),))
                if cur.rowcount == 0:
                    self.send_json({"error": "المنتج غير موجود"}, status=404)
                    return
            self.send_json({"ok": True})
            return

        if path.startswith("/api/admin/offers/"):
            offer_id_str = path[len("/api/admin/offers/"):].strip("/")
            if not offer_id_str.isdigit():
                self.send_json({"error": "معرّف غير صالح"}, status=400)
                return
            with get_conn() as conn:
                cur = conn.execute("DELETE FROM offers WHERE id = ?", (int(offer_id_str),))
                if cur.rowcount == 0:
                    self.send_json({"error": "العرض غير موجود"}, status=404)
                    return
            self.send_json({"ok": True})
            return

        if path.startswith("/api/admin/categories/"):
            cat_id_str = path[len("/api/admin/categories/"):].strip("/")
            if not cat_id_str.isdigit():
                self.send_json({"error": "معرّف غير صالح"}, status=400)
                return
            with get_conn() as conn:
                conn.execute("DELETE FROM categories WHERE id = ?", (int(cat_id_str),))
            self.send_json({"ok": True})
            return

        self.send_json({"error": "Endpoint not found"}, status=404)


def run_server() -> None:
    ensure_dirs()
    init_db()
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    server = ThreadingHTTPServer((host, port), MelafHandler)
    print(f"MELAF AL SOOR store running at http://127.0.0.1:{port} (Admin: http://127.0.0.1:{port}/admin)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.server_close()


if __name__ == "__main__":
    run_server()
