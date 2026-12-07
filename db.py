import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "melaf_store.db"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, hex_digest = stored_hash.split("$", 1)
    except ValueError:
        return False
    expected = hash_password(password, salt)
    return secrets.compare_digest(expected, f"{salt}${hex_digest}")


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS store_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                store_name_ar TEXT NOT NULL,
                store_name_en TEXT NOT NULL,
                tagline_ar TEXT NOT NULL,
                description_ar TEXT NOT NULL,
                hero_title_ar TEXT NOT NULL,
                hero_subtitle_ar TEXT NOT NULL,
                hero_image TEXT NOT NULL,
                phone TEXT NOT NULL,
                whatsapp TEXT NOT NULL,
                email TEXT NOT NULL,
                city_ar TEXT NOT NULL,
                address_ar TEXT NOT NULL,
                working_hours_ar TEXT NOT NULL,
                map_embed_url TEXT NOT NULL,
                map_link TEXT NOT NULL,
                instagram TEXT NOT NULL,
                snapchat TEXT NOT NULL,
                tiktok TEXT NOT NULL,
                currency TEXT NOT NULL,
                admin_password_hash TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS categories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name_ar TEXT NOT NULL,
                name_en TEXT NOT NULL,
                slug TEXT NOT NULL UNIQUE,
                sort_order INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name_ar TEXT NOT NULL,
                name_en TEXT NOT NULL DEFAULT '',
                category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
                price REAL NOT NULL,
                discount_price REAL,
                is_featured INTEGER NOT NULL DEFAULT 0,
                is_offer INTEGER NOT NULL DEFAULT 0,
                in_stock INTEGER NOT NULL DEFAULT 1,
                short_desc_ar TEXT NOT NULL DEFAULT '',
                description_ar TEXT NOT NULL DEFAULT '',
                dimensions_ar TEXT NOT NULL DEFAULT '',
                care_tips_ar TEXT NOT NULL DEFAULT '',
                images TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS offers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title_ar TEXT NOT NULL,
                subtitle_ar TEXT NOT NULL DEFAULT '',
                badge_text TEXT NOT NULL DEFAULT 'عرض خاص',
                discount_percent INTEGER NOT NULL DEFAULT 0,
                promo_code TEXT NOT NULL DEFAULT '',
                valid_until TEXT NOT NULL DEFAULT '',
                banner_image TEXT NOT NULL DEFAULT '',
                product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            """
        )

        # Seed store settings if empty
        existing_store = conn.execute("SELECT id FROM store_settings WHERE id = 1").fetchone()
        now = datetime.utcnow().isoformat()
        if not existing_store:
            conn.execute(
                """
                INSERT INTO store_settings (
                    id, store_name_ar, store_name_en, tagline_ar, description_ar,
                    hero_title_ar, hero_subtitle_ar, hero_image,
                    phone, whatsapp, email, city_ar, address_ar, working_hours_ar,
                    map_embed_url, map_link, instagram, snapchat, tiktok,
                    currency, admin_password_hash, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    1,
                    "ميلاف السور",
                    "MELAF AL SOOR",
                    "حيث يتحدث الورد بلغة الفخامة",
                    "بوتيك ميلاف السور للزهور والهدايا الفاخرة — نصنع لحظات لا تُنسى بتنسيقات ورد طبيعي مختارة بعناية وهدايا راقية تليق بأجمل مناسباتكم.",
                    "زهورٌ تروي حكاية الذوق الرفيع",
                    "تشكيلة استثنائية من الباقات الفاخرة، الصناديق المخملية، والهدايا المصممة خصيصاً لمن تحبون.",
                    "/static/images/hero-bouquet.jpg",
                    "+966 50 000 0000",
                    "966500000000",
                    "hello@melafalsoor.com",
                    "الرياض، المملكة العربية السعودية",
                    "حي العليا، طريق الملك فهد، بوابة السور التجارية — الرياض",
                    "يومياً من الساعة 9:00 صباحاً حتى 11:30 مساءً",
                    "https://maps.google.com/maps?q=24.7136,46.6753&hl=ar&z=14&output=embed",
                    "https://maps.google.com/?q=24.7136,46.6753",
                    "melaf.alsoor",
                    "melaf.alsoor",
                    "melaf.alsoor",
                    "ر.س",
                    hash_password("melaf2026"),
                    now,
                ),
            )

        # Seed categories if empty
        cat_count = conn.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        if cat_count == 0:
            categories = [
                ("باقات الورد الطبيعي", "Natural Bouquets", "bouquets", 1),
                ("صناديق الفخامة", "Luxury Boxes", "luxury-boxes", 2),
                ("هدايا وتنسيقات خاصة", "Gifts & Hampers", "gifts", 3),
                ("نباتات وفازات", "Vases & Orchids", "vases-orchids", 4),
                ("تنسيقات المناسبات", "Events & Occasions", "occasions", 5),
            ]
            conn.executemany(
                "INSERT INTO categories (name_ar, name_en, slug, sort_order) VALUES (?, ?, ?, ?)",
                categories,
            )

        # Seed products if empty
        prod_count = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
        if prod_count == 0:
            cats = {
                row["slug"]: row["id"]
                for row in conn.execute("SELECT id, slug FROM categories").fetchall()
            }
            seed_products = [
                (
                    "باقة ميلاف الملكية",
                    "Royal Melaf Bouquet",
                    cats.get("bouquets"),
                    380.0,
                    320.0,
                    1,
                    1,
                    1,
                    "باقة فاخرة من الجوري الكريمي والبيج بتغليف كتان راقٍ وشريط ذهبي.",
                    "تجمع باقة ميلاف الملكية بين نعومة الجوري الإكوادوري الأبيض ودفء درجات الشامبين والبيج الهادئ، مغلفة يدوياً بورق الكتان الفاخر ومزينة بشريط ستان ذهبي مطفي مع بطاقة إهداء أنيقة.",
                    "الارتفاع: 55 سم • العرض: 40 سم (25 وردة طبيعية)",
                    "تُحفظ في مكان بارد بعيداً عن أشعة الشمس المباشرة، مع تغيير الماء كل يومين وقص الأطراف بزاوية مائلة.",
                    json.dumps(["/static/images/product-royal-beige.jpg", "/static/images/hero-bouquet.jpg"]),
                    now,
                    now,
                ),
                (
                    "فازة السور الخزفية الفاخرة",
                    "Al Soor Sculptural Ceramic Vase",
                    cats.get("vases-orchids"),
                    520.0,
                    None,
                    1,
                    0,
                    1,
                    "فازة سيراميك عاجية منحوتة تضم أجود ورود الإكوادور والفاوانيا.",
                    "تصميم أيقوني يحمل بصمة ميلاف السور: فازة خزفية مطفية بلون العاج الهادئ مليئة بأجود أنواع الجوري الأبيض والشامبين والفاوانيا الفاخرة، تمنح المكان حضورًا ملكيًا دافئًا.",
                    "الارتفاع: 48 سم • العرض: 36 سم",
                    "يُبدّل الماء كل يومين مع الحفاظ على الفازة في مكان معتدل البرودة.",
                    json.dumps(["/static/images/hero-bouquet.jpg", "/static/images/product-peony-silk.jpg"]),
                    now,
                    now,
                ),
                (
                    "أوركيد الترافرتين وهدية فاخرة",
                    "Travertine Orchid & Gift Set",
                    cats.get("vases-orchids"),
                    560.0,
                    485.0,
                    1,
                    1,
                    1,
                    "نبتة أوركيد فالاينوبسيس بيضاء في مركن حجري راقٍ مع صندوق هدية.",
                    "هدية تعبّر عن الرقي الدائم: أوركيد أبيض مزدوج الغصون في فازة ترافرتين مطعمة بالذهب المطفي، يرافقه صندوق هدايا فاخر بلمسة عاجية وميدالية إهداء ذهبية.",
                    "الارتفاع الكلي: 65 سم • فازة 20 سم",
                    "يُسقى بمقدار نصف كوب ماء مرة أسبوعياً مع إضاءة طبيعية غير مباشرة.",
                    json.dumps(["/static/images/product-orchid-gift.jpg"]),
                    now,
                    now,
                ),
                (
                    "باقة الفاوانيا الحريرية",
                    "Silky Peony Bouquet",
                    cats.get("bouquets"),
                    420.0,
                    None,
                    1,
                    0,
                    1,
                    "توليفة موسمية من الفاوانيا البيضاء وورد الحدائق بتغليف حريري ناعم.",
                    "باقة رومانسية ساحرة من أزهار الفاوانيا الفاخرة وورد الرش الأبيض المائل للبيج، ملفوفة بطبقات حريرية شفافة ومختومة بختم الشمع الذهبي الخاص بمتجر ميلاف السور.",
                    "الارتفاع: 50 سم • العرض: 38 سم",
                    "توضع في فازة نظيفة بماء فاتر فور الاستلام وتُبعد عن مصادر الحرارة.",
                    json.dumps(["/static/images/product-peony-silk.jpg"]),
                    now,
                    now,
                ),
                (
                    "طقم الضيافة الملكي",
                    "VIP Floral & Gift Hamper",
                    cats.get("gifts"),
                    780.0,
                    650.0,
                    1,
                    1,
                    1,
                    "صينية جلدية فاخرة تضم الورد الطبيعي وشمعة عطرية وصندوق هدية.",
                    "الخيار الأمثل للإهداء الرسمي والضيافة الراقية: صينية جلدية بلون البيج الكريمي تحتوي على تنسيق ورد طبيعي طازج، شمعة عطرية فاخرة بغطاء ذهبي، وعلبة شوكولاتة أو هدية مغلفة بشريط حريري.",
                    "الأبعاد: 45 × 32 سم",
                    "يمكن إعادة استخدام الصينية والشمعة بعد انتهاء عمر الزهور، مع ترطيب الإسفنج يومياً.",
                    json.dumps(["/static/images/product-vip-hamper.jpg"]),
                    now,
                    now,
                ),
                (
                    "بوكس المخمل والياقوت",
                    "Velvet Crimson & Cream Box",
                    cats.get("luxury-boxes"),
                    440.0,
                    365.0,
                    0,
                    1,
                    1,
                    "تباين ساحر بين الجوري المخملي الأحمر ودرجات الشامبين داخل علبة عاجية.",
                    "تنسيق مربع أنيق يجمع بين فخامة اللون العنابي المخملي ورقة الورد الكريمي، مناسب لأجمل لحظات الحب والتهاني الخاصة، مع تغليف ذهبي ناعم.",
                    "الأبعاد: 25 × 25 سم • الارتفاع: 22 سم",
                    "يُحفظ في درجة حرارة معتدلة (18-22 مئوية) مع إضافة قليل من الماء وسط الإسفنج.",
                    json.dumps(["/static/images/product-velvet-rose.jpg"]),
                    now,
                    now,
                ),
            ]
            conn.executemany(
                """
                INSERT INTO products (
                    name_ar, name_en, category_id, price, discount_price,
                    is_featured, is_offer, in_stock, short_desc_ar, description_ar,
                    dimensions_ar, care_tips_ar, images, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                seed_products,
            )

        # Seed offers if empty
        offer_count = conn.execute("SELECT COUNT(*) FROM offers").fetchone()[0]
        if offer_count == 0:
            seed_offers = [
                (
                    "عرض الموسم الفاخر — خصم حتى 20%",
                    "استمتع بخصومات حصرية على باقات ميلاف المختارة وصناديق الهدايا الفاخرة لفترة محدودة.",
                    "خصم 20%",
                    20,
                    "MELAF20",
                    "لفترة محدودة",
                    "/static/images/product-peony-silk.jpg",
                    None,
                    1,
                    now,
                ),
                (
                    "هدية تغليف ذهبي وبطاقة فاخرة مجاناً",
                    "عند طلب أي تنسيق من مجموعة الفخامة أو أطقم الضيافة، تحصل على تغليف خاص وبطاقة إهداء مذهّبة.",
                    "عرض خاص",
                    15,
                    "SOOR15",
                    "نهاية الشهر",
                    "/static/images/hero-bouquet.jpg",
                    None,
                    1,
                    now,
                ),
            ]
            conn.executemany(
                """
                INSERT INTO offers (
                    title_ar, subtitle_ar, badge_text, discount_percent, promo_code,
                    valid_until, banner_image, product_id, is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                seed_offers,
            )


def create_session() -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.utcnow()
    expires = now + timedelta(days=7)
    with get_conn() as conn:
        # Prune expired sessions
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now.isoformat(),))
        conn.execute(
            "INSERT INTO sessions (token, created_at, expires_at) VALUES (?, ?, ?)",
            (token, now.isoformat(), expires.isoformat()),
        )
    return token


def validate_session(token: str | None) -> bool:
    if not token:
        return False
    now = datetime.utcnow().isoformat()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT token FROM sessions WHERE token = ? AND expires_at >= ?",
            (token, now),
        ).fetchone()
        return row is not None


def delete_session(token: str | None) -> None:
    if not token:
        return
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
